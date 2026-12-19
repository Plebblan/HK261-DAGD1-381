"""System entry point.

    python -m src run --config FILE --openapi FILE [--har FILE ...] --inventory FILE [--dry-run]

The target host comes from the config file. Every stage runs in order from the
start; the first unbuilt stage raises NotImplementedError and the run stops
there (``stage_not_implemented``). Results of the stages before it stay
in the run folder. Exit codes: 0 ok, 1 degraded, 2 usage/config error, 4 aborted.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import yaml

from src.allowlist.builder import AllowlistBuildError, build_allowlist
from src.common.config import load_config
from src.common.hashing import sha256_hex
from src.common.ids import make_run_id
from src.control.kill_file import install_signal_handlers
from src.client.gateway_client import GatewayClient
from src.pipeline import PipelineRunner, RunContext
from src.pipeline.aio import close_loop
from src.pipeline.progress import Progress
from src.pipeline.run_control import RunControl, RunControlConfig
from src.spec.loader import SpecLoadError, load_spec
from src.store import Store, StoreWriter

EXIT_CODES = {"ok": 0, "degraded": 1, "aborted": 4}   # run status -> process exit code
EXIT_USAGE = 2                                          # bad arguments, input or configuration
# Flaw-family taxonomy; its hash is recorded with every run.
FAMILIES_YAML = Path(__file__).resolve().parents[1] / "docs" / "Taxonomy" / "families.yaml"


def build_parser() -> argparse.ArgumentParser:
    """Argument parser of ``python -m src``."""
    parser = argparse.ArgumentParser(prog="python -m src")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run the pipeline from the start until done or the first unbuilt stage")
    run.add_argument("--config", required=True, type=Path, help="central config (config/<target>/config.yaml); holds the host")
    run.add_argument("--openapi", required=True, type=Path)
    run.add_argument("--har", action="append", default=[], type=Path, help="repeatable")
    run.add_argument("--inventory", required=True, type=Path)
    run.add_argument("--dry-run", action="store_true", help="client records requests but sends none")
    run.add_argument("--runs-root", type=Path, default=Path("runs"))
    run.add_argument("--seed-id", default=None, help="start-state label; default: config seed_id, else unlabeled-<run start>")
    run.add_argument("--no-progress", action="store_true", help="no stage progress display on stderr")
    run.add_argument("--tls", default=None, help="path to the TLS certification")
    return parser


def _fail(message: str) -> int:
    """Print a usage error and return its exit code."""
    print(f"error: {message}", file=sys.stderr)
    return EXIT_USAGE


def _file_hash(path: Path) -> str:
    """SHA-256 of a file's bytes."""
    return sha256_hex(path.read_bytes())


def cmd_run(args: argparse.Namespace) -> int:
    """``run``: check the inputs, prepare the run folder and run every stage; returns the exit code."""
    inputs = {"openapi": args.openapi, "inventory": args.inventory}
    missing = [str(p) for p in [*inputs.values(), *args.har, FAMILIES_YAML] if not p.is_file()]
    if missing:
        return _fail(f"file not found: {', '.join(missing)}")
    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))
    if args.dry_run:
        config["dry_run"] = True
    try:
        allowlist = build_allowlist(load_spec(args.openapi), config)
    except (SpecLoadError, AllowlistBuildError) as exc:
        return _fail(str(exc))

    target_id = str(config["target_id"])
    runs_root = args.runs_root
    run_id = make_run_id()
    run_dir = runs_root / target_id / run_id   # same folder export_run writes exports/ into
    run_dir.mkdir(parents=True, exist_ok=True)
    # The run folder keeps what the run started from.
    (run_dir / "config.snapshot.yaml").write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    (run_dir / "allowlist.generated.json").write_text(json.dumps(allowlist, indent=2, default=str), encoding="utf-8")
    input_record = {
        "openapi": {"path": str(args.openapi), "sha256": _file_hash(args.openapi)},
        "har": [{"path": str(p), "sha256": _file_hash(p)} for p in args.har],
        "inventory": {"path": str(args.inventory), "sha256": _file_hash(args.inventory)},
    }
    (run_dir / "inputs.json").write_text(json.dumps(input_record, indent=2), encoding="utf-8")

    hashes = {
        "config": _file_hash(args.config),
        "allowlist": str(allowlist["allowlist_hash"]),
        "families_yaml": _file_hash(FAMILIES_YAML),
        "inventory": input_record["inventory"]["sha256"],
    }
    seed_id = args.seed_id or config.get("seed_id") or "unlabeled-" + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    store = Store(runs_root / target_id / "store.db")
    ctx = None
    try:
        ctx = RunContext(
            run_id=run_id, target_id=target_id, run_dir=run_dir, config=config, allowlist=allowlist,
            store=store, dry_run=bool(config.get("dry_run")),
            isolation_mode=(config.get("isolation") or {}).get("mode", "fresh_objects"),
            seed_id=seed_id, hashes=hashes, runs_root=runs_root,
            inputs={"openapi": args.openapi, "har": tuple(args.har), "inventory": args.inventory},
            run_key=os.urandom(32), progress=Progress.for_cli(enabled=not args.no_progress),
        )
        ctx.control = RunControl(RunControlConfig.from_config(config),
                                 sink=lambda record: store.append_control_event(run_id=run_id, record=record))
        ctx.writer = StoreWriter(store, run_id=run_id, control=ctx.control)
        ctx.client = GatewayClient(base_url=str((config.get("target") or {})["base_url"]), allowlist=allowlist,
                                   config=config, store_writer=ctx.writer, control=ctx.control, tls_trust_path=args.tls)
        restore_signals = install_signal_handlers(ctx.control)   # Ctrl-C / SIGTERM -> stop(kill_switch)
        try:
            outcome = PipelineRunner(ctx).run()
        finally:
            restore_signals()
    finally:
        if ctx is not None:
            close_loop(ctx)
        store.close()

    exit_code = EXIT_CODES.get(outcome.status, 4)
    if ctx.progress.on:
        ctx.progress.footer(run_dir=run_dir, exit_code=exit_code)
        return exit_code
    print(f"run {run_id}: {outcome.status}")
    if outcome.abort:
        print(f"  stopped: {outcome.abort.get('reason')} at stage {outcome.abort.get('stage')}")
    print(f"  run folder: {run_dir}")
    if outcome.exports:
        print(f"  exports: {outcome.exports}")
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the command line and run the chosen command."""
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
