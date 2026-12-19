"""Reading and writing run-folder artifacts (JSON and JSON Lines, canonical key order)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable


def artifacts_dir(run_dir: Path, *parts: str) -> Path:
    """``<run_dir>/artifacts/<parts...>``, created if missing."""
    path = Path(run_dir, "artifacts", *parts)
    path.mkdir(parents=True, exist_ok=True)
    return path


def read_json(path: Path, default: Any = None) -> Any:
    """Parsed JSON file, or ``default`` when it does not exist."""
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default


def write_json(path: Path, value: Any) -> Path:
    """Write ``value`` as indented JSON with sorted keys."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    return path


def read_jsonl(path: Path) -> list[Any]:
    """Records of a JSON Lines file; [] when it does not exist."""
    path = Path(path)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def write_jsonl(path: Path, records: Iterable[Any], *, append: bool = False) -> Path:
    """Write records one per line with sorted keys; ``append`` adds to an existing file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a" if append else "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
    return path
