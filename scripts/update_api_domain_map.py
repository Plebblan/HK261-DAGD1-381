#!/usr/bin/env python3
"""Append/upsert an API example and print its ranked data correlations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.spec.analyzer.domain_map import (  # noqa: E402
    DEFAULT_MODEL,
    SentenceTransformerRanker,
    add_api,
    load_registry,
    write_registry,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="One API example in YAML or JSON")
    parser.add_argument("--registry", default="docs/api-domain-map.yaml", help="Accumulated map file")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Sentence Transformers model id/path")
    parser.add_argument("--minimum-score", type=float, default=0.0)
    parser.add_argument("--limit-per-source", type=int, default=20)
    args = parser.parse_args()

    api = yaml.safe_load(Path(args.input).read_text(encoding="utf-8"))
    if not isinstance(api, dict):
        parser.error("--input must contain a YAML/JSON object")

    ranker = SentenceTransformerRanker(args.model)
    registry = load_registry(args.registry)
    operation = add_api(
        registry, api, ranker,
        minimum_score=args.minimum_score,
        limit_per_source=args.limit_per_source,
    )
    write_registry(args.registry, registry)
    print(json.dumps({
        "operation": operation["api_id"],
        "domain_key": api["domain_key"],
        "status": operation["status"],
        "correlations": registry.get("correlations", []),
        "registry": args.registry,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
