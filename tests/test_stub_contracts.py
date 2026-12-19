"""Contract checks for the aligned stub design."""

from __future__ import annotations

import importlib
import inspect
import pkgutil

import src

from src.pipeline.stages import STAGE_ORDER


def test_every_src_package_imports() -> None:
    for module in pkgutil.walk_packages(src.__path__, src.__name__ + "."):
        importlib.import_module(module.name)


def test_pipeline_stage_order() -> None:
    assert STAGE_ORDER == (
        "ingest",
        "crawl",            # S1b, optional (DR23)
        "analyze",
        "allowlist",
        "plant",
        "infer",
        "assemble_freeze",  # S6 (DR33)
        "probe",
        "oracle",
        "report",
    )


def test_probe_and_oracle_signatures_do_not_include_calibration() -> None:
    from src.oracle.evaluator import evaluate_probes
    from src.probes.templates import generate_probes

    assert "signatures" not in inspect.signature(generate_probes).parameters
    assert "signatures" not in inspect.signature(evaluate_probes).parameters


def test_analyzer_flows_follow_dr30_contract() -> None:
    import src.spec.analyzer as analyzer
    from src.spec.analyzer import flows

    assert not hasattr(flows, "enumerate_flows")
    assert not hasattr(analyzer, "enumerate_flows")
    assert hasattr(flows, "collect_flows")
    sig = inspect.signature(flows.prefix)
    assert sig.parameters["max_depth"].default == 8
