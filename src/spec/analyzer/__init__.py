"""Spec analysis, dependency graph construction, field classification, and hybrid flows."""

from __future__ import annotations

from src.spec.analyzer.classify import OperationRecord, classify_operations
from src.spec.analyzer.correlation import Correlation, DataEndpoint, rank_correlations, score_correlation
from src.spec.analyzer.deps import DependencyEdge, build_dependency_graph
from src.spec.analyzer.fields import FieldClassification, classify_fields
from src.spec.analyzer.flows import OperationFlow, collect_flows, prefix

__all__ = [
    "DependencyEdge",
    "Correlation",
    "DataEndpoint",
    "FieldClassification",
    "OperationFlow",
    "OperationRecord",
    "build_dependency_graph",
    "classify_fields",
    "classify_operations",
    "collect_flows",
    "prefix",
    "rank_correlations",
    "score_correlation",
]
