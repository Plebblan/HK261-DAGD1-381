"""Effective tags of GETs whose inputs travel in the query string."""

from __future__ import annotations

from src.inference.send_policy import may_send
from src.inference.tags import TagBook
from src.spec.analyzer.deps import build_dependency_graph
from src.spec.analyzer.resources import build_resources
from src.spec.loader import load_spec


CRAPI = "lab-apps/crAPI/docs/openapi-spec/crapi-openapi-spec.json"


def test_get_that_writes_through_its_query_is_not_sent_as_a_read():
    """crAPI creates a service report with a GET; none of its query inputs is named like an id."""
    spec = load_spec(CRAPI)
    resources = build_resources(spec, edges=build_dependency_graph(spec))
    book = TagBook(resources["operations"], frozenset())
    tag = book.tag("create_service_report").tag
    assert tag == "unknown"
    assert not may_send("GET", tag, stage="probe").allowed
    assert book.tag("get_recent_posts").tag == "read"
