"""Equal responses that show only public fields, judged by where the ownership rule came from."""

from types import SimpleNamespace

import pytest

from src.oracle.effect import evaluate
from src.oracle.verdict import Expectation, judge

BODY = {"id": "p-1", "name": "Book"}


@pytest.mark.parametrize(("body", "public", "expected"), [
    (BODY, {"id", "name"}, True),
    ({**BODY, "secret": "s3"}, {"id", "name"}, False),
    (BODY, set(), False),
    ("ok", {"id"}, False),
])
def test_equal_bodies_report_whether_every_field_is_public(body, public, expected):
    result = evaluate(baseline_body=body, response_body=body, public_keys=public)

    assert (result.found, result.tier, result.public_only) == (True, 1, expected)


@pytest.mark.parametrize(("tag", "verdict", "reason"), [
    ("declared", "violation", None),
    ("inferred_strong", "needs_review", "implicit_allowance"),
    ("mined", "needs_review", "implicit_allowance"),
    ("unknown", "needs_review", "unknown_expectation"),
])
def test_public_data_is_a_violation_only_under_a_declared_rule(tag, verdict, reason):
    e1 = evaluate(baseline_body=BODY, response_body=BODY, public_keys=set(BODY))

    result = judge(decision=SimpleNamespace(family="F1"), expectation=Expectation(tag, None, None, None), status=200, e1=e1,
                   actor="bob", nonexistent_status=None, baseline_unstable=False)

    assert (result.verdict, result.review_reason) == (verdict, reason)


def test_a_private_field_in_a_partly_equal_response_stays_a_violation():
    owner = {**BODY, "secret": "s3", "views": 1}
    e1 = evaluate(baseline_body=owner, response_body={**owner, "views": 2}, public_keys=set(BODY))

    result = judge(decision=SimpleNamespace(family="F1"), expectation=Expectation("inferred_strong", None, None, None), status=200,
                   e1=e1, actor="bob", nonexistent_status=None, baseline_unstable=False)

    assert (e1.tier, e1.leaves, e1.public_only, e1.diff["differing"]) == (2, ("secret",), False, ["views"])
    assert result.verdict == "violation"
