"""Planner-side send policy (DR44): the rules the gateway enforced until 2026-12-15."""

import pytest

from src.inference.send_policy import effective_destructiveness, may_send

SCOPES = {"classify": ["unknown", "create", "mutate", "advance"], "probe": ["create", "mutate", "advance"]}


def test_read_get_needs_no_approval():
    assert may_send("GET", "read", stage="probe", approval_scopes=SCOPES).allowed


def test_get_tagged_unknown_needs_stage_scope():
    """A GET is not assumed safe; `unknown` passes only where the stage scope lists it. [C] VAmPI `GET /createdb`."""
    assert may_send("GET", "unknown", stage="classify", approval_scopes=SCOPES).allowed
    refused = may_send("GET", "unknown", stage="probe", approval_scopes=SCOPES)
    assert not refused.allowed and refused.reason == "approval_required"


@pytest.mark.parametrize("tag", ["terminal", "session_affecting"])
def test_disabled_tags_are_refused_in_every_stage(tag):
    for stage in ("classify", "probe", "plant"):
        assert not may_send("GET", tag, stage=stage, approval_scopes=SCOPES).allowed


def test_write_needs_stage_scope():
    assert may_send("POST", "create", stage="probe", approval_scopes=SCOPES).allowed
    refused = may_send("POST", "unknown", stage="probe", approval_scopes=SCOPES)
    assert not refused.allowed and refused.reason == "write_requires_approval"
    assert not may_send("POST", "create", stage="probe", approval_scopes=None).allowed
    assert not may_send("POST", "read", stage="unlisted", approval_scopes=SCOPES).allowed


def test_q19_precedence_and_more_restrictive_wins():
    assert effective_destructiveness(None, None).tag == "unknown"
    assert effective_destructiveness("mutate", None).source == "declared"
    assert effective_destructiveness(None, "create").source == "learned"
    conflict = effective_destructiveness("read", "terminal")
    assert conflict.tag == "terminal" and conflict.conflict == ("read", "terminal")
    assert effective_destructiveness("terminal", "read").tag == "terminal"
    assert effective_destructiveness("weird", "read").tag == "weird"  # unknown values fail closed
