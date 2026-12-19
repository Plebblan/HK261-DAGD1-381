"""Planner-side send policy (DR44, in-depth §10.0): fixed per-stage tag sets, no configuration."""

import pytest

from src.inference.send_policy import STAGE_TAGS, effective_destructiveness, may_send


def test_read_get_is_always_sent():
    for stage in ("plant", "classify", "probe"):
        assert may_send("GET", "read", stage=stage).allowed


def test_get_with_unknown_effect_follows_the_stage_set():
    assert may_send("GET", "unknown", stage="classify").allowed
    refused = may_send("GET", "unknown", stage="probe")
    assert not refused.allowed and refused.reason == "refused_by_send_policy"


@pytest.mark.parametrize("tag", ["terminal", "session_affecting", "unknown"])
def test_probes_never_send_terminal_session_or_unknown(tag):
    assert not may_send("POST", tag, stage="probe").allowed
    assert not may_send("GET", tag, stage="probe").allowed


def test_fixed_stage_sets():
    assert STAGE_TAGS["plant"] == {"create"}
    assert STAGE_TAGS["classify"] == {"unknown", "create", "mutate", "advance"}
    assert STAGE_TAGS["probe"] == {"create", "mutate", "advance"}
    assert may_send("POST", "create", stage="plant").allowed
    assert not may_send("PATCH", "mutate", stage="plant").allowed
    assert not may_send("POST", "terminal", stage="classify").allowed


def test_unknown_stage_sends_only_reads():
    assert not may_send("POST", "create", stage="unlisted").allowed
    assert may_send("GET", "read", stage="unlisted").allowed


def test_effective_tag_precedence_and_conflicts():
    assert effective_destructiveness(None).tag == "unknown"
    assert effective_destructiveness(None, producer=True) == effective_destructiveness("unknown", producer=True)
    assert effective_destructiveness(None, producer=True).source == "producer"
    assert effective_destructiveness("mutate").source == "learned"
    conflict = effective_destructiveness("terminal", producer=True)
    assert conflict.tag == "terminal" and conflict.conflict == ("terminal", "create")
    assert effective_destructiveness("read", producer=True).tag == "create"   # more restrictive wins
    assert effective_destructiveness("create", producer=True).conflict is None
    assert effective_destructiveness("weird", producer=True).tag == "weird"  # unknown values fail closed
