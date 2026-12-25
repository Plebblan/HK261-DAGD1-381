"""Effect of a GET read from list snapshots taken before and after it."""

from src.inference.stage import _effect


def _snap(ids, count, content="same"):
    return {"note": {"planted_ids": list(ids), "count": count, "content": {i: content for i in ids}}}


def test_unchanged_lists_have_no_effect():
    assert _effect(_snap(["n1"], 3), _snap(["n1"], 3)) is None


def test_any_entry_lost_from_a_list_is_terminal():
    assert _effect(_snap(["n1"], 1), _snap([], 0)) == "terminal"
    # The lost entry is not one the run planted.
    assert _effect(_snap(["n1"], 3), _snap(["n1"], 2)) == "terminal"


def test_added_and_changed_entries_are_not_terminal():
    assert _effect(_snap(["n1"], 3), _snap(["n1"], 4)) == "create"
    assert _effect(_snap(["n1"], 3), _snap(["n1"], 3, content="changed")) == "mutate"
