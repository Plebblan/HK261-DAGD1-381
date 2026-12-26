"""Which differences between two reads count as volatile and which as an effect."""

from src.inference.volatility import StableFields, compare_reads, list_effect, snapshot_noise

STABLE = StableFields(created=frozenset({"title", "id"}), parties=frozenset({"owner"}), states=frozenset({"status"}))


def _read(**changes):
    return {"id": "t-1", "title": "a", "owner": "u-1", "status": "open", "views": 1, **changes}


def _lists(**entries):
    return {"ticket": {"planted_ids": sorted(entries), "count": len(entries), "content": entries}}


def test_a_counter_is_masked_and_stable_fields_decide_the_tag():
    assert compare_reads(_read(), _read(views=2), STABLE).effect is None
    assert compare_reads(_read(), _read(views=2), STABLE).masked == ("views",)
    assert compare_reads(_read(), _read(title="b"), STABLE).effect == "mutate"
    assert compare_reads(_read(), _read(title="b", status="closed"), STABLE).effect == "advance"
    assert compare_reads(_read(), _read(owner="u-2"), STABLE).effect == "terminal_planted"


def test_a_field_missing_from_one_reply_is_a_shape_difference_only():
    result = compare_reads(_read(), {**_read(), "extra": 1}, STABLE)

    assert (result.effect, result.same_shape, result.masked) == (None, False, ("extra",))


def test_a_nested_id_of_another_object_is_not_a_stable_field():
    first, second = {"ticket": _read(product={"id": 1})}, {"ticket": _read(product={"id": 2})}

    assert compare_reads(first, second, STABLE.under("ticket")).effect is None
    assert compare_reads(first, {"ticket": _read(title="b", product={"id": 1})}, STABLE.under("ticket")).changed == ("ticket.title",)


def test_list_effects_separate_the_own_object_from_the_others():
    before = _lists(a={"title": ["x"]}, b={"title": ["y"]})
    own = ("ticket", "a")

    assert list_effect(before, before, own=own) is None
    assert list_effect(before, _lists(b={"title": ["y"]}), own=own) == "terminal_planted"
    assert list_effect(before, _lists(a={"title": ["x"]}), own=own) == "terminal"
    assert list_effect(before, _lists(a={"title": ["x"]}, b={"title": ["z"]}), own=own) == "terminal"


def test_fields_that_change_by_themselves_are_no_effect():
    before, after = _lists(a={"age": [1], "title": ["x"]}), _lists(a={"age": [2], "title": ["x"]})
    noise = snapshot_noise(before, after)

    assert noise == {"ticket": {"age"}}
    assert list_effect(before, after, own=("ticket", "a"), ignored=noise) is None
