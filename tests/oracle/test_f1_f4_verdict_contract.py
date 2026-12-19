"""Traffic-free F1/F4 verdict contract tests (workflow §§7.2–7.4)."""

from importlib import import_module
from types import SimpleNamespace


def test_d7_keeps_unknown_tenant_object_access_in_f1_and_marks_tenant_unknown():
    d7 = import_module("src.oracle.family_classification")
    attack = SimpleNamespace(actor="bob", operation_id="get_ticket", probe_template="F1.non_owner_same_tenant",
                             path="/tickets/t-1", method="GET", sequence_id="s-1", event_id="e-attack")
    context = SimpleNamespace(
        attack=attack, baseline=SimpleNamespace(status=200, event_id="e-owner"),
        readback_before=(), readback_after=(), nonexistent=None,
        registry={"t-1": {"object_id": "t-1", "resource": "ticket", "creator_actor": "alice", "tenant": None}},
        masks=None, lint=SimpleNamespace(expectation_missing=False), identity_changed=False,
    )
    model = {
        "actors": {"alice": {"role": "member", "tenant": "acme", "context": "member|acme"},
                   "bob": {"role": "member", "tenant": None, "context": "member|-"}},
        "access_policy": {
            "operation_permissions": {"member|-": {"get_ticket": {"value": "allow"}}},
            "object_bindings": {"ticket": {"user": {"value": True}, "tenant": {"value": "unknown"}}},
        },
    }

    decision = d7.classify(context, model)

    assert decision.family == "F1"
    assert decision.tenant_unknown is True


def test_anonymous_actor_is_never_classified_as_f4():
    d7 = import_module("src.oracle.family_classification")
    attack = SimpleNamespace(actor="anonymous", operation_id="get_ticket", probe_template="F4.cross_tenant_read",
                             path="/tickets/t-1", method="GET", sequence_id="s-2", event_id="e-anonymous")
    context = SimpleNamespace(
        attack=attack, baseline=None, readback_before=(), readback_after=(), nonexistent=None,
        registry={"t-1": {"object_id": "t-1", "resource": "ticket", "creator_actor": "gina", "tenant": "globex"}},
        masks=None, lint=SimpleNamespace(expectation_missing=False), identity_changed=False,
    )
    model = {
        "actors": {"anonymous": {"role": None, "tenant": None, "context": "anonymous"}},
        "access_policy": {"operation_permissions": {"anonymous": {"get_ticket": {"value": "allow"}}},
                          "object_bindings": {"ticket": {"user": {"value": True}, "tenant": {"value": True}}}},
    }

    decision = d7.classify(context, model)

    assert decision.family != "F4"

