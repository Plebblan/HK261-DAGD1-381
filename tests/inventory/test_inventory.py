import base64
import json
import logging
from pathlib import Path

import pytest

from src.inventory import (
    ANONYMOUS,
    UNKNOWN,
    CredentialUnavailable,
    InventoryError,
    load_inventory,
)

ROOT = Path(__file__).resolve().parents[2]

BASE = """
target_id: t
hosts:
  - base_url: http://127.0.0.1:8001
actors:
  - label: alice
    role: admin
    tenant: acme
    credential_source: login_flow
    identifiers: {username: alice, user_id: "1", jwt_sub: "sub-alice"}
    token_patterns: ['^tok_alice_\\d+_\\d+$']
    credential_env: {password: ALICE_PW}
  - label: bob
    credential_source: har_session
    identifiers: {username: bob, user_id: "2"}
    token_patterns: ['^tok_bob_\\d+_\\d+$']
"""


def write(tmp_path, text):
    path = tmp_path / "inventory.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def inv(tmp_path, text=BASE):
    return load_inventory(write(tmp_path, text))


def jwt(claims):
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none'})}.{enc(claims)}.c2lnbmF0dXJlLWJ5dGVz"


def mutate(text, old, new):
    assert old in text, f"test bug: {old!r} not in fixture"
    return text.replace(old, new)


# ------------------------------------------------------------ resolution
def test_opaque_bearer_token_resolves_to_actor(tmp_path):
    i = inv(tmp_path)
    assert i.resolve_actor({"Authorization": "Bearer tok_alice_1337_4"}) == "alice"
    assert i.resolve_actor("tok_bob_1337_9") == "bob"
    assert i.resolve_actor("Bearer tok_bob_1337_9") == "bob"


def test_header_names_are_case_insensitive(tmp_path):
    assert inv(tmp_path).resolve_actor({"authorization": "Bearer tok_alice_1_2"}) == "alice"


def test_unknown_token_resolves_to_unknown(tmp_path):
    i = inv(tmp_path)
    assert i.resolve_actor({"Authorization": "Bearer tok_mallory_1_1"}) == UNKNOWN
    assert i.resolve_actor("garbage") == UNKNOWN
    # anchored: a longer username must not match a shorter actor's pattern
    assert i.resolve_actor("tok_alice_extra_1_1") == UNKNOWN


def test_no_credential_is_anonymous(tmp_path):
    i = inv(tmp_path)
    assert i.resolve_actor({}) == ANONYMOUS
    assert i.resolve_actor(None) == ANONYMOUS
    assert i.resolve_actor("") == ANONYMOUS
    assert i.resolve_actor({"Authorization": "", "Accept": "*/*"}) == ANONYMOUS


def test_jwt_sub_and_claim_identifiers(tmp_path):
    i = inv(tmp_path)
    assert i.resolve_actor({"Authorization": f"Bearer {jwt({'sub': 'sub-alice'})}"}) == "alice"
    assert i.resolve_actor({"Authorization": f"Bearer {jwt({'user_id': 2})}"}) == "bob"
    assert i.resolve_actor({"Authorization": f"Bearer {jwt({'sub': 'nobody'})}"}) == UNKNOWN


def test_malformed_jwt_does_not_raise(tmp_path):
    i = inv(tmp_path)
    for bad in ("a.b.c", "....", "eyJ.eyJ.x", "x" * 20000):
        assert i.resolve_actor({"Authorization": f"Bearer {bad}"}) == UNKNOWN


def test_basic_auth_username_resolves(tmp_path):
    i = inv(tmp_path)
    blob = base64.b64encode(b"bob:whatever").decode()
    assert i.resolve_actor({"Authorization": f"Basic {blob}"}) == "bob"
    assert i.resolve_actor({"Authorization": "Basic !!!notbase64"}) == UNKNOWN


def test_api_key_header_is_a_credential(tmp_path):
    assert inv(tmp_path).resolve_actor({"X-API-Key": "tok_alice_1_1"}) == "alice"


def test_conflicting_credentials_in_one_request_are_unknown(tmp_path):
    headers = {"Authorization": "Bearer tok_alice_1_1", "X-API-Key": "tok_bob_1_1"}
    assert inv(tmp_path).resolve_actor(headers) == UNKNOWN


def test_pattern_overlap_is_ambiguous_not_first_match(tmp_path):
    text = BASE + """
  - label: carol
    credential_source: har_session
    token_patterns: ['^tok_.*$']
"""
    assert inv(tmp_path, text).resolve_actor("tok_alice_1_1") == UNKNOWN


# --------------------------------------------------------------- anonymous
def test_anonymous_always_present(tmp_path):
    i = inv(tmp_path)
    assert ANONYMOUS in {a.label for a in i.actors}
    assert i.actor(ANONYMOUS).credential_source is None


def test_anonymous_cannot_carry_credentials(tmp_path):
    text = BASE + "  - label: anonymous\n    credential_source: login_flow\n"
    with pytest.raises(InventoryError, match="anonymous"):
        inv(tmp_path, text)


def test_unknown_label_is_reserved(tmp_path):
    text = BASE + "  - label: unknown\n    credential_source: har_session\n    identifiers: {username: x}\n"
    with pytest.raises(InventoryError, match="reserved"):
        inv(tmp_path, text)


# ----------------------------------------------------------------- secrets
def test_secret_keys_and_values_rejected(tmp_path):
    for extra in (
        "    password: hunter2\n",
        "    api_key: abc\n",
        "    identifiers: {username: bob, token: abc}\n",
    ):
        text = mutate(BASE, "  - label: bob\n", "  - label: bob\n" + extra)
        with pytest.raises(InventoryError):
            inv(tmp_path, text)
    leaked = BASE + "  - label: eve\n    credential_source: har_session\n    identifiers: {username: " + jwt({"sub": "x"}) + "}\n"
    with pytest.raises(InventoryError, match="secret-like"):
        inv(tmp_path, leaked)


def test_credentials_come_from_env_at_use_time(tmp_path):
    i = inv(tmp_path)
    assert i.get_secret("alice", "password", env={"ALICE_PW": "s3cret"}) == "s3cret"
    with pytest.raises(CredentialUnavailable) as err:
        i.get_secret("alice", "password", env={})
    assert "ALICE_PW" in str(err.value)


def test_secrets_never_logged_or_repr(tmp_path, caplog):
    i = inv(tmp_path)
    token = "tok_alice_1337_99"
    with caplog.at_level(logging.DEBUG):
        i.resolve_actor({"Authorization": f"Bearer {token}"})
        i.resolve_actor({"Authorization": "Bearer tok_zed_1_1"})
        try:
            i.get_secret("alice", "password", env={})
        except CredentialUnavailable as exc:
            text = str(exc)
    assert token not in caplog.text
    assert "tok_zed" not in caplog.text
    assert token not in repr(i) and token not in text


def test_env_var_names_validated(tmp_path):
    text = mutate(BASE, "ALICE_PW", "not a var")
    with pytest.raises(InventoryError, match="ENV_VAR"):
        inv(tmp_path, text)


# --------------------------------------------------------------- conflicts
def test_conflicting_identifiers_rejected(tmp_path):
    text = mutate(BASE, 'user_id: "2"', 'user_id: "1"')
    with pytest.raises(InventoryError, match="claimed by both"):
        inv(tmp_path, text)


def test_duplicate_labels_and_patterns_rejected(tmp_path):
    with pytest.raises(InventoryError, match="duplicate actor"):
        inv(tmp_path, BASE + "  - label: bob\n    credential_source: har_session\n    identifiers: {username: b2}\n")
    with pytest.raises(InventoryError, match="token pattern"):
        inv(tmp_path, mutate(BASE, "tok_bob", "tok_alice"))


# ------------------------------------------------------------- fail closed
def test_loader_fails_closed(tmp_path):
    cases = {
        "missing hosts": "target_id: t\nactors: []\n",
        "bad scheme": mutate(BASE, "http://127.0.0.1:8001", "ftp://x"),
        "userinfo": mutate(BASE, "127.0.0.1", "u:p@127.0.0.1"),
        "unknown key": BASE + "extra: 1\n",
        "bad regex": mutate(BASE, "'^tok_bob_\\d+_\\d+$'", "'(['"),
        "bad source": mutate(BASE, "har_session", "magic"),
        "unresolvable": mutate(
            BASE,
            "    identifiers: {username: bob, user_id: \"2\"}\n"
            "    token_patterns: ['^tok_bob_\\d+_\\d+$']\n",
            "",
        ),
        "dup yaml key": "target_id: a\ntarget_id: b\n",
        "not a mapping": "- a\n- b\n",
    }
    for name, text in cases.items():
        with pytest.raises(InventoryError):
            inv(tmp_path, text)


def test_missing_file_and_target_mismatch(tmp_path):
    with pytest.raises(InventoryError, match="not found"):
        load_inventory(tmp_path / "nope.yaml")
    with pytest.raises(InventoryError, match="does not match"):
        load_inventory(write(tmp_path, BASE), expected_target="other")


def test_seed_object_owner_must_be_an_actor(tmp_path):
    ok = BASE + "seed_objects:\n  - {type: ticket, id: 1, owner: alice}\n"
    assert inv(tmp_path, ok).seed_objects[0]["owner"] == "alice"
    with pytest.raises(InventoryError, match="owner"):
        inv(tmp_path, BASE + "seed_objects:\n  - {type: ticket, id: 1, owner: ghost}\n")


def test_in_scope_hosts(tmp_path):
    assert inv(tmp_path).in_scope_hosts() == ["127.0.0.1:8001"]


# ---------------------------------------------------- learned token bindings
def test_bound_credential_resolves_and_only_a_digest_is_kept(tmp_path):
    i = inv(tmp_path)
    token = "lab.opaque-random-token-0123456789abcdef"
    assert i.resolve_actor(token) == UNKNOWN
    i.bind_credential(token, "alice")
    assert i.resolve_actor({"Authorization": f"Bearer {token}"}) == "alice"
    assert token not in repr(vars(i))  # digest only, never the credential
    i.forget_bindings()
    assert i.resolve_actor(token) == UNKNOWN


def test_binding_rules(tmp_path):
    i = inv(tmp_path)
    i.bind_credential("tok-x", "alice")
    i.bind_credential("tok-x", "alice")  # idempotent
    with pytest.raises(InventoryError, match="different actor"):
        i.bind_credential("tok-x", "bob")
    for label in (ANONYMOUS, UNKNOWN, "nobody"):
        with pytest.raises(InventoryError):
            i.bind_credential("tok-y", label)
    with pytest.raises(InventoryError):
        i.bind_credential("", "alice")


def test_match_fields_is_loose_on_names_and_strict_on_ambiguity(tmp_path):
    i = inv(tmp_path)
    assert i.match_fields({"UserID": 1, "Role": "admin"}) == "alice"
    assert i.match_fields({"user-id": "2"}) == "bob"
    assert i.match_fields({"user_id": 1, "username": "bob"}) is None  # two actors named
    assert i.match_fields({"user_id": 99}) is None
    assert i.match_fields({"user_id": True}) is None


def test_scope_check_matches_host_port_and_path(tmp_path):
    i = inv(tmp_path)
    assert i.is_in_scope("http", "127.0.0.1:8001", "/anything")
    assert not i.is_in_scope("http", "127.0.0.1:8002", "/anything")
    assert not i.is_in_scope("http", "", "/")


# ----------------------------------------------------- real target configs
TARGETS = ("tenantdesk", "shopflow", "custom", "crAPI")


def shipped(target):
    return load_inventory(ROOT / "config" / target / "inventory.yaml", expected_target=target)


def test_shipped_inventories_resolve_lab_tokens():
    cases = {
        "tenantdesk": ("tok_alice_1337_1", "alice", "admin", "acme"),
        "shopflow": ("tok_cathy_1337_3", "cathy", "customer", "acme-shop"),
    }
    for target, (token, label, role, tenant) in cases.items():
        i = shipped(target)
        assert i.resolve_actor({"Authorization": f"Bearer {token}"}) == label
        assert (i.actor(label).role, i.actor(label).tenant) == (role, tenant)
        assert i.resolve_actor({}) == ANONYMOUS
        assert i.resolve_actor("tok_nobody_1337_1") == UNKNOWN
        assert len(i.actors) == 8  # 7 users + anonymous


def test_custom_tokens_are_opaque_so_they_resolve_only_once_bound():
    i = shipped("custom")
    assert len(i.actors) == 8
    token = "lab.Zx9-not-a-real-token-1234567890abcdefghij"
    assert i.resolve_actor(token) == UNKNOWN  # random token: no identity in its format
    login = {"Token": token, "TokenType": "Bearer", "ActorID": "actor-support-a", "Role": "Support"}
    label = i.match_fields(login)
    assert label == "support-a"
    i.bind_credential(token, label)
    assert i.resolve_actor({"Authorization": f"Bearer {token}"}) == "support-a"
    assert (i.actor("support-a").role, i.actor("support-a").tenant) == ("support", "tenant-a")


def test_crapi_jwt_sub_is_the_account_email():
    i = shipped("crAPI")
    for email, label in (("test@example.com", "owner_a"), ("crapi-seed-user-b@example.com", "user_b")):
        assert i.resolve_actor({"Authorization": f"Bearer {jwt({'sub': email})}"}) == label
    assert i.resolve_actor({"Authorization": f"Bearer {jwt({'sub': 'stranger@example.com'})}"}) == UNKNOWN


def test_shipped_inventory_hosts_match_gateway_scope():
    import yaml

    for target in TARGETS:
        gw = yaml.safe_load((ROOT / "config" / target / "gateway.yaml").read_text(encoding="utf-8"))
        assert shipped(target).in_scope_hosts() == sorted(gw["scope"]["in_scope_hosts"]), target


def test_shipped_inventories_hold_no_secrets():
    for target in TARGETS:
        text = (ROOT / "config" / target / "inventory.yaml").read_text(encoding="utf-8")
        assert "pw-" not in text and "lab-only-synthetic-key" not in text and "eyJ" not in text
