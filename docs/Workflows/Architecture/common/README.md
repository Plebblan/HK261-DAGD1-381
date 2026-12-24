# 1. `common` (L0) [CORE]

[Architecture index](../../architecture_indepth.md)

| File | Content | Note |
|---|---|---|
| `types.py` | `GatewayRequest`, `VerdictRecord` | frozen dataclasses |
| `hashing.py` | `sha256_hex`, canonical fingerprint, response hash | raw-body hash before redaction |
| `redaction.py` | `redact_payload`, `redact_log_text` | credential keys, JWTs, cookies, body labels |
| `ids.py` | event/run id generation | caller assigns `event_id` (idempotent append) |
| `config.py` | load and validate the configuration file ([§12](../configuration.md)) | `undocumented_policy` required; fails closed |
| `logging.py` | per-target, per-component rotating logs, redaction filter | most recent run only |

Rules: dependency-free; the only package every other module may import. Logs are for debugging; evidence is the `events` table.
Planning: verify `redact_payload` against the test suite and add the hash-before-redact test before any capture.
