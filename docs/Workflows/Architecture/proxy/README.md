# 5.1 Normalizer (`src/proxy/normalizer.py`)

[Architecture index](../../architecture_indepth.md)
Pure, syntax-only, fails closed; makes no allowlist decision.
- Canonicalize: lowercase scheme/host, strip default port, reject userinfo, uppercase method, lowercase header names, reject conflicting `Content-Length`/`Transfer-Encoding`.
- Path: reject dot segments, encoded variants, null bytes, control characters instead of rewriting (a non-canonical match is a bypass); result is a `blocked` event with reason `non_canonical`.
- Hashes (raw-body hash, canonical fingerprint) computed here, before redaction.
