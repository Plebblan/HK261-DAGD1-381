# 7. `ingest` (L2) [CORE, next]

[Architecture index](../../architecture_indepth.md)

**Adapters** (`src/ingest/`): each is a pure parser from one format to a common record `ImportedExchange` (method, URL, raw request, raw response, timestamp if present). A shared stage then computes the raw-body hash, redacts, attaches the actor, and stores the event with `origin=import`, verdict `imported`. Only the HAR adapter exists; the adapter interface keeps the shared stage format-independent. Format detected by content sniffing; unknown formats rejected.

**Steps:** defensive parse (size limit, no execution) → map each entry to an `operation_id` by template match (undocumented → null) → attribute actor via the inventory (fallback: one actor per file) → reject the file if lab-only headers (`x-lab-*`) are present → drop any `_fieldAccess` extension (only the system's own crawler trace is a D8 source; counted as `ignored_extension`) → hash, redact, store → when `crawler.enabled`, write `crawl_seeds.json`: per actor, GET entries answered with `text/html` plus HAR `pages[]`, in-scope hosts only, URLs matching `blocked_unsafe_tokens` or carrying `seed_drop_query_params` dropped, deduplicated by URL template, capped by `max_seed_urls`; no cookie, header or token is copied (DR38).

**Reports:** HAR coverage (operations, parameters, actors observed), unattributed entries, rejected entries. Operations with thin coverage get low-confidence tags and footprints downstream.

**KPIs:** imported events are excluded from oracle verdicts and from the forwarding and safety KPIs (DR9); they count toward HAR coverage and model inference.

**Ordering note:** manual or RunTrace capture mutates the app. Capture on a freshly seeded state where the environment allows it; otherwise record in the run record that the system starts from a post-capture state (no reset is assumed, DR11).

Tests: oversize HAR rejected; HAR with lab headers rejected; hash equals the unredacted body hash; idempotent re-import; unknown actor excluded from actor-specific inference; fixture HAR from each source (DevTools, Burp, recorder) to check export fidelity.
