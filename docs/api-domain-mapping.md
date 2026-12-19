# Incremental API Domain Mapping

**Status: owner-assisted utility.** This workflow stores API examples supplied by the project owner and compares them incrementally. It is not a stage in the automated pipeline and does not change `deps.json`, the frozen model, or probe generation.

## Goal

Build a human-reviewable map of data domains from concrete API request and response examples. Each domain has a stable key chosen by the owner (for example, `report`, `user`, or `trip`). When a new GET API is added, extract its fields and compare them with fields already recorded under that and other domain keys. Return ranked correlations with the evidence behind each rank.

The map is an aid for understanding producer-consumer relationships and planning test data. A high-ranked correlation is still a candidate until an API contract, example value flow, or explicit owner confirmation supports the binding.

## Submission format

For each API, provide:

```yaml
domain_key: report
method: GET
path: /reports/{report_id}
request:
  path_params:
    report_id: "rpt-1042"
  query: {}
  headers: {}
  body: null
response:
  status: 200
  headers:
    content-type: application/json
  body:
    id: "rpt-1042"
    producer_name: "Alex"
```

Use representative values and preserve the payload's nesting and field names. Omit credentials and replace authorization/session values with placeholders. The `domain_key` is the primary grouping key; method and path identify the API operation.

The input contains concrete payload values. The utility reads them to infer field types and example shapes, but the persistent registry stores only those shapes, not the scalar values themselves. For example:

```yaml
domain_key: report
method: GET
path: /reports/{report_id}
request:
  path_params:
    report_id: "rpt-1042"
  query: {}
  headers: {}
  body: null
response:
  status: 200
  headers:
    content-type: application/json
  body:
    id: "rpt-1042"
    producer_name: "Alex"
```

## Human-readable summary example

The compact review summary for a domain can look like this. Ranks are ordered within the source field's candidate matches; they remain candidates until payload flow or owner review confirms the relationship.

```yaml
domain: report
api: GET /reports/{report_id}
fields:
  response:
    - path: id
      type: string
    - path: producer_name
      type: string

correlations:
  - key: user
    field: producer_name
    matches:
      - target: user.name
        rank: 1
        confidence: candidate
        relation: domain_candidate
        reason: "Tên có vẻ liên quan; payload chưa chứng minh đây là cùng một giá trị"
```

This compact summary is a presentation format. The accumulated machine-readable registry at `docs/api-domain-map.yaml` additionally keeps API identifiers, field locations, example shapes, scores, and evidence for reproducibility.

## Incremental processing

For each submitted API:

1. Add the operation and its request/response field paths under its `domain_key`.
2. Record each field's location (`path`, `query`, `header`, `request.body`, or `response.body`), observed type, example shape, and any supplied description.
3. Compare its fields against the accumulated map. Consider name meaning, operation/path context, location, schema or observed type, and value examples. Do not infer a relationship from a shared word or matching string shape alone.
4. Rank response fields against request inputs and response fields from other operations. Mark a response-to-request match as `binding_candidate`; mark a response-to-response semantic match as `domain_candidate`.
5. Include a short explanation and confidence state with each rank.
6. Keep unresolved correlations visible as candidates; promote them to confirmed only when supported by explicit evidence or owner review.

Example correlation record:

```yaml
correlations:
  - source: report.response.body.producer_name
    target: user.response.body.name
    rank: 1
    confidence: candidate
    score: 0.74
    evidence:
      - "Both are string fields and their names suggest a person name."
    missing_evidence:
      - "No observed request shows one value flowing from the source to the target."
```

Ranks are local to the current map and are recalculated when APIs or evidence are added. Preserve the score's contributing evidence so that a high rank is reviewable rather than a black-box decision.

## Method coverage

GET is the initial supported input because its request and response examples expose read-side fields and identifiers. POST, PUT, PATCH, and DELETE entries remain placeholders until explicitly added to the workflow. A placeholder records the method/path and status `pending_examples`; it contributes no field correlations.

```yaml
operations:
  - method: POST
    path: /reports
    status: pending_examples
```

## Suggested accumulated record

Maintain one appendable YAML or JSON document with domains, operations, extracted fields, and ranked correlations. Do not overwrite prior examples when a new API arrives; add a new operation entry and recompute affected correlations deterministically. Keep source API identifiers on every extracted field so a rank can be traced back to the supplied request/response.

The implementation is `src/spec/analyzer/domain_map.py`; `scripts/update_api_domain_map.py` is its command-line entry point. Install its optional semantic dependency with `pip install -e '.[semantic]'`. The first run loads the configured Sentence Transformers model; subsequent field comparisons in the same process reuse cached embeddings. Example invocation:

```sh
python scripts/update_api_domain_map.py \\
  --input /path/to/get-report.yaml \\
  --registry docs/api-domain-map.yaml
```

The command upserts the API by `(domain_key, method, path)`, extracts field paths and types, stores only example shapes (not scalar payload values), recomputes ranked response-to-request and response-to-response candidates, and writes the accumulated YAML registry. It prints a compact summary in the `domain` / `api` / `fields` / `correlations` / `matches` shape shown above. Non-GET methods are recorded as `pending_examples` placeholders and add no field candidates. The current scorer uses embedding similarity as the main signal, with type compatibility and example shape as supporting signals; the score is a review rank, not a confirmed binding.

To retrieve saved candidates by domain from Python, call `get_domain_correlations`:

```python
from src.spec.analyzer.domain_map import get_domain_correlations

matches = get_domain_correlations("report")
outgoing = matches["outgoing"]  # report response fields and their ranked matches
incoming = matches["incoming"]  # other domains whose candidates target report
```

Pass `registry_path="path/to/api-domain-map.yaml"` when the map is stored somewhere other than the default `docs/api-domain-map.yaml`.

## Boundary with the automated tester

The current analyzer builds dependency hints from OpenAPI links, compatible field names/types, and exact values observed flowing through HAR (`src/spec/analyzer/deps.py`). This assisted mapping is a separate, owner-reviewed input until an explicit integration is designed. It must not be treated as ground truth or silently promoted into `model_vN`. Any later integration should preserve provenance, confidence, and the evidence for each binding.
