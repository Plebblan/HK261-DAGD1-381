# 3. `spec/loader` [CORE]

[Architecture index](../../architecture_indepth.md)

**Loader.** OpenAPI 3.x JSON/YAML → `NormalizedSpec` / `NormalizedOperation` (operation_id, method, route template, parameters, request body, response schemas, servers, security, tags). Local `$ref` only; external refs, cyclic aliases and duplicate keys fail closed; recursive schemas stay finite.
