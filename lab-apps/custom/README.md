# Inlanefreight API mock and custom authorization range

This folder contains the FastAPI/MongoDB mock target. The root compose file is
`../docker-compose.yml`; run commands from `lab-apps/`:

```sh
docker compose up --build -d
```

The API is available on `http://localhost:8000`. See [BACKEND_API.md](BACKEND_API.md)
for seeded sign-in accounts and API examples.

## Cyber Range

The app-specific model, policy, state graph, flaw catalog, seed objects, ground
truth, workflows, and traces are under `app/cyber-range/`. Ground truth follows
the shared F1–F5 taxonomy and contains 30 planted cases plus 8 benign cases.
Planted vulnerability flags are disabled by default.

`docs/openapi.json` documents the API routes and lab-only workflow-simulator
routes.

RunTrace replays a fixed, ordered scenario. For this workflow it sends requests
to the API through Burp's existing HTTP Proxy listener; it does not use the
Safety Gateway or require a generated allowlist.

With the API running, make sure Burp Suite's built-in Proxy listener is running on
`127.0.0.1:8080`. From the repository root, run a scenario from
`lab-apps/custom/app/`:

```sh
cd lab-apps/custom/app
python runtrace.py \
  --scenario cyber-range/traces/usecases/workflow-invoice-payment.json \
  --rso cyber-range/model/rso.yaml \
  --evidence /tmp/invoice-payment-capture.json \
  --target-url http://127.0.0.1:8000 \
  --burp-proxy http://127.0.0.1:8080
```

The target and listener default to those URLs, so the last two options may be
omitted when using the default ports. Both URLs must be loopback HTTP URLs with
explicit ports. Requests appear in Burp's HTTP history; export the HAR from
Burp when the capture is complete. RunTrace does not export a HAR itself.

RunTrace writes redacted JSON evidence to the path passed with `--evidence`
(default: `runtrace_evidence.json`). `--dry-run` exercises the scenario without
sending requests; it does not test Burp capture.

Each use case in `app/cyber-range/traces/usecases/` is an ordered interaction
example. Screen names are conceptual labels because this mock range has no
browser frontend. Scenarios that change state should start from a clean seed
before replay.

For the taxonomy and coverage contract, see
[`../../docs/GroundTruth_Metrics_Coverage.md`](../../docs/GroundTruth_Metrics_Coverage.md).
