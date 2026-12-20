"""Record a HAR of ordinary, permitted use of the custom app (flaws off).

Standard library only. Each actor signs in and does what its role is allowed to
do: list and read its own resources, create/edit its own, run valid workflow
transitions, and for suppliers/support the invoice, payout, review and ticket
flows. Every exchange must be 2xx/3xx or an expected validation code; an
unexpected status aborts, so the HAR only ever contains legitimate behaviour.
"""
import json, sys, time, urllib.request as u
from datetime import datetime, timezone

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
OUT = sys.argv[2] if len(sys.argv) > 2 else "custom.har"
entries = []

def call(method, path, token=None, body=None, ok=(200, 201)):
    h = {"Accept": "application/json"}
    if token: h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    started = datetime.now(timezone.utc).isoformat()
    t0 = time.time()
    req = u.Request(BASE + path, data=data, headers=h, method=method)
    try:
        r = u.urlopen(req); status = r.status; rbody = r.read()
    except u.HTTPError as e:
        status = e.code; rbody = e.read()
    ms = round((time.time() - t0) * 1000, 2)
    req_headers = [{"name": k, "value": v} for k, v in h.items()]
    post = {"mimeType": "application/json", "text": json.dumps(body)} if body is not None else None
    entry = {
        "startedDateTime": started, "time": ms,
        "request": {"method": method, "url": BASE + path, "httpVersion": "HTTP/1.1",
                    "headers": req_headers, "queryString": [], "cookies": [],
                    "headersSize": -1, "bodySize": len(data) if data else 0,
                    **({"postData": post} if post else {})},
        "response": {"status": status, "statusText": "", "httpVersion": "HTTP/1.1",
                     "headers": [{"name": "content-type", "value": "application/json"}],
                     "cookies": [], "content": {"size": len(rbody), "mimeType": "application/json",
                     "text": rbody.decode("utf-8", "replace")}, "redirectURL": "",
                     "headersSize": -1, "bodySize": len(rbody)},
        "cache": {}, "timings": {"send": 0, "wait": ms, "receive": 0},
    }
    entries.append(entry)
    if status not in ok:
        raise SystemExit(f"ABORT {method} {path} -> {status}: {rbody[:200]!r}")
    try:
        return json.loads(rbody) if rbody else {}
    except json.JSONDecodeError:
        return {}

def login(email):
    r = call("POST", "/__lab/auth/token", body={"Email": email, "Password": "lab123"})
    return r["Token"]

# --- sign in every actor
A = {k: login(f"{k}@lab.test") for k in
     ["customer-a", "customer-a2", "customer-b", "support-a", "admin-a", "supplier-a", "supplier-b"]}

# --- customers: list + read their own resources
call("GET", "/lab/v1/resources", A["customer-a"])
call("GET", "/lab/v1/resources?resource_type=order", A["customer-a"])
for oid in ("doc-a-001", "order-a-001", "ticket-a-001"):
    call("GET", f"/lab/v1/resources/{oid}", A["customer-a"])
call("GET", "/lab/v1/resources/doc-a-002", A["customer-a2"])
call("GET", "/lab/v1/resources", A["customer-b"])
call("GET", "/lab/v1/resources/doc-b-001", A["customer-b"])
call("GET", "/lab/v1/resources/order-b-001", A["customer-b"])
# admin + support read
call("GET", "/lab/v1/resources", A["admin-a"])
call("GET", "/lab/v1/resources/ticket-a-001", A["support-a"])
# --- customer edits an allowed presentation field on own doc
call("PATCH", "/lab/v1/resources/doc-a-001", A["customer-a"], body={"Properties": {"title": "My document"}})
# --- valid workflow: support assigns then closes a ticket; owner reads back
call("POST", "/lab/v1/resources/ticket-a-001/actions/assign", A["support-a"], body={}, ok=(200, 409))
call("POST", "/lab/v1/resources/ticket-a-001/actions/close", A["support-a"], body={}, ok=(200, 409))
# --- valid order return flow then admin approve
call("POST", "/lab/v1/resources/order-a-001/actions/request_return", A["customer-a"], body={}, ok=(200, 409))
call("POST", "/lab/v1/resources/order-a-001/actions/approve_refund", A["admin-a"], body={}, ok=(200, 409))
# --- admin runs its own admin actions (the allowed baseline for F2)
call("POST", "/lab/v1/admin/actions/archive", A["admin-a"], body={})
call("POST", "/lab/v1/admin/actions/export", A["admin-a"], body={})
# --- invoices (supplier owns; admin approves/pays) -- undocumented routes
call("GET", "/lab/v1/invoices", A["supplier-a"])
call("GET", "/lab/v1/invoices/invoice-a-001", A["supplier-a"])
call("PATCH", "/lab/v1/invoices/invoice-a-001", A["supplier-a"], body={"LineItems": [{"d": "x", "amt": 10}]})
call("POST", "/lab/v1/invoices/invoice-a-002/submit", A["supplier-a"], body={}, ok=(200, 409))
call("POST", "/lab/v1/invoices/invoice-a-002/approve", A["admin-a"], body={}, ok=(200, 409))
call("POST", "/lab/v1/invoices/invoice-a-002/pay", A["admin-a"], body={}, ok=(200, 409))
call("GET", "/lab/v1/invoices/invoice-a-001/history", A["supplier-a"])
call("GET", "/lab/v1/invoices", A["supplier-b"])
# --- payouts (admin only) -- undocumented
call("GET", "/lab/v1/payouts", A["admin-a"])
call("GET", "/lab/v1/payouts/payout-a-001", A["admin-a"])
call("GET", "/lab/v1/payouts/payout-a-001/history", A["admin-a"])
# --- reviews (customer who owns a delivered order) -- undocumented
call("GET", "/lab/v1/orders/order-a-001/reviews", A["customer-a"])
call("PATCH", "/lab/v1/reviews/review-a-001", A["customer-a"], body={"Rating": 5, "Comment": "good"}, ok=(200, 404))
# --- ticket escalation flow (support in own tenant) -- undocumented
call("POST", "/lab/v1/tickets/ticket-a-001/escalate", A["support-a"], body={}, ok=(200, 409))
call("GET", "/lab/v1/resources/ticket-a-001/history", A["support-a"])

har = {"log": {"version": "1.2", "creator": {"name": "record_custom_har", "version": "1.0"}, "entries": entries}}
open(OUT, "w").write(json.dumps(har, indent=2))
print(f"wrote {OUT}: {len(entries)} exchanges")
