"""Record a HAR 1.2 of ordinary, permitted use of TenantDesk or ShopFlow.

Every account only does what its role allows; nothing here probes access control.
Start the app with all flaws off, then:
    python record_lab_har.py tenantdesk http://127.0.0.1:8001 tenantdesk.har
    python record_lab_har.py shopflow   http://127.0.0.1:8002 shopflow.har
The accounts and passwords are the lab's synthetic ones.
"""
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ENTRIES = []


class User:
    def __init__(self, base, name):
        self.base, self.token = base, None
        self.me = self.call("POST", "/auth/login", {"username": name, "password": f"pw-{name}"})
        self.token = self.me["token"]

    def call(self, method, path, body=None):
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        started, clock = datetime.now(timezone.utc), time.perf_counter()
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as r:
                status, reason, got, raw = r.status, r.reason, list(r.headers.items()), r.read()
        except urllib.error.HTTPError as e:
            raise SystemExit(f"{method} {path} -> {e.code} {e.read()[:200]!r}; the recording must only contain permitted use")
        ms = (time.perf_counter() - clock) * 1000
        pairs = lambda items: [{"name": k, "value": v} for k, v in items]
        req = {"method": method, "url": self.base + path, "httpVersion": "HTTP/1.1", "cookies": [], "headers": pairs(headers.items()),
               "queryString": [], "headersSize": -1, "bodySize": len(data or b"")}
        if data:
            req["postData"] = {"mimeType": "application/json", "text": data.decode()}
        ENTRIES.append({"startedDateTime": started.isoformat(), "time": ms, "request": req,
                        "response": {"status": status, "statusText": reason, "httpVersion": "HTTP/1.1", "cookies": [], "headers": pairs(got),
                                     "content": {"size": len(raw), "mimeType": "application/json", "text": raw.decode()},
                                     "redirectURL": "", "headersSize": -1, "bodySize": len(raw)},
                        "cache": {}, "timings": {"send": 0, "wait": ms, "receive": 0}})
        return json.loads(raw)


def tenantdesk(base):
    for admin, agent, members in (("alice", "adam", ("amy", "ann")), ("gina", "greg", ("gus",))):
        boss, support = User(base, admin), User(base, agent)
        for name in members:
            user = User(base, name)
            user.call("GET", "/users/me")
            user.call("GET", "/tickets")
            ticket = user.call("POST", "/tickets", {"title": f"{name} cannot print", "body": "The printer on floor 2 is offline.", "priority": "normal"})
            user.call("GET", f"/tickets/{ticket['id']}")
            user.call("POST", f"/tickets/{ticket['id']}/comments", {"body": "It started this morning."})
            user.call("GET", f"/tickets/{ticket['id']}/comments")
            support.call("GET", "/tickets")
            support.call("GET", f"/tickets/{ticket['id']}")
            support.call("POST", f"/tickets/{ticket['id']}/assign", {"assignee_id": support.me["user_id"]})
            support.call("POST", f"/tickets/{ticket['id']}/transition", {"to": "in_progress"})
            support.call("POST", f"/tickets/{ticket['id']}/transition", {"to": "resolved"})
            user.call("POST", f"/tickets/{ticket['id']}/transition", {"to": "closed"})
            user.call("GET", "/documents")
            doc = user.call("POST", "/documents", {"title": f"{name} how-to", "content": "Steps to reset the printer.", "visibility": "tenant"})
            user.call("GET", f"/documents/{doc['id']}")
            user.call("PUT", f"/documents/{doc['id']}", {"content": "Steps to reset the printer, revised."})
            user.call("POST", f"/documents/{doc['id']}/share", {"user_id": support.me["user_id"]})
            user.call("POST", f"/documents/{doc['id']}/submit")
            support.call("POST", f"/documents/{doc['id']}/approve")
        for user, label in ((support, agent), (boss, admin)):
            user.call("GET", "/users/me")
            user.call("GET", "/users")
            ticket = user.call("POST", "/tickets", {"title": f"{label} laptop request", "body": "Replacement needed.", "priority": "low"})
            user.call("GET", f"/tickets/{ticket['id']}")
            doc = user.call("POST", "/documents", {"title": f"{label} notes", "content": "Draft.", "visibility": "private"})
            user.call("GET", f"/documents/{doc['id']}")
        boss.call("GET", "/tickets")
        boss.call("GET", "/documents")
        new = boss.call("POST", "/users", {"username": f"new-{admin}", "role": "member", "display_name": "New Hire"})
        boss.call("GET", f"/users/{new['id']}")
        boss.call("GET", "/admin/audit")


def shopflow(base):
    for admin, staff, customers, coupon in (("olga", "sam", ("cathy", "carl"), "SPRING5"), ("greta", "steve", ("chris",), "SUMMER5")):
        boss, clerk = User(base, admin), User(base, staff)
        boss.call("GET", "/me")
        boss.call("GET", "/products")
        for user, label in ((boss, admin), (clerk, staff)):
            user.call("POST", "/products", {"name": f"{label} notebook", "price": 1200, "cost_price": 500, "stock": 40})
        boss.call("POST", "/coupons", {"code": coupon, "percent": 5, "max_uses": 10})
        boss.call("GET", "/coupons")
        for name in customers:
            user = User(base, name)
            user.call("GET", "/me")
            product = user.call("GET", "/products")[0]
            order = user.call("POST", "/orders", {"items": [{"product_id": product["id"], "qty": 1}], "address": f"{name}, 1 Synthetic St"})
            path = f"/orders/{order['id']}"
            user.call("GET", "/orders")
            user.call("GET", path)
            user.call("PATCH", path, {"address": f"{name}, 2 Synthetic St"})
            user.call("POST", f"{path}/apply-coupon", {"code": coupon})
            user.call("POST", f"{path}/pay")
            user.call("GET", f"{path}/invoice")
            clerk.call("GET", "/orders")
            clerk.call("GET", path)
            clerk.call("POST", f"{path}/ship")
            clerk.call("POST", f"{path}/deliver")
            refund = user.call("POST", f"{path}/refund", {"amount": 100, "reason": "Damaged cover"})
            user.call("GET", f"/refunds/{refund['id']}")
            boss.call("POST", f"/refunds/{refund['id']}/approve")
            # The basket is refilled last, so the newest order body in the HAR is a plain valid one.
            user.call("POST", "/orders", {"items": [{"product_id": product["id"], "qty": 2}], "address": f"{name}, 1 Synthetic St"})
        clerk.call("GET", "/me")
        boss.call("GET", "/orders")
        boss.call("GET", "/reports/sales")


if __name__ == "__main__":
    app, base, out = sys.argv[1:4]
    {"tenantdesk": tenantdesk, "shopflow": shopflow}[app](base.rstrip("/"))
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"log": {"version": "1.2", "creator": {"name": "record_lab_har", "version": "1"}, "entries": ENTRIES}}, f, indent=1)
    print(f"{out}: {len(ENTRIES)} exchanges")
