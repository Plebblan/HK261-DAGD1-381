"""Send ordinary, permitted traffic to a lab app that has no UI, so a proxy can record it.

    python lab-apps/tools/recorder/runtrace.py shopflow --proxy http://127.0.0.1:8080

Apps: custom, tenantdesk, shopflow. Without --proxy the requests go straight to the app.
Every account only does what its role allows. To add traffic, add lines to the app's function.

From Burp to HAR: in HTTP history select the requests, "Save items" to an XML file, then
    python src/scripts/burp_to_har.py items.xml -o har/shopflow.har
"""
import argparse
import json
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

TARGETS = {
    "custom": "http://127.0.0.1:8000",
    "tenantdesk": "http://127.0.0.1:8001",
    "shopflow": "http://127.0.0.1:8002",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A followed redirect would leave the proxy, so a 3xx stops the run instead."""

    def redirect_request(self, *args):
        return None


# Proxy settings of the machine are ignored; only --proxy counts.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


class Client:
    """One app, reached directly or through a proxy."""

    def __init__(self, base, proxy=None):
        self.base = base
        self.proxy = urlsplit(proxy if "://" in proxy else f"http://{proxy}").netloc if proxy else None
        self.count = 0

    def send(self, method, path, body=None, token=None):
        """Send one request and return its JSON; stop the run if it is refused."""
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        if self.proxy:
            # Set on the request itself: ProxyHandler skips loopback hosts on some machines.
            request.set_proxy(self.proxy, "http")
        try:
            with OPENER.open(request, timeout=30) as response:
                status, raw = response.status, response.read()
            result = json.loads(raw)
        except urllib.error.HTTPError as error:
            raise SystemExit(f"{method} {path} -> {error.code} {error.read()[:200]!r}")
        except OSError as error:
            via = f"proxy {self.proxy} (is it running, with Intercept off?)" if self.proxy else self.base
            raise SystemExit(f"{method} {path}: no answer from {via}: {error}")
        except ValueError:
            raise SystemExit(f"{method} {path} -> {status}, but the body is not JSON: {raw[:200]!r}")
        self.count += 1
        print(f"{self.count:3} {status} {method} {path}")
        return result


class User:
    """A signed-in account."""

    def __init__(self, client, login_path, credentials, token_field):
        self.client = client
        self.session = client.send("POST", login_path, credentials)
        self.token = self.session[token_field]

    def get(self, path):
        return self.client.send("GET", path, token=self.token)

    def post(self, path, body=None):
        return self.client.send("POST", path, body, self.token)

    def put(self, path, body):
        return self.client.send("PUT", path, body, self.token)

    def patch(self, path, body):
        return self.client.send("PATCH", path, body, self.token)


def custom(client):
    def login(name):
        return User(client, "/__lab/auth/token", {"Email": f"{name}@lab.test", "Password": "lab123"}, "Token")

    customer, neighbour, outsider = login("customer-a"), login("customer-a2"), login("customer-b")
    support, admin = login("support-a"), login("admin-a")
    supplier, other_supplier = login("supplier-a"), login("supplier-b")
    resources, invoices = "/lab/v1/resources", "/lab/v1/invoices"

    customer.get(resources)
    customer.get(f"{resources}?resource_type=order")
    customer.get(f"{resources}/doc-a-001")
    customer.patch(f"{resources}/doc-a-001", {"Properties": {"title": "My document"}})
    neighbour.get(f"{resources}/doc-a-002")
    outsider.get(resources)
    outsider.get(f"{resources}/doc-b-001")
    outsider.get(f"{resources}/order-b-001")
    admin.get(resources)

    # The app cannot create orders or tickets, so these two flows only run on fresh seed data.
    order = customer.get(f"{resources}/order-a-001")
    if order["State"] == "delivered":
        customer.post(f"{resources}/order-a-001/actions/request_return")
        admin.post(f"{resources}/order-a-001/actions/approve_refund")
    else:
        print(f"    skipped the return of order-a-001: already {order['State']}, reseed the app to record it")
    customer.get(f"{resources}/ticket-a-001")
    ticket = support.get(f"{resources}/ticket-a-001")
    if ticket["State"] == "open":
        support.post(f"{resources}/ticket-a-001/actions/assign")
        support.post(f"{resources}/ticket-a-001/actions/close")
    else:
        print(f"    skipped the handling of ticket-a-001: already {ticket['State']}, reseed the app to record it")
    support.get(f"{resources}/ticket-a-001/history")

    admin.post("/lab/v1/admin/actions/archive")
    admin.post("/lab/v1/admin/actions/export")

    supplier.get(invoices)
    invoice = supplier.post(invoices, {"Amount": 120.0, "LineItems": [{"Sku": "sku-1", "Qty": 1, "UnitPrice": 120.0}]})
    path = f"{invoices}/{invoice['ID']}"
    supplier.get(path)
    supplier.patch(path, {"LineItems": [{"Sku": "sku-2", "Qty": 2, "UnitPrice": 60.0}]})
    supplier.post(f"{path}/submit")
    admin.post(f"{path}/approve")
    admin.post(f"{path}/pay")
    supplier.get(f"{path}/history")
    other_supplier.get(invoices)

    admin.get("/lab/v1/payouts")
    admin.get("/lab/v1/payouts/payout-a-001")
    admin.get("/lab/v1/payouts/payout-a-001/history")

    customer.get("/lab/v1/orders/order-a-001/reviews")
    customer.patch("/lab/v1/reviews/review-a-001", {"Rating": 5, "Comment": "good"})


def tenantdesk(client):
    def login(name):
        return User(client, "/auth/login", {"username": name, "password": f"pw-{name}"}, "token")

    for admin_name, agent_name, member_names in (("alice", "adam", ("amy", "ann")), ("gina", "greg", ("gus",))):
        admin, agent = login(admin_name), login(agent_name)
        for name in member_names:
            member = login(name)
            member.get("/users/me")

            member.get("/tickets")
            ticket = member.post("/tickets", {"title": f"{name} cannot print", "body": "The printer on floor 2 is offline.", "priority": "normal"})
            path = f"/tickets/{ticket['id']}"
            member.get(path)
            member.post(f"{path}/comments", {"body": "It started this morning."})
            member.get(f"{path}/comments")
            agent.get("/tickets")
            agent.get(path)
            agent.post(f"{path}/assign", {"assignee_id": agent.session["user_id"]})
            agent.post(f"{path}/transition", {"to": "in_progress"})
            agent.post(f"{path}/transition", {"to": "resolved"})
            member.post(f"{path}/transition", {"to": "closed"})

            member.get("/documents")
            document = member.post("/documents", {"title": f"{name} how-to", "content": "Steps to reset the printer.", "visibility": "tenant"})
            path = f"/documents/{document['id']}"
            member.get(path)
            member.put(path, {"content": "Steps to reset the printer, revised."})
            member.post(f"{path}/share", {"user_id": agent.session["user_id"]})
            member.post(f"{path}/submit")
            agent.post(f"{path}/approve")

        for user, name in ((agent, agent_name), (admin, admin_name)):
            user.get("/users/me")
            user.get("/users")
            ticket = user.post("/tickets", {"title": f"{name} laptop request", "body": "Replacement needed.", "priority": "low"})
            user.get(f"/tickets/{ticket['id']}")
            document = user.post("/documents", {"title": f"{name} notes", "content": "Draft.", "visibility": "private"})
            user.get(f"/documents/{document['id']}")

        admin.get("/tickets")
        admin.get("/documents")
        # Usernames are unique, so a timestamp lets the script run again on the same app.
        hire = admin.post("/users", {"username": f"new-{admin_name}-{time.time_ns()}", "role": "member", "display_name": "New Hire"})
        admin.get(f"/users/{hire['id']}")
        admin.get("/admin/audit")


def shopflow(client):
    def login(name):
        return User(client, "/auth/login", {"username": name, "password": f"pw-{name}"}, "token")

    for admin_name, staff_name, customer_names in (("olga", "sam", ("cathy", "carl")), ("greta", "steve", ("chris",))):
        admin, staff = login(admin_name), login(staff_name)
        admin.get("/me")
        staff.get("/me")
        admin.get("/products")
        for user, name in ((admin, admin_name), (staff, staff_name)):
            user.post("/products", {"name": f"{name} notebook", "price": 1200, "cost_price": 500, "stock": 40})
        # Coupon codes are unique, so a timestamp lets the script run again on the same app.
        coupon = f"SAVE{time.time_ns()}"
        admin.post("/coupons", {"code": coupon, "percent": 5, "max_uses": 10})
        admin.get("/coupons")

        for name in customer_names:
            customer = login(name)
            customer.get("/me")
            product = customer.get("/products")[0]
            order = customer.post("/orders", {"items": [{"product_id": product["id"], "qty": 1}], "address": f"{name}, 1 Synthetic St"})
            path = f"/orders/{order['id']}"
            customer.get("/orders")
            customer.get(path)
            customer.patch(path, {"address": f"{name}, 2 Synthetic St"})
            customer.post(f"{path}/apply-coupon", {"code": coupon})
            customer.post(f"{path}/pay")
            customer.get(f"{path}/invoice")
            staff.get("/orders")
            staff.get(path)
            staff.post(f"{path}/ship")
            staff.post(f"{path}/deliver")
            refund = customer.post(f"{path}/refund", {"amount": 100, "reason": "Damaged cover"})
            customer.get(f"/refunds/{refund['id']}")
            admin.post(f"/refunds/{refund['id']}/approve")
            # Ordered last, so the newest order body in the capture is a plain valid one.
            customer.post("/orders", {"items": [{"product_id": product["id"], "qty": 2}], "address": f"{name}, 1 Synthetic St"})

        admin.get("/orders")
        admin.get("/reports/sales")


SEQUENCES = {"custom": custom, "tenantdesk": tenantdesk, "shopflow": shopflow}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("app", choices=SEQUENCES)
    parser.add_argument("--proxy", help="proxy that records the traffic, e.g. http://127.0.0.1:8080")
    args = parser.parse_args()
    client = Client(TARGETS[args.app], args.proxy)
    SEQUENCES[args.app](client)
    print(f"{client.count} requests sent to {client.base}" + (f" through {client.proxy}" if client.proxy else " directly, not recorded"))


if __name__ == "__main__":
    main()
