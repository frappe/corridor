import logging
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import patch
from urllib.parse import urlencode

import frappe
import frappe.app
from frappe.handler import run_doc_method
from frappe.utils import add_to_date, now_datetime
from test_host import key
from werkzeug.test import Client
from werkzeug.wrappers import Request, Response

from internal_vpn.host import WireGuard
from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

SITES = os.environ.get("VPN_TEST_SITES_PATH")
SITE = os.environ.get("VPN_TEST_SITE")
MODULE = "internal_vpn.internal_vpn.doctype.vpn_network.vpn_network"
MANAGER = "vpn-manager@example.test"
ENGINEER = "vpn-engineer@example.test"
OTHER = "vpn-other@example.test"
HUB = "vpn-hub@example.test"
SPOKE = "vpn-spoke@example.test"
ROLES = {
    MANAGER: "VPN Manager",
    ENGINEER: "VPN Engineer",
    OTHER: "VPN Engineer",
    HUB: "VPN Host",
    SPOKE: "VPN Host",
}


@unittest.skipUnless(SITES and SITE, "Requires an isolated VPN test site")
class MembershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        wakeup = patch.object(VPNNetwork, "enqueue_hub_apply")
        cls.wakeup = wakeup.start()
        cls.addClassCleanup(wakeup.stop)
        frappe.init(SITE, sites_path=SITES)
        if not frappe.conf.get("internal_vpn_test_site"):
            frappe.destroy()
            raise RuntimeError("Refusing to reset a site without internal_vpn_test_site=1")
        frappe.connect()
        frappe.set_user("Administrator")
        frappe.flags.mute_emails = True
        for email, role in ROLES.items():
            if not frappe.db.exists("User", email):
                frappe.get_doc(
                    {
                        "doctype": "User",
                        "email": email,
                        "first_name": email.split("@")[0],
                        "send_welcome_email": 0,
                        "roles": [{"role": role}],
                    }
                ).insert()
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep

    @classmethod
    def tearDownClass(cls):
        frappe.destroy()

    def setUp(self):
        frappe.set_user("Administrator")
        frappe.db.rollback()
        for doctype in ("VPN Access", "VPN Device", "VPN Server"):
            frappe.db.delete(doctype)
            frappe.db.delete("DocShare", {"share_doctype": doctype})
        frappe.db.set_single_value(
            "VPN Network",
            {
                "subnet": None,
                "hub": None,
                "hub_endpoint": None,
                "revision": 0,
                "hub_digest": None,
                "stale_minutes": 5,
                "access_control": 0,
                "vpn_only_desk": 0,
                "onboarding_minutes": 30,
                "guest_requests": "Log",
            },
        )
        for email in (ENGINEER, OTHER, HUB, SPOKE):
            user = frappe.get_doc("User", email)
            user.enabled = 1
            user.set("roles", [{"role": ROLES[email]}])
            user.save()
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep
        self.save_network(subnet="100.100.64.0/24")
        self.hub = self.server(HUB, key(1))
        self.save_network(hub=self.hub.name, hub_endpoint="192.0.2.1:51820")
        self.wakeup.reset_mock()

    def tearDown(self):
        frappe.db.rollback()
        frappe.set_user("Administrator")

    @staticmethod
    def act(actor, action):
        """Run one request as `actor`: a fresh transaction, committed like Frappe does after a POST."""
        frappe.db.rollback()
        frappe.set_user(actor)
        try:
            result = action()
            frappe.db.commit()
            return result
        except Exception:
            frappe.db.rollback()
            raise

    def save_network(self, actor=MANAGER, **values):
        def save():
            network = frappe.get_doc("VPN Network")
            network.update(values)
            network.save()
            return network

        return self.act(actor, save)

    def server(self, user, public_key, label="service"):
        doc = {"doctype": "VPN Server", "label": label, "user": user, "public_key": public_key}
        return self.act(MANAGER, lambda: frappe.get_doc(doc).insert())

    def device(self, public_key=None, actor=ENGINEER):
        doc = {"doctype": "VPN Device", "label": "laptop", "public_key": public_key or key(3)}
        return self.act(actor, lambda: frappe.get_doc(doc).insert())

    def update(self, doctype, name, actor=MANAGER, **values):
        def save():
            doc = frappe.get_doc(doctype, name)
            doc.update(values)
            doc.save()
            return doc

        return self.act(actor, save)

    def call(self, actor, doctype, name, method, http_method="POST", **args):
        def run():
            frappe.local.request = Request.from_values(method=http_method)
            frappe.local.form_dict = frappe._dict()
            frappe.local.response = frappe._dict(docs=[])
            run_doc_method(method, dt=doctype, dn=name, args=args)
            return frappe.response.message

        return self.act(actor, run)

    def hub_configuration(self, actor=HUB):
        return self.call(actor, "VPN Server", self.hub.name, "get_configuration")

    @staticmethod
    def revision():
        frappe.db.rollback()
        return frappe.db.get_single_value("VPN Network", "revision")

    @contextmanager
    def http(self, **options):
        """A WSGI client for this site; the test's own connection is restored afterwards."""
        frappe.destroy()
        try:
            with patch("frappe.app._site", SITE), patch("frappe.app._sites_path", SITES):
                yield Client(frappe.app.application, Response, **options)
        finally:
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()

    @staticmethod
    def api_headers(user):
        frappe.set_user("Administrator")
        doc = frappe.get_doc("User", user)
        doc.api_key, secret = frappe.generate_hash(length=16), frappe.generate_hash(length=32)
        doc.api_secret = secret
        doc.save()
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep
        return {"Authorization": f"token {doc.api_key}:{secret}"}

    def test_vpn_only_desk_keeps_staff_on_the_vpn(self):
        manager, engineer, host = (self.api_headers(user) for user in (MANAGER, ENGINEER, HUB))
        self.save_network(vpn_only_desk=1)
        path = "/api/method/frappe.auth.get_logged_user"
        public, vpn = {"X-Real-IP": "203.0.113.9"}, {"X-Real-IP": "100.100.64.9"}

        def status(headers, **extra):
            with (
                self.http(use_cookies=False) as client,
                client.get(path, headers={**headers, **extra}) as response,
            ):
                return response.status_code

        self.assertEqual(status(manager, **public), 403)
        self.assertEqual(status(manager, **public, **{"X-Forwarded-For": "100.100.64.9"}), 403)
        self.assertEqual(status(manager), 403)
        self.assertEqual(status(manager, **vpn), 200)
        realtime = "/api/method/frappe.realtime.get_user_info"
        with self.http(use_cookies=False) as client:
            with client.get(realtime, headers={**manager, **public}) as response:
                self.assertEqual(response.status_code, 200)
            smuggled = {"cmd": "frappe.auth.get_logged_user"}
            with client.post(realtime, headers={**manager, **public}, data=smuggled) as response:
                self.assertEqual(response.status_code, 403)
        self.assertEqual(status(host, **public), 200)
        self.assertEqual(status(engineer, **public), 200)
        self.device()
        self.assertEqual(status(engineer, **public), 200)
        with patch(f"{MODULE}.now_datetime", return_value=add_to_date(now_datetime(), minutes=31)):
            self.assertEqual(status(engineer, **public), 403)
            self.assertEqual(status(engineer, **vpn), 200)
        self.save_network(vpn_only_desk=0)
        self.assertEqual(status(manager, **public), 200)

    def test_sign_in_links_move_vpn_only_staff_to_the_vpn(self):
        self.save_network(vpn_only_desk=1)

        def open_link(user, address):
            key = frappe.generate_hash()
            frappe.cache.set_value(f"one_time_login_key:{key}", user, expires_in_sec=600)
            path = "/api/method/frappe.www.login.login_via_key"
            with self.http(use_cookies=False) as client:
                response = client.get(path, query_string={"key": key}, headers={"X-Real-IP": address})
                location, used = (
                    response.headers.get("Location", ""),
                    not frappe.cache.get_value(f"one_time_login_key:{key}"),
                )
                response.close()
            return key, location, used

        key, location, used = open_link(MANAGER, "203.0.113.9")
        self.assertEqual(
            location, f"http://{self.hub.address}/api/method/frappe.www.login.login_via_key?key={key}"
        )
        self.assertFalse(used)
        _, location, used = open_link(MANAGER, "100.100.64.9")
        self.assertTrue(used)
        self.assertNotIn(self.hub.address, location)
        _, location, used = open_link(ENGINEER, "203.0.113.9")
        self.assertTrue(used)

    def test_sign_in_is_email_link_only(self):
        settings = frappe.get_single("System Settings")
        self.assertTrue(settings.login_with_email_link and settings.disable_user_pass_login)
        with self.http(use_cookies=False) as client:
            with client.post("/api/method/login", json={"usr": "Administrator", "pwd": "admin"}) as response:
                self.assertEqual(response.status_code, 401)
            with client.get("/api/resource/VPN Device") as response:
                self.assertEqual(response.status_code, 403)

    def guest(self, method, path, cookies=None, **options):
        """One request as a guest: its status, Location, and whether the guest log got it."""
        records = []
        handler = logging.Handler()
        handler.emit = records.append
        logger = logging.getLogger(f"internal_vpn.guest-{SITE}")
        logger.addHandler(handler)
        try:
            with self.http(use_cookies=bool(cookies)) as client:
                for name, value in (cookies or {}).items():
                    client.set_cookie(name, value)
                with client.open(path, method=method, **options) as response:
                    return response.status_code, response.headers.get("Location", ""), bool(records)
        finally:
            logger.removeHandler(handler)

    def test_guests_reach_only_sign_in(self):
        frappe.cache.delete_keys("rl:")
        sign_up = "frappe.core.doctype.user.user.sign_up"
        allowed = [
            ("GET", "/login", {}, 200),
            ("GET", "/api/method/ping", {}, 200),
            ("GET", "/update-password", {}, 200),
            ("GET", "/website_script.js", {}, 200),
            ("POST", "/api/method/login", {"json": {"usr": "Administrator", "pwd": "admin"}}, 401),
            ("POST", "/", {"data": {"cmd": "frappe.www.login.send_login_link", "email": OTHER}}, 200),
            ("POST", "/api/method/frappe.www.login.send_login_link", {"data": {"email": OTHER}}, 200),
            ("GET", "/api/method/frappe.core.api.user_invitation.accept_invitation?key=bad", {}, 417),
            ("POST", "/api/method/logout", {}, 200),
            ("GET", "/api/resource/User", {"headers": {"Authorization": "token bad:bad"}}, 401),
        ]
        denied = [
            ("GET", "/desk/vpn-device?view=list", {}, 302),
            ("GET", "/", {}, 302),
            ("GET", "/assets/../desk", {}, 302),
            ("GET", "/private/files/x.txt", {}, 302),
            ("GET", "/api/method/frappe.realtime.get_user_info", {}, 403),
            ("GET", "/api/v2/method/ping", {}, 403),
            ("GET", "/api/resource/User", {}, 403),
            ("POST", f"/api/method/{sign_up}", {}, 403),
            ("POST", "/login", {"data": {"cmd": sign_up}}, 403),
            ("POST", "/", {"data": {"cmd": sign_up}}, 403),
            ("GET", "/login?cmd=frappe.realtime.get_user_info", {}, 403),
            ("POST", "/api/method/ping", {"json": {"cmd": sign_up}}, 403),
            ("GET", "/api/resource/User", {"headers": {"Authorization": "bad"}}, 403),
        ]
        self.save_network(guest_requests="Deny")
        for method, path, options, status in allowed + denied:
            with self.subTest(method=method, path=path, options=options):
                got, location, logged = self.guest(method, path, **options)
                self.assertEqual((got, logged), (status, (method, path, options, status) in denied))
                if status == 302:
                    self.assertEqual(location, "/login?" + urlencode({"redirect-to": path}))

        key = frappe.generate_hash()
        frappe.cache.set_value(f"one_time_login_key:{key}", ENGINEER, expires_in_sec=600)
        with self.http() as client:
            client.get("/api/method/frappe.www.login.login_via_key", query_string={"key": key}).close()
            with client.get("/api/method/frappe.auth.get_logged_user") as response:
                self.assertEqual(response.json["message"], ENGINEER)
            with client.get("/desk") as response:
                self.assertEqual(response.status_code, 200)

        self.save_network(guest_requests="Log")
        self.assertEqual(self.guest("GET", "/api/method/frappe.realtime.get_user_info")[::2], (200, True))
        self.assertEqual(self.guest("GET", "/login")[::2], (200, False))

    def new_server(self, label="atlas"):
        return self.act(MANAGER, lambda: frappe.get_doc({"doctype": "VPN Server", "label": label}).insert())

    def test_polling_and_revocation_leave_consistent_snapshots(self):
        service = self.server(SPOKE, key(2))
        device = self.device()
        stop = Event()
        polls = {HUB: [], SPOKE: []}

        def poll(actor, name):
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()
            try:
                while not stop.is_set():
                    # A conflicting change makes a poll fail; the host retries on its next run.
                    try:
                        polls[actor].append(self.call(actor, "VPN Server", name, "get_configuration"))
                    except frappe.QueryDeadlockError:
                        pass
            finally:
                frappe.destroy()

        def wait_for(condition):
            deadline = time.monotonic() + 30
            while not condition():
                self.assertLess(time.monotonic(), deadline, "Polls did not reach both sides of the change")
                time.sleep(0.05)

        def peers(snapshot):
            return [peer["address"] for peer in snapshot["peers"]]

        with ThreadPoolExecutor(max_workers=2) as pool:
            running = [pool.submit(poll, HUB, self.hub.name), pool.submit(poll, SPOKE, service.name)]
            try:
                wait_for(lambda: polls[HUB] and polls[SPOKE])
                self.retry(lambda: self.update("VPN Device", device.name, enabled=0))
                revision = self.revision()
                spoke_polls = len(polls[SPOKE])
                wait_for(
                    lambda: (
                        any(s["revision"] >= revision for s in polls[HUB]) and len(polls[SPOKE]) > spoke_polls
                    )
                )
            finally:
                stop.set()
                for future in running:
                    future.result(timeout=20)
        before = [snapshot for snapshot in polls[HUB] if snapshot["revision"] < revision]
        after = [snapshot for snapshot in polls[HUB] if snapshot["revision"] >= revision]
        self.assertTrue(before and after)
        self.assertTrue(all(device.address in peers(snapshot) for snapshot in before))
        self.assertTrue(all(device.address not in peers(snapshot) for snapshot in after))
        self.assertTrue(all(len(snapshot["peers"]) == 1 for snapshot in polls[SPOKE]))

    def test_host_tokens_reach_only_their_own_server_over_http(self):
        import internal_vpn.host

        other = self.new_server("cargo")
        frappe.set_user("Administrator")
        user = frappe.get_doc("User", HUB)
        user.api_key = frappe.generate_hash(length=16)
        user.api_secret = frappe.generate_hash(length=32)
        headers = {"Authorization": f"token {user.api_key}:{user.api_secret}"}
        user.save()
        cargo = frappe.get_doc("User", other.user)
        foreign = {"Authorization": f"token {cargo.api_key}:{cargo.get_password('api_secret')}"}
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep
        path = "/api/method/run_doc_method"
        payload = {"dt": "VPN Server", "dn": self.hub.name, "method": "get_configuration", "args": {}}
        with self.http() as client:
            with client.post(path, json=payload) as response:
                self.assertEqual(response.status_code, 403)
            with client.get(path, query_string={**payload, "args": "{}"}, headers=headers) as response:
                self.assertEqual(response.status_code, 403)
            with client.post(path, json=payload, headers=headers) as response:
                self.assertEqual(response.status_code, 200)
                snapshot = response.get_json()["message"]
            payload.update(
                method="report",
                args={
                    "revision": snapshot["revision"],
                    "success": True,
                    "digest": WireGuard.digest(snapshot),
                    "agent": WireGuard.agent_digest(),
                },
            )
            with client.post(path, json=payload, headers=headers) as response:
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.get_json()["message"]["accepted"])
            agent = {"dt": "VPN Server", "dn": self.hub.name, "method": "agent"}
            with client.get(path, query_string=agent, headers=headers) as response:
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_data(), Path(internal_vpn.host.__file__).read_bytes())
            with client.get(path, query_string=agent, headers=foreign) as response:
                self.assertEqual(response.status_code, 403)

    def test_concurrent_registration_allocates_distinct_addresses_and_revisions(self):
        revision = self.revision()
        barrier = Barrier(4)

        def register(number):
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()
            try:
                barrier.wait(timeout=10)
                return self.retry(lambda: self.device(key(number)))
            finally:
                frappe.destroy()

        with ThreadPoolExecutor(max_workers=4) as pool:
            devices = list(pool.map(register, range(10, 14)))
        self.assertEqual(len({device.address for device in devices}), 4)
        self.assertEqual(self.revision(), revision + 4)

    @staticmethod
    def retry(action, attempts=5):
        """Retry a request that lost a conflict, as a user or host would."""
        for attempt in range(attempts):
            try:
                return action()
            except frappe.QueryDeadlockError:
                if attempt == attempts - 1:
                    raise

    def report_hub(self):
        snapshot = self.hub_configuration()
        self.call(
            HUB,
            "VPN Server",
            self.hub.name,
            "report",
            revision=snapshot["revision"],
            success=True,
            digest=WireGuard.digest(snapshot),
            agent=WireGuard.agent_digest(),
        )

    # Frappe records no Version history under its own test runner (`ignore_version = frappe.in_test`).
    def test_membership_edits_use_native_versions_but_reports_do_not(self):
        device = self.device()
        self.update("VPN Device", device.name, actor=ENGINEER, public_key=key(4))
        versions = frappe.get_all(
            "Version", filters={"ref_doctype": "VPN Device", "docname": device.name}, fields=["owner", "data"]
        )
        self.assertTrue(
            any(
                v.owner == ENGINEER and ["public_key", key(3), key(4)] in frappe.parse_json(v.data).changed
                for v in versions
            )
        )
        count = frappe.db.count("Version")
        self.report_hub()
        self.assertEqual(frappe.db.count("Version"), count)
