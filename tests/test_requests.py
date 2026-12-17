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
import frappe.config
from frappe.utils import add_to_date, now_datetime
from frappe.utils.background_jobs import get_jobs
from test_host import key
from werkzeug.test import Client
from werkzeug.wrappers import Response

from corridor.corridor.checklist import ENTRANCE_SEEN
from corridor.corridor.doctype.vpn_network.test_vpn_network import (
    ENGINEER,
    HUB,
    MANAGER,
    OTHER,
    ROLES,
    SPOKE,
    VPNRequests,
)
from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork
from corridor.corridor.membership import Membership
from corridor.corridor.request_check import RequestCheck
from corridor.host import WireGuard

SITES = os.environ.get("VPN_TEST_SITES_PATH")
SITE = os.environ.get("VPN_TEST_SITE")


@unittest.skipUnless(SITES and SITE, "Requires an isolated VPN test site")
class MembershipTests(VPNRequests, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        frappe.init(SITE, sites_path=SITES)
        if not frappe.conf.get("corridor_test_site"):
            frappe.destroy()
            raise RuntimeError("Refusing to reset a site without corridor_test_site=1")
        frappe.connect()
        frappe.set_user("Administrator")
        frappe.flags.mute_emails = True
        for email, role in ROLES.items():
            if not frappe.db.exists("User", email):
                user = frappe.get_doc(
                    {
                        "doctype": "User",
                        "email": email,
                        "first_name": email.split("@")[0],
                        "send_welcome_email": 0,
                        "roles": [{"role": role}],
                    }
                )
                user.insert(set_name=email)  # Frappe 17 gives new users random IDs
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep

    @classmethod
    def tearDownClass(cls):
        # Frappe queues a Contact sync after User saves. Let the worker finish this site's jobs, or the next
        # suite's User saves conflict with them.
        try:
            for _ in range(60):
                if not get_jobs(site=SITE)[SITE]:
                    return
                time.sleep(1)
            raise AssertionError(f"Jobs still active on {SITE} after 60 seconds. Check the test worker.")
        finally:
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
                "vpn_only_log": 0,
                "onboarding_minutes": 30,
                "guest_requests": "Log",
                "retired_addresses": None,
                "https_entrance": 0,
                "desk_hostname": None,
                "desk_https": 0,
                "desk_served_name": None,
                "desk_certificate_expires": None,
                "desk_certificate_error": None,
                "desk_ca_certificate": None,
                "desk_ca_fingerprint": None,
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
    def set_exempt(user, exempt):
        frappe.set_user("Administrator")
        doc = frappe.get_doc("User", user)
        if exempt:
            doc.add_roles("VPN Exempt")
        else:
            doc.remove_roles("VPN Exempt")
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep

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
        frappe.cache.delete_value(ENTRANCE_SEEN)
        self.assertEqual(status(manager, **vpn), 200)
        self.assertTrue(frappe.cache.get_value(ENTRANCE_SEEN))
        from frappe.realtime import get_socketio_secret

        realtime = "/api/method/frappe.realtime.get_user_info"
        socket = {"X-Frappe-Socket-Secret": get_socketio_secret()}
        sid = self.visit(
            None, "/api/method/frappe.www.login.login_via_key", vpn, key=self.login_key(MANAGER)
        )[3]
        self.assertEqual(self.visit(sid, realtime, socket)[0], 200)
        self.assertEqual(self.visit(sid, realtime, {})[0], 403)
        with self.http(use_cookies=False) as client:
            for headers in ({**manager, **public}, {**manager, **socket}):
                with client.get(realtime, headers=headers) as response:
                    self.assertEqual(response.status_code, 403)
        with self.http() as client:
            client.set_cookie("sid", sid)
            smuggled = {"cmd": "frappe.auth.get_logged_user"}
            with client.post(realtime, headers=socket, data=smuggled) as response:
                self.assertEqual(response.status_code, 403)
        self.assertEqual(frappe.db.get_value("User", HUB, "user_type"), "System User")
        self.assertEqual(status(host, **public), 200)
        self.assertEqual(status(engineer, **public), 200)
        self.device()
        self.assertEqual(status(engineer, **public), 200)
        clock = "corridor.corridor.request_check.now_datetime"
        with patch(clock, return_value=add_to_date(now_datetime(), minutes=31)):
            self.assertEqual(status(engineer, **public), 403)
            self.assertEqual(status(engineer, **vpn), 200)
            self.set_exempt(ENGINEER, True)
            self.assertEqual(status(engineer, **public), 200)

        records = []
        handler = logging.Handler()
        handler.emit = records.append
        logger = logging.getLogger(f"corridor.staff-{SITE}")
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        self.save_network(vpn_only_log=1)
        self.assertEqual(status(manager, **public, **{"X-Forwarded-For": "100.100.64.9"}), 200)
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0].getMessage().startswith(MANAGER))
        self.assertTrue(records[0].getMessage().endswith(" from 203.0.113.9"))
        self.assertEqual(status(manager, **vpn), 200)
        self.assertEqual(len(records), 1)
        self.save_network(vpn_only_log=0)
        self.assertEqual(status(manager, **public), 403)
        self.save_network(vpn_only_desk=0)
        self.assertEqual(status(manager, **public), 200)

    def test_vpn_only_staff_off_the_vpn_are_sent_to_it(self):
        frappe.cache.delete_keys("rl:")  # every test request comes from one address
        public, vpn = {"X-Real-IP": "203.0.113.9"}, {"X-Real-IP": "100.100.64.9"}
        self.save_network(vpn_only_desk=1, onboarding_minutes=0)
        headers = {**self.api_headers(MANAGER), **public}
        status, location, _, _ = self.visit(None, "/desk/vpn-device", headers, view=1)
        self.assertEqual(status, 302)
        self.assertTrue(
            location.endswith("/use-vpn?" + urlencode({"redirect-to": "/desk/vpn-device?view=1"}))
        )

        # An engineer signed in on the public address before their first device, as in onboarding.
        signed_in = "/api/method/frappe.auth.get_logged_user"
        key_path = "/api/method/frappe.www.login.login_via_key"
        sid = self.visit(None, key_path, public, key=self.login_key(ENGINEER))[3]
        device = self.device()
        page = "/desk/vpn-device?view=1"
        status, _, body, _ = self.visit(sid, "/use-vpn", public, **{"redirect-to": page})
        self.assertEqual(status, 200)
        connected = "/use-vpn?" + urlencode({"redirect-to": page, "connected": 1})
        self.assertIn(f'href="{connected.replace("&", "&amp;")}"', body)
        refused = "Use the VPN to reach this site"
        self.assertIn(refused, self.visit(sid, signed_in, public)[2])
        self.assertIn('href="/logout"', body)
        body = self.visit(sid, "/use-vpn", public, **{"redirect-to": "other.example"})[2]
        relative = "/use-vpn?" + urlencode({"redirect-to": "/desk", "connected": 1})
        self.assertIn(f'href="{relative.replace("&", "&amp;")}"', body)

        for minutes in (-10, -1):
            frappe.db.set_value(
                "VPN Device", device.name, "last_handshake", add_to_date(now_datetime(), minutes=minutes)
            )
            frappe.db.commit()  # HTTP requests use other connections  # nosemgrep
            status, location, _, _ = self.visit(sid, "/use-vpn", public, **{"redirect-to": page})
            self.assertEqual(status, 200 if minutes == -10 else 302)
        self.assertTrue(location.startswith(f"http://{self.hub.address}{key_path}?"), location)
        self.assertNotIn(refused, self.visit(sid, signed_in, public)[2])
        _, location, _, sid = self.visit(None, location, vpn)
        self.assertEqual(location, page)
        self.assertEqual(self.visit(sid, signed_in, vpn)[2], f'{{"message":"{ENGINEER}"}}')

        frappe.db.set_value("VPN Device", device.name, "last_handshake", None)
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep
        for path in ("//evil.example", "/\t/evil.example"):  # browsers drop the tab
            sid = self.visit(None, key_path, vpn, key=self.login_key(ENGINEER))[3]
            query = {"redirect-to": path, "connected": 1}
            status, location, _, _ = self.visit(sid, "/use-vpn", public, **query)
            self.assertEqual(status, 302)
            self.assertIn("redirect-to=%2Fdesk&", location + "&")

        sid = self.visit(None, key_path, vpn, key=self.login_key(MANAGER))[3]
        self.assertEqual(self.visit(sid, "/logout", public)[0], 200)
        with self.http() as client:
            client.set_cookie("sid", sid)
            with client.post("/api/method/logout", headers=public) as response:
                self.assertEqual(response.status_code, 200)
        self.assertNotIn(sid, self.session_ids(MANAGER))

    def test_vpn_only_desk_signs_staff_out_once_its_save_commits(self):
        for user in (MANAGER, ENGINEER, HUB):
            self.add_session(user)
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep

        def fail_after_saving():
            frappe.get_doc("VPN Network").update({"vpn_only_desk": 1}).save()
            raise RuntimeError("a later step fails")

        with self.assertRaises(RuntimeError):
            self.act("Administrator", fail_after_saving)
        frappe.db.rollback()
        self.assertEqual(frappe.db.get_single_value("VPN Network", "vpn_only_desk"), 0)
        self.assertEqual(self.session_users(), {MANAGER, ENGINEER, HUB})

        self.save_network(actor="Administrator", vpn_only_desk=1, vpn_only_log=1)
        self.assertEqual(self.session_users(), {MANAGER, ENGINEER, HUB})
        self.save_network(actor="Administrator", vpn_only_log=0)
        self.assertEqual(self.session_users(), {ENGINEER, HUB})

        self.save_network(actor="Administrator", vpn_only_desk=0)
        self.add_session(MANAGER)
        frappe.db.commit()  # nosemgrep
        self.save_network(actor="Administrator", vpn_only_desk=1)
        self.assertEqual(self.session_users(), {ENGINEER, HUB})

    def test_sessions_from_the_onboarding_window_end_with_it(self):
        self.save_network(actor="Administrator", vpn_only_desk=1, onboarding_minutes=30)
        device = self.device()
        during, after = self.add_session(ENGINEER, minutes_ago=35), self.add_session(ENGINEER, minutes_ago=5)
        frappe.db.commit()  # delete_session commits too  # nosemgrep

        def end_sessions():
            RequestCheck(frappe.get_doc("VPN Network")).end_onboarding_sessions()

        self.act("Administrator", end_sessions)
        self.assertEqual(self.session_ids(ENGINEER), {during, after})
        frappe.db.set_value("VPN Device", device.name, "creation", add_to_date(now_datetime(), minutes=-40))
        frappe.db.commit()  # nosemgrep
        self.set_exempt(ENGINEER, True)
        self.act("Administrator", end_sessions)
        self.assertEqual(self.session_ids(ENGINEER), {during, after})
        self.set_exempt(ENGINEER, False)
        # Saving the switch would sign staff out itself.
        frappe.db.set_single_value("VPN Network", "vpn_only_log", 1)
        frappe.db.commit()  # nosemgrep
        self.act("Administrator", end_sessions)
        self.assertEqual(self.session_ids(ENGINEER), {during, after})
        frappe.db.set_single_value("VPN Network", "vpn_only_log", 0)
        frappe.db.commit()  # nosemgrep
        self.act("Administrator", end_sessions)
        self.assertEqual(self.session_ids(ENGINEER), {after})

    def test_ending_onboarding_sessions_takes_the_same_queries_for_more_engineers(self):
        self.save_network(actor="Administrator", vpn_only_desk=1, onboarding_minutes=30)

        def count_queries():
            frappe.db.commit()  # act starts with a rollback  # nosemgrep
            with patch.object(frappe.db, "sql", wraps=frappe.db.sql) as sql:
                self.act(
                    "Administrator",
                    lambda: RequestCheck(frappe.get_doc("VPN Network")).end_onboarding_sessions(),
                )
            return sql.call_count

        def end_sessions():
            frappe.db.delete("Sessions", {"sid": ("in", sids)})
            frappe.db.commit()  # nosemgrep

        counts, sids = [], []
        self.addCleanup(end_sessions)
        for public_key, engineer in ((key(5), ENGINEER), (key(6), OTHER)):
            device = self.device(public_key, actor=engineer)
            frappe.db.set_value(
                "VPN Device", device.name, "creation", add_to_date(now_datetime(), minutes=-40)
            )
            sids.append(self.add_session(engineer))
            counts.append(count_queries())
        self.assertEqual(counts[0], counts[1])
        self.assertIn(sids[1], self.session_ids(OTHER))

    def test_a_resend_after_a_cancel_elsewhere_sends_nothing(self):
        """MariaDB keeps a transaction's first snapshot for plain reads, so resend must lock the invitation."""
        from corridor.corridor.invitations import Invitations

        email = f"vpn-race-{frappe.generate_hash(length=6)}@example.test"
        mail = "frappe.core.doctype.user_invitation.user_invitation.UserInvitation.send_invitation_mail"
        with patch(mail):
            self.call(MANAGER, "VPN Network", "VPN Network", "invite_engineers", emails=email)
        name = frappe.db.get_value("User Invitation", {"email": email})  # this read fixes the snapshot

        def cancel():
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()
            try:
                with patch("frappe.sendmail"):
                    self.call(MANAGER, "VPN Network", "VPN Network", "cancel_invitation", invitation=name)
            finally:
                frappe.destroy()

        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(cancel).result(timeout=30)
        self.assertEqual(frappe.db.get_value("User Invitation", name, "status"), "Pending")
        with patch(mail) as resent, self.assertRaises(frappe.ValidationError):
            Invitations.resend(name)
        resent.assert_not_called()

    def test_a_cancel_waits_for_a_resend_in_progress(self):
        email = f"vpn-race-{frappe.generate_hash(length=6)}@example.test"
        mail = "frappe.core.doctype.user_invitation.user_invitation.UserInvitation.send_invitation_mail"
        with patch(mail):
            self.call(MANAGER, "VPN Network", "VPN Network", "invite_engineers", emails=email)
        name = frappe.db.get_value("User Invitation", {"email": email})
        sending, release = Event(), Event()

        def send(*args, **kwargs):
            sending.set()
            release.wait(timeout=20)

        def run(method):
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()
            try:
                self.call(MANAGER, "VPN Network", "VPN Network", method, invitation=name)
            finally:
                frappe.destroy()

        with (
            patch(mail, side_effect=send) as resent,
            patch("frappe.sendmail"),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            resend = pool.submit(run, "resend_invitation")
            self.assertTrue(sending.wait(timeout=20))
            cancel = pool.submit(run, "cancel_invitation")
            time.sleep(1)
            self.assertFalse(cancel.done())
            release.set()
            resend.result(timeout=30)
            cancel.result(timeout=30)
        resent.assert_called_once()
        frappe.db.rollback()
        self.assertEqual(frappe.db.get_value("User Invitation", name, "status"), "Cancelled")

    def test_teardown_fails_while_jobs_stay_active(self):
        try:
            with (
                patch(f"{__name__}.get_jobs", return_value={SITE: ["job"]}),
                patch("time.sleep") as sleep,
                self.assertRaisesRegex(AssertionError, "Jobs still active"),
            ):
                type(self).tearDownClass()
        finally:
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()
        self.assertEqual(sleep.call_count, 60)

    @staticmethod
    def add_session(user, minutes_ago=0):
        sid = frappe.generate_hash()
        sessions = frappe.qb.DocType("Sessions")
        data = frappe.as_json({"creation": str(add_to_date(now_datetime(), minutes=-minutes_ago))})
        frappe.qb.into(sessions).columns(
            sessions.sid, sessions.user, sessions.sessiondata, sessions.lastupdate, sessions.status
        ).insert(sid, user, data, now_datetime(), "Active").run()
        return sid

    @staticmethod
    def session_users():
        frappe.db.rollback()
        sessions = frappe.qb.DocType("Sessions")
        users = frappe.qb.from_(sessions).select(sessions.user).run(pluck=True)
        return set(users) & {MANAGER, ENGINEER, HUB}

    @staticmethod
    def session_ids(user):
        frappe.db.rollback()
        sessions = frappe.qb.DocType("Sessions")
        return set(
            frappe.qb.from_(sessions).select(sessions.sid).where(sessions.user == user).run(pluck=True)
        )

    def test_membership_sees_a_role_removed_after_its_transaction_began(self):
        """MariaDB keeps a transaction's first snapshot for plain reads, even after the network lock."""
        device = self.device()
        frappe.db.rollback()
        roles = {"parenttype": "User", "parent": ENGINEER, "role": "VPN Engineer"}
        self.assertTrue(frappe.db.get_value("Has Role", roles))  # this read fixes the snapshot

        def revoke():
            frappe.init(SITE, sites_path=SITES)
            frappe.connect()
            try:
                self.update("User", ENGINEER, actor="Administrator", roles=[])
            finally:
                frappe.destroy()

        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(revoke).result(timeout=30)
        self.assertTrue(frappe.db.get_value("Has Role", roles))
        members = Membership.load(VPNNetwork.load_locked()).members
        self.assertNotIn(device.name, members)

    def test_a_refused_role_change_or_enable_saves_nothing(self):
        atlas = self.server(SPOKE, key(2), label="atlas")
        self.device()
        self.grant(atlas.name)
        self.save_network(access_control=1)
        self.update("User", ENGINEER, actor="Administrator", roles=[])
        sid = self.add_session(ENGINEER)
        frappe.db.commit()  # session_ids reads after a rollback  # nosemgrep
        revision, role = self.revision(), [{"role": ROLES[ENGINEER]}]
        with (
            patch("corridor.corridor.membership.MAX_ACCESS_RULES", 0),
            self.assertRaisesRegex(frappe.ValidationError, "over the 0 it accepts"),
        ):
            self.update("User", ENGINEER, actor="Administrator", roles=role)
        self.assertIn(sid, self.session_ids(ENGINEER))
        self.assertEqual(frappe.db.get_value("User", ENGINEER, "user_type"), "Website User")
        self.assertEqual(self.revision(), revision)
        self.update("User", ENGINEER, actor="Administrator", roles=role)
        self.assertNotIn(sid, self.session_ids(ENGINEER))
        self.assertGreater(self.revision(), revision)

        self.update("User", ENGINEER, actor="Administrator", enabled=0)
        revision = self.revision()
        with (
            patch("corridor.corridor.membership.MAX_ACCESS_RULES", 0),
            self.assertRaisesRegex(frappe.ValidationError, "over the 0 it accepts"),
        ):
            self.update("User", ENGINEER, actor="Administrator", enabled=1)
        self.assertEqual(frappe.db.get_value("User", ENGINEER, "enabled"), 0)
        self.assertEqual(self.revision(), revision)
        self.update("User", ENGINEER, actor="Administrator", enabled=1)
        self.assertGreater(self.revision(), revision)

    @staticmethod
    def login_key(user):
        key = frappe.generate_hash()
        frappe.cache.set_value(f"one_time_login_key:{key}", user, expires_in_sec=600)
        return key

    def visit(self, sid, path, headers, **query):
        with self.http() as client:
            if sid:
                client.set_cookie("sid", sid)
            with client.get(path, query_string=query or None, headers=headers) as response:
                cookie = client.get_cookie("sid")
                return (
                    response.status_code,
                    response.headers.get("Location", ""),
                    response.get_data(as_text=True),
                    cookie.value if cookie else None,
                )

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
        # Frappe would send the new session to host_name; over the VPN it stays on the entrance.
        site_config = frappe.config.get_site_config
        public = {"host_name": "https://vpn.example.test"}
        with patch(
            "frappe.config.get_site_config",
            lambda *args, **kwargs: frappe._dict(site_config(*args, **kwargs), **public),
        ):
            _, location, used = open_link(MANAGER, "100.100.64.9")
        self.assertTrue(used)
        self.assertEqual(location, "/desk/vpn-device")
        _, location, used = open_link(ENGINEER, "203.0.113.9")
        self.assertTrue(used)
        self.save_network(vpn_only_log=1)
        _, location, used = open_link(MANAGER, "203.0.113.9")
        self.assertTrue(used)
        self.assertTrue(location.endswith("/desk/vpn-device"), location)
        self.assertNotIn(self.hub.address, location)

    def guest(self, method, path, cookies=None, **options):
        records = []
        handler = logging.Handler()
        handler.emit = records.append
        logger = logging.getLogger(f"corridor.guest-{SITE}")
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
            ("POST", "/api/method/login", {"json": {"usr": "Administrator", "pwd": "wrong"}}, 401),
            ("POST", "/api/method/frappe.www.login.send_login_link", {"data": {"email": OTHER}}, 200),
            ("GET", "/api/method/frappe.core.api.user_invitation.accept_invitation?key=bad", {}, 417),
            ("POST", "/api/method/logout", {}, 200),
            ("GET", "/api/resource/User", {"headers": {"Authorization": "token bad:bad"}}, 401),
            ("GET", "/corridor-desk-ca.crt", {}, 404),
        ]
        denied = [
            ("GET", "/desk/vpn-device?view=list", {}, 302),
            ("GET", "/", {}, 302),
            ("GET", "/assets/../desk", {}, 302),
            ("GET", "/private/files/x.txt", {}, 302),
            ("GET", "/api/v2/method/ping", {}, 403),
            ("GET", "/api/resource/User", {}, 403),
            ("POST", f"/api/method/{sign_up}", {}, 403),
            ("GET", "/api/resource/User", {"headers": {"Authorization": "bad"}}, 403),
        ]
        # Frappe 16 runs a client's `cmd` on any path. Frappe 17 ignores it.
        if frappe.__version__.startswith("16."):
            allowed.append(
                ("POST", "/", {"data": {"cmd": "frappe.www.login.send_login_link", "email": OTHER}}, 200)
            )
            denied += [
                ("POST", "/login", {"data": {"cmd": sign_up}}, 403),
                ("POST", "/", {"data": {"cmd": sign_up}}, 403),
                ("GET", "/login?cmd=frappe.realtime.get_user_info", {}, 403),
                ("POST", "/api/method/ping", {"json": {"cmd": sign_up}}, 403),
            ]
        self.save_network(guest_requests="Deny")
        realtime = "/api/method/frappe.realtime.get_user_info"
        self.assertEqual(self.guest("GET", realtime)[::2], (403, False))
        for method, path, options, status in allowed + denied:
            with self.subTest(method=method, path=path, options=options):
                got, location, logged = self.guest(method, path, **options)
                self.assertEqual((got, logged), (status, (method, path, options, status) in denied))
                if status == 302:
                    self.assertEqual(location, "/login?" + urlencode({"redirect-to": path}))

        ca = "-----BEGIN CERTIFICATE-----\nY29ycmlkb3I=\n-----END CERTIFICATE-----\n"
        frappe.db.set_single_value("VPN Network", "desk_ca_certificate", ca)
        frappe.db.commit()  # HTTP requests use other connections  # nosemgrep
        with self.http() as client, client.get("/corridor-desk-ca.crt") as response:
            self.assertEqual((response.status_code, response.mimetype), (200, "application/x-x509-ca-cert"))
            self.assertEqual(response.text, ca)

        key = frappe.generate_hash()
        frappe.cache.set_value(f"one_time_login_key:{key}", ENGINEER, expires_in_sec=600)
        with self.http() as client:
            client.get("/api/method/frappe.www.login.login_via_key", query_string={"key": key}).close()
            with client.get("/api/method/frappe.auth.get_logged_user") as response:
                self.assertEqual(response.json["message"], ENGINEER)
            with client.get("/desk") as response:
                self.assertEqual(response.status_code, 200)

        self.save_network(guest_requests="Log")
        self.assertEqual(self.guest("GET", realtime)[::2], (200, False))
        self.assertEqual(self.guest("GET", "/api/resource/User")[::2], (403, True))
        self.assertEqual(self.guest("GET", "/login")[::2], (200, False))
        self.save_network(guest_requests="Off")
        self.assertEqual(self.guest("GET", "/api/resource/User")[::2], (403, False))
        self.assertEqual(self.guest("GET", "/api/v2/method/ping")[::2], (200, False))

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
        import corridor.host

        other = self.new_server("cargo")
        headers = self.api_headers(HUB)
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
                    "digest": WireGuard.get_digest(snapshot),
                    "agent": WireGuard.get_agent_digest(),
                },
            )
            with client.post(path, json=payload, headers=headers) as response:
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.get_json()["message"]["accepted"])
            agent = {"dt": "VPN Server", "dn": self.hub.name, "method": "agent"}
            with client.get(path, query_string=agent, headers=headers) as response:
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_data(), Path(corridor.host.__file__).read_bytes())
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
        for attempt in range(attempts):
            try:
                return action()
            except frappe.QueryDeadlockError:
                if attempt == attempts - 1:
                    raise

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
