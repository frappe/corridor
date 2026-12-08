import base64
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import frappe
from frappe.handler import run_doc_method
from frappe.tests import IntegrationTestCase
from frappe.utils import add_to_date, now_datetime
from werkzeug.wrappers import Request

from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork
from corridor.corridor.membership import Membership
from corridor.corridor.request_check import RequestCheck
from corridor.corridor.telemetry import Telemetry, send_telemetry
from corridor.host import Host, WireGuard

IGNORE_TEST_RECORD_DEPENDENCIES = ["User", "VPN Server"]
MODULE = "corridor.corridor.doctype.vpn_network.vpn_network"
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


def key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


class VPNRequests:
    """Requests as the test users. Each harness defines `act` and `revision`."""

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

    def report_hub(self, **extra):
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
            **extra,
        )

    def new_server(self, label="atlas"):
        return self.act(MANAGER, lambda: frappe.get_doc({"doctype": "VPN Server", "label": label}).insert())


class VPNTestCase(VPNRequests, IntegrationTestCase):
    """A network with a hub, built inside each test and rolled back after it. Each simulated request
    runs in a savepoint, so a refused one leaves nothing behind."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        wakeup = patch.object(VPNNetwork, "wake_hub")
        cls.wakeup = wakeup.start()
        cls.addClassCleanup(wakeup.stop)
        frappe.flags.mute_emails = True

    def setUp(self):
        super().setUp()
        frappe.set_user("Administrator")
        self.addCleanup(frappe.set_user, "Administrator")
        self.addCleanup(frappe.db.rollback)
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
            },
        )
        for email, role in ROLES.items():
            if frappe.db.exists("User", email):
                user = frappe.get_doc("User", email)
            else:
                user = frappe.new_doc(
                    "User", email=email, first_name=email.split("@")[0], send_welcome_email=0
                )
            user.enabled = 1
            user.set("roles", [{"role": role}])
            user.save()
        self.save_network(subnet="100.100.64.0/24")
        self.hub = self.server(HUB, key(1))
        self.save_network(hub=self.hub.name, hub_endpoint="192.0.2.1:51820")
        self.wakeup.reset_mock()

    @staticmethod
    def act(actor, action):
        """One request as `actor`, in a savepoint so a refused request leaves nothing behind."""
        frappe.set_user(actor)
        frappe.db.savepoint("vpn_request")
        try:
            return action()
        except Exception:
            frappe.db.rollback(save_point="vpn_request")
            raise

    def delete(self, doctype, name, actor=MANAGER):
        self.act(actor, lambda: frappe.delete_doc(doctype, name))

    def hub_status(self):
        return frappe.db.get_value("VPN Server", self.hub.name, "status")

    @staticmethod
    def revision():
        return frappe.db.get_single_value("VPN Network", "revision")

    def grant(self, server, user=ENGINEER, ports=""):
        doc = {"doctype": "VPN Access", "server": server, "user": user, "ports": ports}
        return self.act(MANAGER, lambda: frappe.get_doc(doc).insert())

    def enrollment(self, name, actor=MANAGER):
        def load():
            doc = frappe.get_doc("VPN Server", name)
            doc.run_method("onload")
            return doc.get_onload().get("enrollment")

        return self.act(actor, load)

    def peers(self):
        return [peer["address"] for peer in self.hub_configuration()["peers"]]


class TestVPNNetwork(VPNTestCase):
    def test_network_settings_are_fixed_once_set_and_validated(self):
        other = self.server(SPOKE, key(2))
        revision = self.revision()
        for values in (
            {"subnet": "100.100.65.0/24"},
            {"hub": other.name},
            {"hub_endpoint": ""},
            {"hub_endpoint": "invalid"},
            {"hub_endpoint": "0.0.0.0:1"},
            {"stale_minutes": 1},
        ):
            with self.subTest(values=values), self.assertRaises(frappe.ValidationError):
                self.save_network(**values)
        self.assertEqual(frappe.db.get_single_value("VPN Network", "hub_endpoint"), "192.0.2.1:51820")
        self.assertEqual(
            self.save_network(hub_endpoint="[2001:DB8::1]:51820").hub_endpoint, "[2001:db8::1]:51820"
        )
        self.assertEqual(self.revision(), revision + 1)
        with self.assertRaises(frappe.PermissionError):
            self.save_network(actor=ENGINEER, hub_endpoint="192.0.2.9:51820")

    def test_subnet_has_a_default_and_is_fixed_once_members_exist(self):
        frappe.db.delete("VPN Server")
        frappe.db.delete("Singles", {"doctype": "VPN Network"})  # as on a new site
        self.assertEqual(frappe.get_doc("VPN Network").subnet, "100.100.0.0/20")
        self.assertEqual(self.save_network(subnet="100.101.0.0/18").subnet, "100.101.0.0/18")
        self.server(SPOKE, key(2))
        with self.assertRaises(frappe.ValidationError):
            self.save_network(subnet="100.100.0.0/20")

    def test_managers_invite_engineers(self):
        email = f"vpn-invited-{frappe.generate_hash(length=8)}@example.test"

        def invite(actor):
            return self.call(actor, "VPN Network", "VPN Network", "invite_engineers", emails=email)

        with self.assertRaises(frappe.PermissionError):
            invite(ENGINEER)
        with patch(
            "frappe.core.doctype.user_invitation.user_invitation.UserInvitation.send_invitation_mail"
        ) as mail:
            self.assertEqual(invite(MANAGER)["invited_emails"], [email])
        mail.assert_called_once()
        invitation = frappe.get_doc("User Invitation", {"email": email})
        self.act("Guest", lambda: invitation.accept(ignore_permissions=True))
        self.assertIn("VPN Engineer", frappe.get_roles(email))
        self.assertTrue(self.device(key(4), actor=email).name)

    def test_managers_see_each_invitation_email_and_can_send_it_again(self):
        sent, failed = (f"vpn-{name}-{frappe.generate_hash(length=6)}@example.test" for name in ("a", "b"))
        mail = "frappe.core.doctype.user_invitation.user_invitation.UserInvitation.send_invitation_mail"

        def queue(email, status, error=None):
            frappe.get_doc(
                {
                    "doctype": "Email Queue",
                    "sender": "vpn@example.test",
                    "message": "invitation",
                    "status": status,
                    "error": error,
                    "recipients": [{"recipient": email}],
                }
            ).insert(ignore_permissions=True)

        with patch(mail):
            result = self.call(
                MANAGER, "VPN Network", "VPN Network", "invite_engineers", emails=f"{sent}, {failed}"
            )
        self.assertEqual(result["mail"], {})  # nothing queued: Frappe's own send is patched out
        queue(sent, "Sent")
        queue(failed, "Error", "Traceback (most recent call last):\nSMTPAuthenticationError: bad login")
        pending = {
            row["email"]: row
            for row in self.call(MANAGER, "VPN Network", "VPN Network", "get_invitations", http_method="GET")
        }
        self.assertEqual(pending[sent]["mail"], "Sent")
        self.assertEqual(
            (pending[failed]["mail"], pending[failed]["mail_error"]),
            ("Error", "SMTPAuthenticationError: bad login"),
        )
        with self.assertRaises(frappe.PermissionError):
            self.call(ENGINEER, "VPN Network", "VPN Network", "get_invitations", http_method="GET")

        with patch(mail) as resent:
            self.call(
                MANAGER, "VPN Network", "VPN Network", "resend_invitation", invitation=pending[failed]["name"]
            )
        resent.assert_called_once()
        with patch("frappe.sendmail") as cancelled:
            self.call(
                MANAGER, "VPN Network", "VPN Network", "cancel_invitation", invitation=pending[sent]["name"]
            )
        self.assertEqual(frappe.db.get_value("User Invitation", pending[sent]["name"], "status"), "Cancelled")
        cancelled.assert_called_once()  # Frappe tells the person
        for method in ("resend_invitation", "cancel_invitation"):
            with self.subTest(method=method), self.assertRaises(frappe.ValidationError):
                self.call(MANAGER, "VPN Network", "VPN Network", method, invitation=pending[sent]["name"])
        with self.assertRaises(frappe.PermissionError):
            self.call(
                ENGINEER,
                "VPN Network",
                "VPN Network",
                "resend_invitation",
                invitation=pending[failed]["name"],
            )

    def test_the_setup_checklist_follows_the_network(self):
        from corridor.corridor.checklist import HUB_ADDRESSES, SetupChecklist

        def steps():
            return {step["key"]: step for step in SetupChecklist(frappe.get_doc("VPN Network")).get_steps()}

        setup = self.call(MANAGER, "VPN Network", "VPN Network", "get_setup", http_method="GET")
        self.assertEqual([step["key"] for step in setup], list(steps()))
        with self.assertRaises(frappe.PermissionError):
            self.call(ENGINEER, "VPN Network", "VPN Network", "get_setup", http_method="GET")

        ready = steps()
        self.assertTrue(ready["subnet"]["done"] and ready["hub"]["done"])
        self.assertFalse(ready["agent"]["done"] or ready["entrance"]["done"] or ready["guests"]["done"])
        self.assertEqual(ready["entrance"]["url"], f"http://{self.hub.address}")

        # The hub's agent runs once it has reported, also while it applies a change, until a problem.
        frappe.db.set_value("VPN Server", self.hub.name, {"status": "Pending", "reported_at": now_datetime()})
        self.assertTrue(steps()["agent"]["done"])
        for problem in ({"status": "Stale"}, {"status": "Current", "wake_missing": 1}):
            frappe.db.set_value("VPN Server", self.hub.name, problem)
            self.assertFalse(steps()["agent"]["done"], problem)

        # Before a hub is set, the server that enrolled as the hub, with its agent's addresses.
        frappe.db.set_single_value("VPN Network", "hub", None)
        frappe.cache.set_value(HUB_ADDRESSES.format(self.hub.name), ["203.0.113.10", "2001:db8::10"])
        candidate = steps()["hub"]
        self.assertFalse(candidate["done"])
        self.assertEqual(candidate["server"], self.hub.name)
        self.assertEqual(candidate["endpoints"], ["203.0.113.10:51820", "[2001:db8::10]:51820"])

    def test_a_hub_report_refreshes_open_network_forms(self):
        from corridor.corridor.doctype.vpn_server.vpn_server import HUB_REPORTED

        with patch("frappe.publish_realtime") as publish:
            self.report_hub()
        publish.assert_any_call(HUB_REPORTED, doctype="VPN Network", docname="VPN Network", after_commit=True)

    def test_changes_wake_the_hub(self):
        self.device()
        self.assertEqual(self.wakeup.call_count, 1)

    def test_the_hub_reports_its_peers_handshakes(self):
        device = self.device()
        atlas = self.server(SPOKE, key(2), label="atlas")
        now = int(time.time())

        def report(seconds):
            self.report_hub(handshakes={key(3): seconds, key(2): 0})
            return frappe.db.get_value("VPN Device", device.name, "last_handshake")

        first = report(now)
        self.assertLess(abs((first - now_datetime()).total_seconds()), 5)
        self.assertIsNone(frappe.db.get_value("VPN Server", atlas.name, "last_handshake"))
        self.assertEqual(report(now + 30), first)
        self.assertGreater(report(now + 120), first)
        for actor, name, extra in (
            (SPOKE, atlas.name, {"handshakes": {key(3): now}}),
            (SPOKE, atlas.name, {"wake": True}),
            (HUB, self.hub.name, {"handshakes": {key(3): "now"}}),
            (HUB, self.hub.name, {"handshakes": {key(3): -1}}),
        ):
            with self.subTest(actor=actor, extra=extra), self.assertRaises(frappe.ValidationError):
                self.call(
                    actor,
                    "VPN Server",
                    name,
                    "report",
                    revision=self.revision(),
                    success=False,
                    agent=WireGuard.agent_digest(),
                    **extra,
                )

    def test_the_hub_reports_whether_it_sees_the_wake_file(self):
        for wake, missing in ((False, 1), (True, 0)):
            with self.subTest(wake=wake):
                self.report_hub(wake=wake)
                self.assertEqual(frappe.db.get_value("VPN Server", self.hub.name, "wake_missing"), missing)

    def test_telemetry_needs_a_credential_from_its_source(self):
        datum = {
            "corridor_datum_endpoint": "https://datum.example.test/",
            "corridor_datum_token": "t",
        }
        with self.assertRaises(frappe.ValidationError):
            self.save_network(telemetry="Site Config")
        with patch.dict(frappe.conf, datum):
            self.save_network(telemetry="Site Config")
        with tempfile.TemporaryDirectory() as benches:
            config = Path(benches) / "common_config.toml"
            network = frappe.get_doc("VPN Network")
            network.telemetry = "Pilot"
            with patch("corridor.corridor.telemetry.get_bench_path", return_value=f"{benches}/hub"):
                for text in ("", '[telemetry]\nendpoint = "https://d.test"\ntoken = "p"\nenabled = false\n'):
                    config.write_text(text)
                    with self.subTest(text=text), self.assertRaises(frappe.ValidationError):
                        Telemetry(network).credential()
                config.write_text('[telemetry]\nendpoint = "https://d.test"\ntoken = "p"\n')
                self.assertEqual(Telemetry(network).credential(), ("https://d.test", "p"))

    def test_telemetry_sends_counts_from_the_hub(self):
        self.device()
        atlas = self.server(SPOKE, key(2), label="atlas")
        frappe.db.set_value("VPN Server", atlas.name, "hub_rtt_ms", 12.5)
        # As the hub last reported them: the laptop is connected, atlas is not.
        frappe.db.set_value(
            "VPN Device", {"public_key": key(3)}, "last_handshake", add_to_date(None, seconds=-10)
        )
        frappe.db.set_value("VPN Server", atlas.name, "last_handshake", add_to_date(None, seconds=-600))
        # Loopback has real kernel counters everywhere the tests run.
        datum = {
            "corridor_datum_endpoint": "https://datum.example.test",
            "corridor_datum_token": "t",
            "corridor_interface": "lo",
        }

        def send():
            with (
                patch.dict(frappe.conf, datum),
                patch("corridor.corridor.telemetry.make_post_request") as post,
            ):
                self.act("Administrator", send_telemetry)
            return post

        self.assertFalse(send().called)
        with patch.dict(frappe.conf, datum):
            self.save_network(telemetry="Site Config")
        post = send()
        self.assertEqual(post.call_args.args, ("https://datum.example.test/v1/ingest",))
        self.assertEqual(post.call_args.kwargs["headers"], {"Authorization": "Bearer t"})
        samples = post.call_args.kwargs["json"]["samples"]
        self.assertEqual(len({row["ts"] for row in samples}), 1)
        values = {(row["metric"], tuple(sorted(row["labels"].items()))): row["value"] for row in samples}
        for kind, peers, connected in (("server", 1, 0), ("device", 1, 1)):
            self.assertEqual(values[("corridor_peers", (("kind", kind),))], peers)
            self.assertEqual(values[("corridor_peers_connected", (("kind", kind),))], connected)
        for direction in ("receive", "transmit"):
            self.assertGreaterEqual(
                values[(f"system_network_{direction}_bytes_total", (("interface", "lo"),))], 0
            )
        statuses = {
            labels[0][1]: value for (metric, labels), value in values.items() if metric == "corridor_servers"
        }
        self.assertEqual(
            set(statuses), {"not_enrolled", "pending", "current", "failed", "stale", "never_reported"}
        )
        self.assertEqual(sum(statuses.values()), 2)
        self.assertEqual(values[("corridor_hub_revision_lag", ())], self.revision())
        self.assertEqual(values[("corridor_hub_apply_success", ())], 0)
        self.assertEqual(values[("corridor_servers_hub_unreachable", ())], 0)
        self.assertEqual(values[("corridor_hub_rtt_max_seconds", ())], 0.0125)
        self.assertFalse(
            {name for row in samples for name in row["labels"]} - {"kind", "status", "interface"}
        )

    def test_system_fields_keep_their_values(self):
        device = self.device()
        self.report_hub()
        revision = self.revision()
        self.update("VPN Device", device.name, address="100.100.64.99")
        self.update(
            "VPN Server",
            self.hub.name,
            reported_revision=999,
            apply_success=0,
            hub_rtt_ms=99,
            hub_unreachable=1,
        )
        self.save_network(revision=999, hub_digest="forged")
        self.assertEqual(frappe.db.get_value("VPN Device", device.name, "address"), device.address)
        self.assertEqual(
            frappe.db.get_value(
                "VPN Server", self.hub.name, ["reported_revision", "hub_rtt_ms", "hub_unreachable"]
            ),
            (revision, 0, 0),
        )
        self.assertEqual(self.revision(), revision)
        self.assertEqual(self.hub_status(), "Current")

    def test_member_changes_leave_the_network_unedited(self):
        modified = frappe.db.get_single_value("VPN Network", "modified")
        open_form = frappe.get_doc("VPN Network")
        revision = self.revision()
        self.device()
        self.assertEqual(self.revision(), revision + 1)
        self.assertEqual(frappe.db.get_single_value("VPN Network", "modified"), modified)

        def save_open_form():
            open_form.stale_minutes = 7
            open_form.save()

        self.act(MANAGER, save_open_form)
        self.assertEqual(self.revision(), revision + 1)
        self.assertEqual(frappe.db.get_single_value("VPN Network", "stale_minutes"), 7)

    def test_unchanged_saves_do_not_advance_revision_or_wake_hub(self):
        device = self.device()
        self.report_hub()
        revision = self.revision()
        self.wakeup.reset_mock()
        self.update("VPN Device", device.name, actor=ENGINEER, label="work laptop")
        self.update("VPN Device", device.name, actor=ENGINEER, public_key=key(3))
        self.save_network(hub_endpoint="192.0.2.1:051820")
        self.assertEqual(self.revision(), revision)
        self.wakeup.assert_not_called()
        self.assertEqual(self.hub_status(), "Current")

    def test_spoke_lookup_is_bounded_and_matches_full_snapshot(self):
        service = self.server(SPOKE, key(2))
        self.device()
        frappe.set_user("Administrator")
        network = VPNNetwork.load_locked()
        full = Membership.load(network).get_configuration(service)
        with patch.object(Membership, "query", wraps=Membership.query) as query:
            membership = Membership.load(network, service.name)
        self.assertEqual(set(membership.members), {self.hub.name, service.name})
        self.assertTrue(all(call.args[2] == [self.hub.name, service.name] for call in query.call_args_list))
        self.assertEqual(membership.get_configuration(service), full)
        self.update("VPN Server", service.name, enabled=0)
        self.assertEqual(self.call(SPOKE, "VPN Server", service.name, "get_configuration")["peers"], [])

    def test_manual_recovery_advances_past_preserved_watermarks(self):
        snapshot = self.hub_configuration()
        highest_observed_revision = snapshot["revision"] + 10
        with tempfile.TemporaryDirectory() as directory:
            watermark = Path(directory) / "revision.json"
            Host.accept_revision(watermark, highest_observed_revision, "previous-state")
            with self.assertRaises(ValueError):
                Host.accept_revision(watermark, snapshot["revision"], WireGuard.digest(snapshot))

            def recover():
                network = VPNNetwork.load_locked()
                network.revision = max(network.revision, highest_observed_revision)
                network.advance_revision()

            self.act("Administrator", recover)
            recovered = self.hub_configuration()
            self.assertEqual(recovered["revision"], highest_observed_revision + 1)
            Host.accept_revision(watermark, recovered["revision"], WireGuard.digest(recovered))
            with self.assertRaises(ValueError):
                Host.accept_revision(watermark, snapshot["revision"], WireGuard.digest(snapshot))
        self.report_hub()
        self.assertEqual(self.hub_status(), "Current")

    def test_reports_reject_future_and_out_of_order_revisions(self):
        self.report_hub()
        revision = self.revision()
        for value in (revision - 1, revision + 1):
            with self.subTest(revision=value), self.assertRaises(frappe.ValidationError):
                self.call(
                    HUB,
                    "VPN Server",
                    self.hub.name,
                    "report",
                    revision=value,
                    success=False,
                    agent=WireGuard.agent_digest(),
                )
        self.assertEqual(self.hub_status(), "Current")

    def test_vpn_only_desk_signs_out_staff_when_turned_on(self):
        """Their sessions may belong to the public domain, where realtime still accepts them."""
        sessions = frappe.qb.DocType("Sessions")
        columns = (sessions.sid, sessions.user, sessions.sessiondata, sessions.lastupdate, sessions.status)
        for user in (MANAGER, ENGINEER, HUB):
            row = (frappe.generate_hash(), user, "{}", now_datetime(), "Active")
            frappe.qb.into(sessions).columns(*columns).insert(*row).run()
        self.save_network(actor="Administrator", vpn_only_desk=1)
        users = frappe.qb.from_(sessions).select(sessions.user).run(pluck=True)
        self.assertNotIn(MANAGER, users)
        self.assertIn(ENGINEER, users)  # not limited until the onboarding window ends
        self.assertIn(HUB, users)

    def test_sessions_from_the_onboarding_window_end_with_it(self):
        """Realtime accepts any session, so one from the public domain must not outlive the window."""
        self.save_network(actor="Administrator", vpn_only_desk=1, onboarding_minutes=30)
        device = self.device()
        sessions = frappe.qb.DocType("Sessions")
        columns = (sessions.sid, sessions.user, sessions.sessiondata, sessions.lastupdate, sessions.status)

        def session(minutes_ago):
            sid = frappe.generate_hash()
            data = frappe.as_json({"creation": str(add_to_date(now_datetime(), minutes=-minutes_ago))})
            frappe.qb.into(sessions).columns(*columns).insert(
                sid, ENGINEER, data, now_datetime(), "Active"
            ).run()
            return sid

        during, after = session(35), session(5)
        network = frappe.get_doc("VPN Network")
        RequestCheck(network).end_onboarding_sessions()
        self.assertEqual(self.session_ids(), {during, after})  # the window has not ended yet
        frappe.db.set_value("VPN Device", device.name, "creation", add_to_date(now_datetime(), minutes=-40))
        RequestCheck(network).end_onboarding_sessions()
        self.assertEqual(self.session_ids(), {after})

    @staticmethod
    def session_ids():
        sessions = frappe.qb.DocType("Sessions")
        return set(
            frappe.qb.from_(sessions).select(sessions.sid).where(sessions.user == ENGINEER).run(pluck=True)
        )

    def test_desktop_entry_is_scoped_to_vpn_desk_roles(self):
        from frappe.apps import get_apps

        for user, allowed in ((MANAGER, True), (ENGINEER, True), (HUB, False), ("Guest", False)):
            frappe.set_user(user)
            with self.subTest(user=user):
                frappe.local.request_cache.clear()
                apps = {app["name"]: app for app in get_apps()}
                self.assertEqual("corridor" in apps, allowed)
                if allowed:
                    self.assertEqual(apps["corridor"]["route"], "/desk/vpn-device")

    def test_only_membership_changes_to_users_lock_the_network(self):
        """Every User save runs the hook; most must not wait on the network row."""
        with patch.object(VPNNetwork, "load_locked", wraps=VPNNetwork.load_locked) as locked:
            self.act(
                "Administrator", lambda: frappe.get_doc("User", ENGINEER).update({"bio": "Platform"}).save()
            )
            locked.assert_not_called()
            self.act("Administrator", lambda: frappe.get_doc("User", ENGINEER).update({"enabled": 0}).save())
            locked.assert_called()

    def test_user_changes_revoke_devices_and_protect_the_hub(self):
        device = self.device()
        self.report_hub()
        revision = self.revision()
        self.update("User", ENGINEER, actor="Administrator", enabled=0)
        snapshot = self.hub_configuration()
        self.assertGreater(snapshot["revision"], revision)
        self.assertNotIn(device.address, [peer["address"] for peer in snapshot["peers"]])
        self.assertEqual(self.hub_status(), "Pending")

        self.update("User", ENGINEER, actor="Administrator", enabled=1, roles=[])
        self.assertEqual(self.hub_configuration()["peers"], [])
        with self.assertRaises(frappe.PermissionError):
            self.device(key(4))

        for values in ({"enabled": 0}, {"roles": []}):
            with self.subTest(values=values), self.assertRaises(frappe.ValidationError):
                self.update("User", HUB, actor="Administrator", **values)

    def test_owner_change_without_hooks_advances_hub_revision(self):
        device = self.device()
        first = self.hub_configuration()
        self.assertEqual(self.hub_configuration(), first)
        frappe.db.set_value("User", ENGINEER, "enabled", 0)
        snapshot = self.hub_configuration()
        self.assertEqual(snapshot["revision"], first["revision"] + 1)
        self.assertNotIn(device.address, [peer["address"] for peer in snapshot["peers"]])
        self.assertEqual(self.hub_configuration(), snapshot)
        with tempfile.TemporaryDirectory() as directory:
            watermark = Path(directory) / "revision.json"
            Host.accept_revision(watermark, first["revision"], WireGuard.digest(first))
            Host.accept_revision(watermark, snapshot["revision"], WireGuard.digest(snapshot))

    def test_status_follows_reports_and_notifies_managers_of_problems(self):
        service = self.server(SPOKE, key(2))
        notify = "frappe.email.doctype.notification.notification.enqueue_create_notification"

        def refresh(minutes=0):
            with patch(f"{MODULE}.now_datetime", return_value=add_to_date(now_datetime(), minutes=minutes)):
                self.act("Administrator", lambda: frappe.get_doc("VPN Network").refresh_statuses())

        def statuses():
            return dict(frappe.get_all("VPN Server", fields=["name", "status"], as_list=True))

        with patch(notify) as alerts:
            self.assertEqual(statuses(), {self.hub.name: "Pending", service.name: "Pending"})
            self.report_hub()
            self.assertEqual(statuses()[self.hub.name], "Current")
            self.device()
            self.assertEqual(statuses()[self.hub.name], "Pending")
            self.report_hub()
            self.assertEqual(statuses()[self.hub.name], "Current")
            # Only the new-device notice; no server alert for routine changes.
            self.assertEqual(
                [call.args[1]["document_type"] for call in alerts.call_args_list], ["VPN Device"]
            )
            alerts.reset_mock()

            refresh(minutes=10)
            # The hub stopped reporting; the other server was never set up, which is not an outage.
            self.assertEqual(statuses(), {self.hub.name: "Stale", service.name: "Never Reported"})
            subjects = [call.args[1]["subject"] for call in alerts.call_args_list]
            self.assertEqual(subjects, ["VPN server service is Stale"])
            self.assertIn(MANAGER, alerts.call_args.args[0])
            refresh(minutes=10)
            self.assertEqual(alerts.call_count, 1)

            alerts.reset_mock()
            self.report_hub()
            self.assertEqual(statuses()[self.hub.name], "Current")
            self.assertEqual(
                [call.args[1]["subject"] for call in alerts.call_args_list], ["VPN server service is Current"]
            )

            alerts.reset_mock()
            self.call(
                HUB,
                "VPN Server",
                self.hub.name,
                "report",
                revision=self.revision(),
                success=False,
                agent=WireGuard.agent_digest(),
            )
            self.assertEqual(statuses()[self.hub.name], "Failed")
            self.assertEqual(
                [call.args[1]["subject"] for call in alerts.call_args_list], ["VPN server service is Failed"]
            )
