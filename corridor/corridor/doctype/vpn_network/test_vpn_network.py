import base64
import hashlib
import ipaddress
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import frappe
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from frappe.handler import run_doc_method
from frappe.tests import IntegrationTestCase
from frappe.utils import add_days, add_to_date, now_datetime, today
from werkzeug.wrappers import Request

from corridor.corridor.desk_entrance import DeskEntrance
from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork, refresh_statuses
from corridor.corridor.membership import Membership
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


HUB_CONSTRAINTS = (x509.IPAddress(ipaddress.IPv4Network("100.100.64.0/24")), x509.DNSName("invalid"))


def make_certificate(is_ca=True, permitted=HUB_CONSTRAINTS, critical=True):
    """A self-signed certificate in PEM, with its SHA-256 fingerprint. Name constraints as the hub makes
    them, unless `permitted` is None."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Corridor test CA")])
    start = now_datetime()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(add_days(start, 1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if permitted is not None:
        certificate = certificate.add_extension(
            x509.NameConstraints(permitted_subtrees=list(permitted), excluded_subtrees=None),
            critical=critical,
        )
    certificate = certificate.sign(private_key, hashes.SHA256())
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
    return pem, certificate.fingerprint(hashes.SHA256()).hex()


def key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


class VPNRequests:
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
            digest=WireGuard.get_digest(snapshot),
            agent=WireGuard.get_agent_digest(),
            **extra,
        )

    def grant(self, server, user=ENGINEER, ports=""):
        doc = {"doctype": "VPN Access", "server": server, "user": user, "ports": ports}
        return self.act(MANAGER, lambda: frappe.get_doc(doc).insert())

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
                "vpn_only_log": 0,
                "onboarding_minutes": 30,
                "https_entrance": 0,
                "desk_hostname": None,
                "desk_https": 0,
                "desk_served_name": None,
                "desk_certificate_expires": None,
                "desk_certificate_error": None,
                "desk_ca_certificate": None,
                "desk_ca_fingerprint": None,
                "send_telemetry": 0,
                "telemetry": "Pilot",
            },
        )
        for email, role in ROLES.items():
            if frappe.db.exists("User", email):
                user = frappe.get_doc("User", email)
            else:
                user = frappe.new_doc(
                    "User", email=email, first_name=email.split("@")[0], send_welcome_email=0
                )
                user.insert(set_name=email)  # Frappe 17 gives new users random IDs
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

    def enrollment(self, name, actor=MANAGER):
        def load():
            doc = frappe.get_doc("VPN Server", name)
            doc.run_method("onload")
            return doc.get_onload().get("enrollment")

        return self.act(actor, load)

    def get_peers(self):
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

    def test_a_returning_role_checks_access_rules_only_with_access_control(self):
        self.device()
        for access_control in (0, 1):
            self.save_network(access_control=access_control)
            self.update("User", ENGINEER, actor="Administrator", roles=[])
            with (
                self.subTest(access_control=access_control),
                patch.object(Membership, "validate_access_rules") as validate,
            ):
                self.update("User", ENGINEER, actor="Administrator", roles=[{"role": ROLES[ENGINEER]}])
                self.assertEqual(validate.call_count, access_control)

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
        user = frappe.db.get_value("User", {"email": email})
        self.assertIn("VPN Engineer", frappe.get_roles(user))
        self.assertTrue(self.device(key(4), actor=user).name)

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

        def get_invitations():
            return self.call(MANAGER, "VPN Network", "VPN Network", "get_invitations", http_method="GET")

        start = get_invitations()["total"]
        with patch(mail):
            result = self.call(
                MANAGER, "VPN Network", "VPN Network", "invite_engineers", emails=f"{sent}, {failed}"
            )
        self.assertEqual(result["mail"], {})
        queue(sent, "Sent")
        queue(failed, "Error", "Traceback (most recent call last):\nSMTPAuthenticationError: bad login")
        listed = get_invitations()
        pending = {row["email"]: row for row in listed["invitations"]}
        self.assertEqual(listed["total"], start + 2)
        self.assertEqual(len(pending), len(listed["invitations"]))
        self.assertEqual(len(pending), min(50, listed["total"]))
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
        cancelled.assert_called_once()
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
        frappe.db.set_single_value("VPN Network", {"vpn_only_desk": 1, "vpn_only_log": 1})
        self.assertFalse(steps()["vpn_only"]["done"])
        frappe.db.set_single_value("VPN Network", "vpn_only_log", 0)
        self.assertTrue(steps()["vpn_only"]["done"])
        for policy, done in (("Log", False), ("Off", True), ("Deny", True)):
            frappe.db.set_single_value("VPN Network", "guest_requests", policy)
            self.assertEqual(steps()["guests"]["done"], done, policy)

        frappe.db.set_value("VPN Server", self.hub.name, {"status": "Pending", "reported_at": now_datetime()})
        self.assertTrue(steps()["agent"]["done"])
        for problem in ({"status": "Stale"}, {"status": "Current", "wake_missing": 1}):
            frappe.db.set_value("VPN Server", self.hub.name, problem)
            self.assertFalse(steps()["agent"]["done"], problem)

        frappe.db.set_single_value("VPN Network", "hub", None)
        frappe.cache.set_value(HUB_ADDRESSES.format(self.hub.name), ["203.0.113.10", "2001:db8::10"])
        candidate = steps()["hub"]
        self.assertFalse(candidate["done"])
        self.assertEqual(candidate["server"], self.hub.name)
        self.assertEqual(candidate["endpoints"], ["203.0.113.10:51820", "[2001:db8::10]:51820"])

    def test_desk_moves_to_https_once_the_hub_serves_it_with_its_ca(self):
        def network():
            return frappe.get_doc("VPN Network")

        def desk():
            return DeskEntrance(network())

        ca, fingerprint = make_certificate()

        def entrance(https=True, name=None, days=60, error=None):
            expires = add_days(today(), days)
            served = {"https": https, "name": name, "expires": expires, "error": error}
            self.report_hub(entrance={**served, "ca_certificate": ca, "ca_fingerprint": fingerprint})

        self.assertIsNone(network().desk_certificate_expires)
        with patch.dict(frappe.conf, {"host_name": "https://vpn.example.test"}):
            for name in ("desk", "100.100.0.1", "desk_1.example.test", "vpn.example.test"):
                with self.subTest(name=name), self.assertRaises(frappe.ValidationError):
                    self.save_network(desk_hostname=name)
        frappe.db.set_value("VPN Server", self.hub.name, "agent_outdated", 1)
        for setting in ({"desk_hostname": "desk.example.test"}, {"https_entrance": 1}):
            with self.subTest(setting=setting), self.assertRaises(frappe.ValidationError):
                self.save_network(**setting)
        frappe.db.set_value("VPN Server", self.hub.name, "agent_outdated", 0)

        # The hub makes its CA before HTTPS is on, so engineers can trust it first.
        entrance(https=False)
        device = self.device()
        loaded = self.act(ENGINEER, lambda: frappe.get_doc("VPN Device", device.name))
        loaded.run_method("onload")
        self.assertEqual(loaded.get_onload().get("ca_fingerprint"), fingerprint)
        self.assertEqual(desk().get_url(), f"http://{self.hub.address}")

        revision = self.revision()
        self.save_network(https_entrance=1)
        self.assertEqual(self.revision(), revision + 1)
        self.assertIs(self.hub_configuration()["https_entrance"], True)
        self.assertNotIn("desk_hostname", self.hub_configuration())
        atlas = self.server(SPOKE, key(2), label="atlas")
        self.assertNotIn("https_entrance", self.call(SPOKE, "VPN Server", atlas.name, "get_configuration"))
        self.assertEqual(desk().get_url(), f"http://{self.hub.address}")
        entrance()
        self.assertEqual(self.hub_status(), "Current")
        self.assertEqual(desk().get_url(), f"https://{self.hub.address}")
        self.assertIsNone(desk().get_certificate_problem())

        # A new name waits for the hub to serve it, even while the hub still reports the old entrance.
        self.save_network(desk_hostname="Desk.Example.test.")
        self.assertEqual(self.hub_configuration()["desk_hostname"], "desk.example.test")
        entrance()
        self.assertEqual(desk().get_url(), f"http://{self.hub.address}")
        entrance(name="desk.example.test")
        self.assertEqual(desk().get_url(), "https://desk.example.test")

        entrance(name="desk.example.test", days=10)
        self.assertIn("expires", desk().get_certificate_problem())
        entrance(https=False, name="desk.example.test", error="req: <b>cannot</b> write")
        self.assertIn("cannot write", desk().get_certificate_problem())
        self.assertEqual(desk().get_url(), f"http://{self.hub.address}")
        entrance(name="desk.example.test", days=-1)
        self.assertEqual(desk().get_url(), f"http://{self.hub.address}")
        self.assertIn("expired", desk().get_certificate_problem())
        entrance(name="desk.example.test")
        self.save_network(https_entrance=0)
        self.assertEqual(desk().get_url(), f"http://{self.hub.address}")

        self.save_network(
            desk_served_name="forged.example.test",
            desk_ca_fingerprint="forged",
            desk_certificate_error="forged",
            desk_certificate_expires=add_days(today(), 900),
        )
        self.assertEqual(network().desk_served_name, "desk.example.test")
        self.assertEqual(network().desk_ca_fingerprint, fingerprint)
        self.assertIsNone(network().desk_certificate_error)
        self.assertEqual(str(network().desk_certificate_expires), add_days(today(), 60))

    def test_the_hub_alone_reports_its_entrance_and_only_in_shape(self):
        atlas = self.server(SPOKE, key(2), label="atlas")
        ca, fingerprint = make_certificate()
        leaf = make_certificate(is_ca=False)
        unconstrained = make_certificate(permitted=None)
        wide = make_certificate(
            permitted=(x509.IPAddress(ipaddress.IPv4Network("10.0.0.0/8")), HUB_CONSTRAINTS[1])
        )
        any_name = make_certificate(permitted=HUB_CONSTRAINTS[:1])
        everything = make_certificate(permitted=(HUB_CONSTRAINTS[0], x509.DNSName("")))
        advisory = make_certificate(critical=False)
        # Passes a check of the PEM shape and the fingerprint alone.
        der = b"corridor test ca"
        pem = f"-----BEGIN CERTIFICATE-----\n{base64.b64encode(der).decode()}\n-----END CERTIFICATE-----\n"
        not_a_certificate = (pem, hashlib.sha256(der).hexdigest())
        valid = {"https": True, "name": None, "expires": add_days(today(), 60), "error": None}
        valid.update(ca_certificate=ca, ca_fingerprint=fingerprint)
        for actor, name, value in (
            (SPOKE, atlas.name, valid),
            (HUB, self.hub.name, {**valid, "name": "100.100.0.1"}),
            (HUB, self.hub.name, {**valid, "name": "Desk.example.test"}),
            (HUB, self.hub.name, {**valid, "expires": "20270101"}),
            (HUB, self.hub.name, {**valid, "expires": None}),
            (HUB, self.hub.name, {**valid, "error": 1}),
            (HUB, self.hub.name, {**valid, "https": 1}),
            (HUB, self.hub.name, {**valid, "ca_fingerprint": "0" * 64}),
            (HUB, self.hub.name, {**valid, "ca_certificate": None}),
            *(
                (HUB, self.hub.name, {**valid, "ca_certificate": pem, "ca_fingerprint": digest})
                for pem, digest in (leaf, unconstrained, wide, any_name, everything, advisory)
            ),
            (
                HUB,
                self.hub.name,
                {**valid, "ca_certificate": not_a_certificate[0], "ca_fingerprint": not_a_certificate[1]},
            ),
            (HUB, self.hub.name, {**valid, "ca_certificate": ca + ca}),
            (HUB, self.hub.name, {**valid, "ca_certificate": ca.replace("-----\n", "-----\n<b>", 1)}),
            (HUB, self.hub.name, {field: value for field, value in valid.items() if field != "error"}),
        ):
            with self.subTest(actor=actor, entrance=value), self.assertRaises(frappe.ValidationError):
                self.call(
                    actor,
                    "VPN Server",
                    name,
                    "report",
                    revision=self.revision(),
                    success=False,
                    agent=WireGuard.get_agent_digest(),
                    entrance=value,
                )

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
        start = now - 300

        def report(seconds):
            self.report_hub(handshakes={key(3): seconds, key(2): 0})
            return frappe.db.get_value("VPN Device", device.name, "last_handshake")

        first = report(start)
        self.assertLess(abs((first - add_to_date(now_datetime(), seconds=-300)).total_seconds()), 5)
        self.assertIsNone(frappe.db.get_value("VPN Server", atlas.name, "last_handshake"))
        self.assertEqual(report(start + 30), first)
        latest = report(start + 120)
        self.assertGreater(latest, first)
        self.assertEqual(report(start - 240), latest)
        self.assertEqual(report(now + 86400), latest)
        self.update("VPN Device", device.name, actor=ENGINEER, label="work laptop")
        self.assertEqual(frappe.db.get_value("VPN Device", device.name, "last_handshake"), latest)
        self.update("VPN Device", device.name, actor=ENGINEER, public_key=key(4))
        self.assertIsNone(frappe.db.get_value("VPN Device", device.name, "last_handshake"))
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
                    agent=WireGuard.get_agent_digest(),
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
            self.save_network(send_telemetry=1, telemetry="Site Config")
        with patch.dict(frappe.conf, datum):
            self.save_network(send_telemetry=1, telemetry="Site Config")
        with tempfile.TemporaryDirectory() as benches:
            config = Path(benches) / "common_config.toml"
            network = frappe.get_doc("VPN Network")
            network.telemetry = "Pilot"
            with patch("corridor.corridor.telemetry.get_bench_path", return_value=f"{benches}/hub"):
                for text in (
                    "",
                    "[telemetry",
                    '[telemetry]\nendpoint = "https://d.test"\ntoken = "p"\nenabled = false\n',
                ):
                    config.write_text(text)
                    with self.subTest(text=text), self.assertRaises(frappe.ValidationError):
                        Telemetry(network).get_credential()
                config.write_text('[telemetry]\nendpoint = "https://d.test"\ntoken = "p"\n')
                self.assertEqual(Telemetry(network).get_credential(), ("https://d.test", "p"))

    def test_telemetry_sends_counts_from_the_hub(self):
        self.device()
        atlas = self.server(SPOKE, key(2), label="atlas")
        frappe.db.set_value("VPN Server", atlas.name, "hub_rtt_ms", 12.5)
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
                patch("corridor.corridor.telemetry.requests.post") as post,
            ):
                self.act("Administrator", send_telemetry)
            return post

        self.assertEqual(frappe.get_meta("VPN Network").get_field("send_telemetry").default, "0")
        self.assertFalse(send().called)
        with patch.dict(frappe.conf, datum):
            self.save_network(send_telemetry=1, telemetry="Site Config")
        post = send()
        post.return_value.raise_for_status.assert_called_once()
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
        self.assertNotIn(("corridor_desk_certificate_expiry_seconds", ()), values)
        values = {"desk_https": 1, "desk_certificate_expires": add_days(today(), 30)}
        frappe.db.set_single_value("VPN Network", values)
        (row,) = (
            row
            for row in send().call_args.kwargs["json"]["samples"]
            if row["metric"] == "corridor_desk_certificate_expiry_seconds"
        )
        self.assertAlmostEqual(row["value"] / 86400, 30, delta=1)

        frappe.db.set_value("VPN Server", atlas.name, {"status": "Stale", "hub_unreachable": 1})
        rows = send().call_args.kwargs["json"]["samples"]
        values = {(row["metric"], tuple(row["labels"].values())): row["value"] for row in rows}
        self.assertEqual(values[("corridor_servers", ("stale",))], 1)
        self.assertEqual(values[("corridor_servers_hub_unreachable", ())], 0)
        frappe.db.set_value("VPN Server", atlas.name, "enabled", 0)
        rows = send().call_args.kwargs["json"]["samples"]
        values = {(row["metric"], tuple(row["labels"].values())): row["value"] for row in rows}
        self.assertEqual(values[("corridor_servers", ("stale",))], 0)

        title = "Corridor telemetry failed"
        # Frappe 17 keeps Error Log outside the database, so count through its controller.
        logged = len(frappe.get_all("Error Log", {"method": title}))
        with (
            patch.dict(frappe.conf, datum),
            patch(
                "corridor.corridor.telemetry.requests.post", side_effect=requests.ConnectionError("refused")
            ),
        ):
            self.act("Administrator", send_telemetry)
        with patch.dict(frappe.conf, {**datum, "corridor_interface": None}):
            self.act("Administrator", send_telemetry)
        self.assertEqual(len(frappe.get_all("Error Log", {"method": title})), logged + 2)
        self.save_network(send_telemetry=0)
        self.assertFalse(send().called)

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
        with patch.object(Membership, "get_members", wraps=Membership.get_members) as query:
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
                Host.accept_revision(watermark, snapshot["revision"], WireGuard.get_digest(snapshot))

            def recover():
                network = VPNNetwork.load_locked()
                network.revision = max(network.revision, highest_observed_revision)
                network.advance_revision()

            self.act("Administrator", recover)
            recovered = self.hub_configuration()
            self.assertEqual(recovered["revision"], highest_observed_revision + 1)
            Host.accept_revision(watermark, recovered["revision"], WireGuard.get_digest(recovered))
            with self.assertRaises(ValueError):
                Host.accept_revision(watermark, snapshot["revision"], WireGuard.get_digest(snapshot))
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
                    agent=WireGuard.get_agent_digest(),
                )
        self.assertEqual(self.hub_status(), "Current")

    def test_vpn_only_desk_signs_staff_out_only_after_its_save_commits(self):
        """Frappe commits after each deleted session, so signing out inside the save would commit it."""
        sessions = frappe.qb.DocType("Sessions")
        columns = (sessions.sid, sessions.user, sessions.sessiondata, sessions.lastupdate, sessions.status)
        frappe.qb.into(sessions).columns(*columns).insert(
            frappe.generate_hash(), MANAGER, "{}", now_datetime(), "Active"
        ).run()
        with patch("frappe.sessions.delete_session") as deleted:
            self.save_network(actor="Administrator", vpn_only_desk=1)
        deleted.assert_not_called()

    def test_access_rules_stay_within_what_the_hub_accepts(self):
        """Each grant adds a rule per device of its engineer. A change that adds rules past the agent's
        limit is refused; any other works, so a network over it can shrink."""
        atlas = self.server(SPOKE, key(2), label="atlas")
        device, spare = self.device(), self.device(key(4))
        self.device(key(6))
        grant = self.grant(atlas.name)
        self.save_network(access_control=1)
        self.assertEqual(len(self.hub_configuration()["access"]["rules"]), 3)
        over_limit = patch("corridor.corridor.membership.MAX_ACCESS_RULES", 0)
        refused = "over the 0 it accepts"
        role = [{"role": ROLES[ENGINEER]}]
        with over_limit:
            self.update("VPN Access", grant.name, ports="22")
            self.act("Administrator", refresh_statuses)
            self.update("VPN Device", device.name, actor=ENGINEER, enabled=0)
            for adds_rules in (
                lambda: self.device(key(5)),
                lambda: self.update("VPN Device", device.name, actor=ENGINEER, enabled=1),
            ):
                with self.assertRaisesRegex(frappe.ValidationError, refused):
                    adds_rules()
            self.update("User", ENGINEER, actor="Administrator", roles=[])
            with self.assertRaisesRegex(frappe.ValidationError, refused):
                self.update("User", ENGINEER, actor="Administrator", roles=role)
        self.update("User", ENGINEER, actor="Administrator", roles=role)
        with over_limit:
            self.delete("VPN Device", spare.name, actor=ENGINEER)
            self.save_network(access_control=0)
            with self.assertRaisesRegex(frappe.ValidationError, refused):
                self.save_network(access_control=1)
        self.save_network(access_control=1)
        with over_limit:
            self.delete("VPN Access", grant.name)
        self.assertEqual(self.hub_configuration()["access"]["rules"], [])

    def test_the_hub_offers_no_new_enrollment(self):
        atlas = self.server(SPOKE, key(2), label="atlas")
        for name, is_hub in ((self.hub.name, True), (atlas.name, False)):
            doc = self.act(MANAGER, lambda name=name: frappe.get_doc("VPN Server", name))
            doc.run_method("onload")
            self.assertIs(doc.get_onload().get("is_hub"), is_hub)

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
            Host.accept_revision(watermark, first["revision"], WireGuard.get_digest(first))
            Host.accept_revision(watermark, snapshot["revision"], WireGuard.get_digest(snapshot))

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
                agent=WireGuard.get_agent_digest(),
            )
            self.assertEqual(statuses()[self.hub.name], "Failed")
            self.assertEqual(
                [call.args[1]["subject"] for call in alerts.call_args_list], ["VPN server service is Failed"]
            )
