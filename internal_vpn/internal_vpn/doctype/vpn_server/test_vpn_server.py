from unittest.mock import patch

import frappe
from frappe.utils import add_to_date, flt, now_datetime

from internal_vpn.host import WireGuard
from internal_vpn.internal_vpn.doctype.vpn_network.test_vpn_network import (
    ENGINEER,
    HUB,
    MANAGER,
    SPOKE,
    VPNTestCase,
    key,
)
from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

IGNORE_TEST_RECORD_DEPENDENCIES = ["User", "VPN Server"]


class TestVPNServer(VPNTestCase):
    def setUp(self):
        super().setUp()
        site = patch.dict(frappe.conf, {"host_name": "https://vpn.example.test"})
        site.start()
        self.addCleanup(site.stop)

    def test_hub_cannot_be_disabled_or_deleted(self):
        with self.assertRaises(frappe.ValidationError):
            self.update("VPN Server", self.hub.name, enabled=0)
        with self.assertRaises(frappe.ValidationError):
            self.delete("VPN Server", self.hub.name)

    def test_service_credentials_are_scoped(self):
        service = self.server(SPOKE, key(2))
        self.assertEqual(
            self.call(SPOKE, "VPN Server", service.name, "get_configuration")["topology"], "spoke"
        )
        for action in (
            lambda: self.call(SPOKE, "VPN Server", self.hub.name, "get_configuration"),
            lambda: self.call(MANAGER, "VPN Server", self.hub.name, "get_configuration"),
            lambda: self.update("VPN Server", service.name, actor=SPOKE, public_key=key(4)),
        ):
            with self.assertRaises(frappe.PermissionError):
                action()
        for user in (SPOKE, ENGINEER):
            with self.subTest(user=user), self.assertRaises(frappe.ValidationError):
                self.server(user, key(4))

    def test_only_dedicated_host_users_get_credentials(self):
        """Managers see a host user's token, so it never belongs to a user with more than VPN Host."""
        self.act("Administrator", lambda: frappe.get_doc("User", SPOKE).add_roles("VPN Manager"))
        for user in ("Administrator", SPOKE):
            with self.subTest(user=user), self.assertRaises(frappe.ValidationError):
                self.server(user, None)
        server = self.new_server()
        self.assertIn("enroll --url", self.enrollment(server.name)["command"])
        self.act("Administrator", lambda: frappe.get_doc("User", server.user).add_roles("VPN Manager"))
        self.assertIsNone(self.enrollment(server.name))
        with self.assertRaises(frappe.ValidationError):
            self.call(MANAGER, "VPN Server", server.name, "new_enrollment")

    def test_deleting_a_server_retires_its_host_user(self):
        server = self.server(SPOKE, key(2))
        self.assertEqual(frappe.db.get_value("User", SPOKE, "enabled"), 1)
        self.delete("VPN Server", server.name)
        self.assertEqual(frappe.db.get_value("User", SPOKE, ["enabled", "api_key"]), (0, None))

    def test_outdated_spoke_agents_are_flagged(self):
        atlas = self.server(SPOKE, key(2), label="atlas")
        self.report_hub()

        def report(**agent):
            snapshot = self.call(SPOKE, "VPN Server", atlas.name, "get_configuration")
            self.call(
                SPOKE,
                "VPN Server",
                atlas.name,
                "report",
                revision=snapshot["revision"],
                success=True,
                digest=WireGuard.digest(snapshot),
                **agent,
            )
            return frappe.db.get_value("VPN Server", atlas.name, "agent_outdated")

        self.assertEqual(report(agent=WireGuard.agent_digest()), 0)
        self.assertEqual(report(agent="0" * 64), 1)
        with self.assertRaises(TypeError):
            report()
        self.assertEqual(frappe.db.get_value("VPN Server", self.hub.name, "agent_outdated"), 0)

    def test_spokes_report_their_ping_to_the_hub(self):
        atlas = self.server(SPOKE, key(2), label="atlas")
        self.report_hub()

        def report(hub_ping):
            snapshot = self.call(SPOKE, "VPN Server", atlas.name, "get_configuration")
            self.call(
                SPOKE,
                "VPN Server",
                atlas.name,
                "report",
                revision=snapshot["revision"],
                success=True,
                digest=WireGuard.digest(snapshot),
                agent=WireGuard.agent_digest(),
                hub_ping=hub_ping,
            )
            row = frappe.db.get_value(
                "VPN Server", atlas.name, ["hub_rtt_ms", "hub_unreachable"], as_dict=True
            )
            return flt(row.hub_rtt_ms), row.hub_unreachable

        self.assertEqual(report({"reachable": True, "rtt_ms": 1.5}), (1.5, 0))
        self.assertEqual(report({"reachable": False, "rtt_ms": None}), (0, 1))
        self.assertEqual(report(None), (0, 0))
        for bad in (
            {"reachable": True, "rtt_ms": None},
            {"reachable": False, "rtt_ms": 2},
            {"reachable": "yes", "rtt_ms": 1},
            {"reachable": True, "rtt_ms": -1},
            {"reachable": True, "rtt_ms": 1, "extra": 1},
        ):
            with self.subTest(bad=bad), self.assertRaises(frappe.ValidationError):
                report(bad)

    def test_servers_enroll_once_with_the_command_from_their_form(self):
        server = self.new_server()
        host = server.user
        self.assertIn("VPN Host", frappe.get_roles(host))
        self.assertEqual(frappe.db.get_value("User", host, "user_type"), "Website User")
        self.assertNotIn(server.address, self.peers())
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Not Enrolled")
        enrollment = self.enrollment(server.name)
        self.assertFalse(enrollment["expired"])
        self.assertIn("enroll --url https://vpn.example.test --server", enrollment["command"])
        self.assertIn('"https://vpn.example.test/api/method/run_doc_method?', enrollment["command"])
        self.assertIn(f"--server {server.name}", enrollment["command"])
        old_secret = frappe.get_doc("User", host).get_password("api_secret")
        self.assertIn(old_secret, enrollment["command"])
        sudo = enrollment["command"].split("| sudo ")[1]
        self.assertNotIn(old_secret, sudo)
        self.assertNotIn("--token", enrollment["command"])

        revision = self.revision()
        result = self.call(host, "VPN Server", server.name, "enroll", public_key=key(7))
        self.assertEqual(
            (result["address"], result["subnet"], result["hub_public_key"]),
            (server.address, "100.100.64.0/24", key(1)),
        )
        new_secret = frappe.get_doc("User", host).get_password("api_secret")
        self.assertNotEqual(new_secret, old_secret)
        self.assertEqual(result["token"].split(":")[1], new_secret)
        self.assertEqual(self.revision(), revision + 1)
        self.assertIn(server.address, self.peers())
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Pending")
        with self.assertRaises(frappe.ValidationError):
            self.call(host, "VPN Server", server.name, "enroll", public_key=key(8))
        self.assertIsNone(self.enrollment(server.name))
        self.call(MANAGER, "VPN Server", server.name, "new_enrollment")
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Not Enrolled")

    def test_enrollment_command_needs_the_sites_https_address(self):
        """Never the request's host: managers may work at the hub's VPN address over HTTP."""
        server = self.new_server()
        for host_name in ("http://vpn.example.test", None):
            with self.subTest(host_name=host_name), patch.dict(frappe.conf, {"host_name": host_name}):
                enrollment = self.enrollment(server.name)
                self.assertNotIn("command", enrollment)
                self.assertIn("host_name", enrollment["error"])

    def test_the_first_server_enrolls_as_the_hub(self):
        """Until the network has a hub, the command enrolls the server as one, woken by this site."""
        frappe.db.set_single_value("VPN Network", "hub", None)
        server = self.new_server(label="hub-2")
        command = self.enrollment(server.name)["command"]
        self.assertTrue(command.endswith(f" --hub-wake {VPNNetwork.get_wake_path()}"))
        # The hub calls its own bench over loopback, so it needs no host_name.
        with patch.dict(frappe.conf, {"host_name": None, "webserver_port": 8123}):
            command = self.enrollment(server.name)["command"]
        self.assertIn(f"-H 'Host: {frappe.local.site}' \"http://127.0.0.1:8123/api/method/", command)
        self.assertIn(
            f"enroll --url http://127.0.0.1:8123 --server {server.name} --site {frappe.local.site}", command
        )
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Not Enrolled")
        with self.assertRaises(frappe.ValidationError):
            self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(7))
        with self.assertRaises(frappe.ValidationError):
            self.call(
                server.user, "VPN Server", server.name, "enroll", public_key=key(7), hub=True, addresses=["x"]
            )
        result = self.call(
            server.user,
            "VPN Server",
            server.name,
            "enroll",
            public_key=key(7),
            hub=True,
            addresses=["203.0.113.10"],
        )
        self.assertEqual(set(result), {"subnet", "address", "token"})
        # No hub computes statuses yet, so enrollment sets it.
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Pending")

        spoke = self.new_server(label="atlas")
        frappe.db.set_single_value("VPN Network", "hub", self.hub.name)
        self.assertNotIn("--hub-wake", self.enrollment(spoke.name)["command"])
        with self.assertRaises(frappe.ValidationError):
            self.call(spoke.user, "VPN Server", spoke.name, "enroll", public_key=key(8), hub=True)

    def test_enrollment_is_refused_late_for_the_hub_and_restarts_on_request(self):
        server = self.new_server()
        later = add_to_date(now_datetime(), minutes=31)
        with patch(
            "internal_vpn.internal_vpn.doctype.vpn_server.vpn_server.now_datetime", return_value=later
        ):
            with self.assertRaises(frappe.ValidationError):
                self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(7))
            self.assertTrue(self.enrollment(server.name)["expired"])
        with self.assertRaises(frappe.ValidationError):
            self.call(HUB, "VPN Server", self.hub.name, "enroll", public_key=key(8))
        with self.assertRaises(frappe.PermissionError):
            self.call(server.user, "VPN Server", server.name, "new_enrollment")

        self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(7))
        self.call(MANAGER, "VPN Server", server.name, "new_enrollment")
        self.assertIsNone(frappe.db.get_value("VPN Server", server.name, "public_key"))
        self.assertNotIn(server.address, self.peers())
        self.assertFalse(self.enrollment(server.name)["expired"])
        self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(9))
        self.assertIn(server.address, self.peers())
