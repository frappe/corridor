from unittest.mock import patch

import frappe
from frappe.utils import add_to_date, flt, now_datetime

from corridor.corridor.doctype.vpn_network.test_vpn_network import (
    ENGINEER,
    HUB,
    MANAGER,
    SPOKE,
    VPNTestCase,
    key,
)
from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork
from corridor.host import WireGuard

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

    def test_routed_addresses_are_checked_and_reach_the_hub_and_devices(self):
        service = self.server(SPOKE, key(2))
        revision = frappe.db.get_single_value("VPN Network", "revision")
        routed = "11.0.0.11, 11.0.0.10\n11.0.0.10"
        service = self.update("VPN Server", service.name, routed_addresses=routed)
        self.assertEqual(service.routed_addresses, "11.0.0.10\n11.0.0.11")
        self.assertEqual(frappe.db.get_single_value("VPN Network", "revision"), revision + 1)

        network = frappe.get_doc("VPN Network")
        hub = network.get_configuration(frappe.get_doc("VPN Server", self.hub.name))
        (peer,) = [peer for peer in hub["peers"] if peer["address"] == service.address]
        self.assertEqual(peer["allowed_ips"], f"{service.address}/32,11.0.0.10/32,11.0.0.11/32")
        device = self.device()
        allowed = network.get_configuration(device)["peers"][0]["allowed_ips"]
        self.assertEqual(allowed, f"{network.subnet},11.0.0.10/32,11.0.0.11/32")
        frappe.db.set_value("User", service.user, "enabled", 0)
        self.assertEqual(network.get_configuration(device)["peers"][0]["allowed_ips"], network.subnet)
        frappe.db.set_value("User", service.user, "enabled", 1)
        self.update("VPN Server", service.name, enabled=0)
        self.assertEqual(network.get_configuration(device)["peers"][0]["allowed_ips"], network.subnet)

        other = self.server(None, key(5), label="other")
        network = self.save_network(hub_endpoint="11.0.0.20:51820")
        refused = [
            (service.name, "127.0.0.1"),
            (service.name, "100.100.0.9"),
            (service.name, "192.168.1.1"),
            (service.name, "203.0.113.12"),
            (service.name, "not an address"),
            (service.name, network.hub_endpoint_host),
            (other.name, "11.0.0.10"),
        ]
        for name, value in refused:
            with self.subTest(value=value), self.assertRaises(frappe.ValidationError):
                self.update("VPN Server", name, routed_addresses=value)
        with self.assertRaises(frappe.ValidationError):
            self.save_network(hub_endpoint="11.0.0.10:51820")

    def test_the_hub_sends_its_routed_addresses_out_of_its_public_address(self):
        self.update("VPN Server", self.hub.name, routed_addresses="11.0.0.30")
        network = frappe.get_doc("VPN Network")
        hub = network.get_configuration(frappe.get_doc("VPN Server", self.hub.name))
        self.assertEqual(hub["egress"], ["11.0.0.30"])
        allowed = network.get_configuration(self.device())["peers"][0]["allowed_ips"]
        self.assertEqual(allowed, f"{network.subnet},11.0.0.30/32")

        service = self.server(SPOKE, key(2))
        with self.assertRaises(frappe.ValidationError):
            self.update("VPN Server", service.name, routed_addresses="11.0.0.30")
        self.update("VPN Server", self.hub.name, routed_addresses="")
        hub = network.get_configuration(frappe.get_doc("VPN Server", self.hub.name))
        self.assertNotIn("egress", hub)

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

        hooks = frappe.get_doc_hooks()
        user_hooks = hooks.get("User", {})
        grant = [*user_hooks.get("after_insert", []), f"{__name__}.grant_role"]
        with patch(
            "frappe.get_doc_hooks", return_value={**hooks, "User": {**user_hooks, "after_insert": grant}}
        ):
            server = self.new_server(label="central")
        roles = frappe.get_all("Has Role", {"parenttype": "User", "parent": server.user}, pluck="role")
        self.assertEqual(roles, ["VPN Host"])
        self.assertIn("enroll --url", self.enrollment(server.name)["command"])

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
                digest=WireGuard.get_digest(snapshot),
                **agent,
            )
            return frappe.db.get_value("VPN Server", atlas.name, "agent_outdated")

        self.assertEqual(report(agent=WireGuard.get_agent_digest()), 0)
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
                digest=WireGuard.get_digest(snapshot),
                agent=WireGuard.get_agent_digest(),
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
        self.assertEqual(frappe.db.get_value("User", host, "user_type"), "System User")
        self.assertNotIn(server.address, self.get_peers())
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
        self.assertIn(server.address, self.get_peers())
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Pending")
        with self.assertRaises(frappe.ValidationError):
            self.call(host, "VPN Server", server.name, "enroll", public_key=key(8))
        self.assertIsNone(self.enrollment(server.name))
        self.call(MANAGER, "VPN Server", server.name, "new_enrollment")
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Not Enrolled")

    def test_enrollment_command_needs_the_sites_https_address(self):
        server = self.new_server()
        for host_name in ("http://vpn.example.test", None):
            with self.subTest(host_name=host_name), patch.dict(frappe.conf, {"host_name": host_name}):
                enrollment = self.enrollment(server.name)
                self.assertNotIn("command", enrollment)
                self.assertIn("host_name", enrollment["error"])
        # The shell would read the brackets of an IPv6 address as a pattern.
        with patch.dict(frappe.conf, {"host_name": "https://[2001:db8::1]"}):
            command = self.enrollment(server.name)["command"]
        self.assertIn("--url 'https://[2001:db8::1]' --server", command)

    def test_the_first_server_enrolls_as_the_hub(self):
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
        self.assertEqual(frappe.db.get_value("VPN Server", server.name, "status"), "Pending")

        spoke = self.new_server(label="atlas")
        frappe.db.set_single_value("VPN Network", "hub", self.hub.name)
        self.assertNotIn("--hub-wake", self.enrollment(spoke.name)["command"])
        with self.assertRaises(frappe.ValidationError):
            self.call(spoke.user, "VPN Server", spoke.name, "enroll", public_key=key(8), hub=True)

    def test_enrollment_is_refused_late_for_the_hub_and_restarts_on_request(self):
        server = self.new_server()
        window = frappe.db.get_value("VPN Server", server.name, "enroll_before")
        closed = add_to_date(now_datetime(), minutes=-1)
        frappe.db.set_value("VPN Server", server.name, "enroll_before", closed, update_modified=False)
        with self.assertRaises(frappe.ValidationError):
            self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(7))
        self.assertTrue(self.enrollment(server.name)["expired"])
        frappe.db.set_value("VPN Server", server.name, "enroll_before", window, update_modified=False)
        with self.assertRaises(frappe.ValidationError):
            self.call(HUB, "VPN Server", self.hub.name, "enroll", public_key=key(8))
        with self.assertRaises(frappe.PermissionError):
            self.call(server.user, "VPN Server", server.name, "new_enrollment")

        self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(7))
        self.call(MANAGER, "VPN Server", server.name, "new_enrollment")
        self.assertIsNone(frappe.db.get_value("VPN Server", server.name, "public_key"))
        self.assertNotIn(server.address, self.get_peers())
        self.assertFalse(self.enrollment(server.name)["expired"])
        self.call(server.user, "VPN Server", server.name, "enroll", public_key=key(9))
        self.assertIn(server.address, self.get_peers())


def grant_role(user, method=None):
    """Grants every new user a role, as Central does."""
    user.add_roles("VPN Manager")
