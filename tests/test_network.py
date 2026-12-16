import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from frappe import _dict
from test_host import key

from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork
from corridor.corridor.membership import Membership
from corridor.host import Host, WireGuard

SUBNET = "100.100.64.0/24"


class HubWakeTests(unittest.TestCase):
    def test_changes_wake_the_hub_after_commit(self):
        with patch("frappe.db", new=Mock()) as db:  # frappe.db is unbound without a site
            VPNNetwork.wake_hub()
        db.after_commit.add.assert_called_once_with(VPNNetwork.write_wake)
        with tempfile.TemporaryDirectory() as folder:
            wake = Path(folder, "corridor", "wake")
            with patch.object(VPNNetwork, "get_wake_path", return_value=wake):
                VPNNetwork.write_wake()
            self.assertTrue(wake.read_text())


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.hub = _dict(
            name="dedicated-hub", doctype="VPN Server", public_key=key(1), address="100.100.64.1"
        )
        self.spoke = _dict(name="atlas", doctype="VPN Server", public_key=key(2), address="100.100.64.2")
        self.device = _dict(name="engineer", doctype="VPN Device", public_key=key(3), address="100.100.64.3")
        self.members = [self.hub, self.spoke, self.device]
        self.endpoint = "192.0.2.1:51820"

    def network(self, revision=1):
        network = VPNNetwork.__new__(VPNNetwork)
        network.subnet, network.revision, network.hub_endpoint = SUBNET, revision, self.endpoint
        network.access_control, network.desk_hostname, network.https_entrance = 0, None, 0
        return network

    def membership(self, members=None, revision=1):
        members = self.members if members is None else members
        return Membership(self.network(revision), self.hub, {member.name: member for member in members})

    def configuration(self, peer, members=None, revision=1):
        return self.membership(members, revision).get_configuration(peer)

    def host(self, peer, topology):
        return Host(
            dict(
                peer,
                topology=topology,
                subnet=SUBNET,
                interface="cor0",
                hub_public_key=self.hub.public_key,
            )
        )

    def test_hub_lists_members_as_host_routes_with_learned_endpoints(self):
        snapshot = self.configuration(self.hub)
        self.assertEqual(len(snapshot["peers"]), 2)
        self.assertTrue(
            all(p["endpoint"] is None and p["allowed_ips"] == p["address"] + "/32" for p in snapshot["peers"])
        )
        self.host(self.hub, "hub").validate(snapshot)

    def test_spoke_routes_subnet_only_through_pinned_hub(self):
        snapshot = self.configuration(self.spoke)
        self.assertEqual(
            snapshot["peers"],
            [
                {
                    "public_key": key(1),
                    "address": "100.100.64.1",
                    "endpoint": "192.0.2.1:51820",
                    "allowed_ips": SUBNET,
                }
            ],
        )
        self.host(self.spoke, "spoke").validate(snapshot)

    def test_member_removal_changes_only_hub_desired_state(self):
        remaining = [self.hub, self.spoke]
        for peer, changes in ((self.hub, True), (self.spoke, False)):
            before = WireGuard.get_digest(self.configuration(peer))
            after = WireGuard.get_digest(self.configuration(peer, remaining, revision=2))
            self.assertEqual(before != after, changes)
        self.assertEqual(self.configuration(self.device, remaining)["peers"], [])

    def test_unrelated_revision_keeps_spoke_current_but_requires_hub_acknowledgement(self):
        membership = self.membership(revision=2)
        for peer in (self.hub, self.spoke):
            peer.apply_success = 1
            peer.reported_revision = 1
            peer.reported_digest = WireGuard.get_digest(self.configuration(peer))
        self.assertTrue(membership.is_current(self.spoke))
        self.assertFalse(membership.is_current(self.hub))
        self.hub.reported_revision = 2
        self.assertTrue(membership.is_current(self.hub))

    def test_hub_endpoint_change_invalidates_spokes(self):
        before = WireGuard.get_digest(self.configuration(self.spoke))
        self.endpoint = "192.0.2.4:51820"
        self.assertNotEqual(before, WireGuard.get_digest(self.configuration(self.spoke, revision=2)))

    def test_devices_reach_routed_addresses_through_the_hub(self):
        self.spoke.routed_addresses = "11.0.0.10\n11.0.0.11"
        hub = self.configuration(self.hub)
        (server,) = [peer for peer in hub["peers"] if peer["address"] == self.spoke.address]
        self.assertEqual(server["allowed_ips"], "100.100.64.2/32,11.0.0.10/32,11.0.0.11/32")
        self.host(self.hub, "hub").validate(hub)
        servers = [_dict(routed_addresses="11.0.0.9\n11.0.0.11"), _dict(routed_addresses="11.0.0.10")]
        with patch.object(Membership, "get_members", return_value=servers):
            device = self.configuration(self.device)
        self.assertEqual(device["peers"][0]["allowed_ips"], f"{SUBNET},11.0.0.9/32,11.0.0.10/32,11.0.0.11/32")
        self.assertEqual(self.configuration(self.spoke)["peers"][0]["allowed_ips"], SUBNET)

    def test_spoke_rejects_broad_routes_direct_peers_and_unpinned_hubs(self):
        mutations = [
            lambda d: d["peers"][0].update(allowed_ips="0.0.0.0/0"),
            lambda d: d["peers"][0].update(allowed_ips="100.64.0.0/10"),
            lambda d: d["peers"][0].update(public_key=key(7)),
            lambda d: d["peers"][0].update(endpoint=None),
            lambda d: d["peers"].append(deepcopy(d["peers"][0])),
            lambda d: d.update(topology="hub"),
        ]
        for mutate in mutations:
            snapshot = self.configuration(self.spoke)
            mutate(snapshot)
            with self.subTest(snapshot=snapshot), self.assertRaises((TypeError, ValueError)):
                self.host(self.spoke, "spoke").validate(snapshot)


if __name__ == "__main__":
    unittest.main()
