from collections import defaultdict
from typing import TYPE_CHECKING

import frappe
from frappe import _
from frappe.query_builder import DocType

from internal_vpn.host import WireGuard

if TYPE_CHECKING:
    from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

MEMBER_ROLES = {"VPN Server": "VPN Host", "VPN Device": "VPN Engineer"}
MEMBER_OWNERS = {"VPN Server": "user", "VPN Device": "owner"}


class Membership:
    """The network's active members, and the protocol v3 configuration each host applies. Load it after
    the network lock: its reads lock their rows."""

    def __init__(self, network: "VPNNetwork", hub: dict, members: dict[str, dict]):
        self.network = network
        self.hub = hub
        self.members = members

    @classmethod
    def load(cls, network: "VPNNetwork", name: str | None = None) -> "Membership":
        """Enabled members with enabled, eligible owners. With `name`, only that member and the hub."""
        names = [network.hub, name] if name and name != network.hub else None
        members = {}
        for doctype, role in MEMBER_ROLES.items():
            for row in cls.query(doctype, role, names):
                members[row.name] = frappe._dict(row, doctype=doctype)
        hub = members.get(network.hub)
        if not hub:
            frappe.throw(_("Select an active hub before configuring the network"))
        return cls(network, hub, dict(sorted(members.items())))

    @staticmethod
    def query(doctype: str, role: str, names: list[str] | None) -> list[dict]:
        member, user, has_role = DocType(doctype), DocType("User"), DocType("Has Role")
        owner = member[MEMBER_OWNERS[doctype]]
        owners_with_role = (
            frappe.qb.from_(has_role)
            .select(has_role.parent)
            .where((has_role.role == role) & (has_role.parenttype == "User"))
        )
        query = (
            frappe.qb.from_(member)
            .join(user)
            .on(user.name == owner)
            .select(member.star)
            # Frappe gives Administrator every role without Has Role rows.
            .where((member.enabled == 1) & (user.enabled == 1))
            .where(owner.isin(owners_with_role) | (owner == "Administrator"))
            .where(member.public_key.isnotnull())
            .for_update()
        )
        if names:
            query = query.where(member.name.isin(names))
        return query.run(as_dict=True)

    def is_current(self, member) -> bool:
        """Match the applied state, not tunnel health."""
        desired = WireGuard.digest(self.get_configuration(member))
        return bool(
            member.apply_success
            and member.reported_digest == desired
            and (member.name != self.hub.name or member.reported_revision == self.network.revision)
        )

    def get_configuration(self, member) -> dict:
        """The hub lists every member as a /32, plus the servers for its rules; a spoke lists only the hub."""
        network, hub = self.network, self.hub

        def entry(peer, endpoint, allowed_ips):
            return {
                "public_key": peer.public_key,
                "address": peer.address,
                "endpoint": endpoint,
                "allowed_ips": allowed_ips,
            }

        is_hub = member.name == hub.name
        if member.name not in self.members:
            peers = []
        elif is_hub:
            peers = [
                entry(peer, None, f"{peer.address}/32")
                for name, peer in self.members.items()
                if name != hub.name
            ]
        else:
            peers = [entry(hub, network.hub_endpoint, network.subnet)]
        return {
            "version": 3,
            "topology": "hub" if is_hub else "spoke",
            "name": member.name,
            "revision": network.revision,
            "subnet": network.subnet,
            "address": member.address,
            "public_key": member.public_key,
            "peers": peers,
            "access": self.get_access() if is_hub else None,
        }

    def get_access(self) -> dict:
        """Hub rules: servers reach each other, devices reach servers, and nothing opens a device.
        With access control on, a device reaches only the servers its owner is granted in VPN Access."""
        services = [
            peer
            for name, peer in self.members.items()
            if peer.doctype == "VPN Server" and name != self.hub.name
        ]
        access = {
            "restricted": bool(self.network.access_control),
            "services": [s.address for s in services],
            "rules": [],
        }
        if not self.network.access_control:
            return access
        addresses = {service.name: service.address for service in services}
        grants = defaultdict(list)
        for grant in frappe.qb.get_query(
            "VPN Access", fields=["server", "user", "ports"], order_by="server asc", for_update=True
        ).run(as_dict=True):
            if grant.server in addresses:
                grants[grant.user].append(grant)
        for device in (peer for peer in self.members.values() if peer.doctype == "VPN Device"):
            for grant in grants[device.owner]:
                access["rules"].append(
                    {
                        "source": device.address,
                        "destination": addresses[grant.server],
                        "ports": grant.ports or "",
                    }
                )
        return access
