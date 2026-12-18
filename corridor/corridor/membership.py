import ipaddress
from collections import defaultdict
from functools import cached_property
from typing import TYPE_CHECKING

import frappe
from frappe import _
from frappe.query_builder import DocType

from corridor.host import MAX_ACCESS_RULES, WireGuard

if TYPE_CHECKING:
    from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork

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
    def load(cls, network: "VPNNetwork", name: str | None = None, user=None) -> "Membership":
        """Enabled members with enabled, eligible owners. With `name`, only that member and the hub. With
        `user`, a User about to be saved, its members count by its new roles and Enabled."""
        names = [network.hub, name] if name and name != network.hub else None
        members = {}
        for doctype, role in MEMBER_ROLES.items():
            for row in cls.get_members(doctype, role, names, user):
                members[row.name] = frappe._dict(row, doctype=doctype)
        hub = members.get(network.hub)
        if not hub:
            frappe.throw(_("Select an active hub before configuring the network"))
        return cls(network, hub, dict(sorted(members.items())))

    @staticmethod
    def get_members(
        doctype: str, role: str, names: list[str] | None, user=None, routes_only=False
    ) -> list[dict]:
        member, users, has_role = DocType(doctype), DocType("User"), DocType("Has Role")
        owner = member[MEMBER_OWNERS[doctype]]
        owners_with_role = (
            frappe.qb.from_(has_role)
            .select(has_role.parent)
            # By owner, so it uses the parent index and locks only these owners' roles.
            .where((has_role.parent == owner) & (has_role.role == role) & (has_role.parenttype == "User"))
            # The outer lock does not reach a subquery, which would read the transaction's older snapshot.
            .for_update()
        )
        # Frappe gives Administrator every role without Has Role rows.
        is_eligible = (users.enabled == 1) & (owner.isin(owners_with_role) | (owner == "Administrator"))
        if user and user.enabled and role in {row.role for row in user.roles}:
            is_eligible |= owner == user.name
        elif user:
            is_eligible &= owner != user.name
        query = (
            frappe.qb.from_(member)
            .join(users)
            .on(users.name == owner)
            .select(member.routed_addresses if routes_only else member.star)
            .where((member.enabled == 1) & is_eligible & member.public_key.isnotnull())
            .for_update()
        )
        if routes_only:
            query = query.where(member.routed_addresses.isnotnull())
        if names:
            query = query.where(member.name.isin(names))
        return query.run(as_dict=True)

    def is_current(self, member) -> bool:
        desired = WireGuard.get_digest(self.get_configuration(member))
        return bool(
            member.apply_success
            and member.reported_digest == desired
            and (member.name != self.hub.name or member.reported_revision == self.network.revision)
        )

    def get_configuration(self, member) -> dict:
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
            peers = []
            for name, peer in self.members.items():
                if name != hub.name:
                    routed = (peer.get("routed_addresses") or "").split()
                    allowed = ",".join(f"{address}/32" for address in (peer.address, *routed))
                    peers.append(entry(peer, None, allowed))
        elif member.doctype == "VPN Device":
            # Only servers the hub has as peers, so the device gets no route the hub would drop.
            servers = self.get_members("VPN Server", MEMBER_ROLES["VPN Server"], None, routes_only=True)
            active = sorted(
                ipaddress.IPv4Address(ip) for row in servers for ip in row.routed_addresses.split()
            )
            routed = [f"{address}/32" for address in active]
            peers = [entry(hub, network.hub_endpoint, ",".join([network.subnet, *routed]))]
        else:
            peers = [entry(hub, network.hub_endpoint, network.subnet)]
        snapshot = {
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
        # Only when set, as older agents refuse unknown fields.
        if is_hub and network.desk_hostname:
            snapshot["desk_hostname"] = network.desk_hostname
        if is_hub and network.https_entrance:
            snapshot["https_entrance"] = True
        if is_hub and member.routed_addresses:
            snapshot["egress"] = member.routed_addresses.split()
        return snapshot

    def validate_access_rules(self):
        """The hub's agent refuses more, so it would keep its old configuration."""
        if not self.network.access_control:
            return
        rules = 0
        for peer in self.members.values():
            if peer.doctype == "VPN Device":
                rules += len(self.grants.get(peer.owner, ()))
        if rules > MAX_ACCESS_RULES:
            frappe.throw(
                _(
                    "Access Control would need {0} rules on the hub, over the {1} it accepts. Each VPN Access "
                    "grant adds a rule per device of its engineer. Remove grants or devices, or turn off "
                    "Access Control."
                ).format(rules, MAX_ACCESS_RULES),
                title=_("Too Many Access Rules"),
            )

    def get_access(self) -> dict:
        services = [
            peer
            for name, peer in self.members.items()
            if peer.doctype == "VPN Server" and name != self.hub.name
        ]
        access = {
            "restricted": bool(self.network.access_control),
            "services": [service.address for service in services],
            "rules": [],
        }
        if not self.network.access_control:
            return access
        for device in (peer for peer in self.members.values() if peer.doctype == "VPN Device"):
            for grant in self.grants.get(device.owner, ()):
                access["rules"].append(
                    {
                        "source": device.address,
                        "destination": self.members[grant.server].address,
                        "ports": grant.ports or "",
                    }
                )
        return access

    @cached_property
    def grants(self) -> dict[str, list[dict]]:
        grants = defaultdict(list)
        query = frappe.qb.get_query(
            "VPN Access", fields=["server", "user", "ports"], order_by="server asc", for_update=True
        )
        for grant in query.run(as_dict=True):
            server = self.members.get(grant.server)
            if server and server.doctype == "VPN Server" and server.name != self.hub.name:
                grants[grant.user].append(grant)
        return grants
