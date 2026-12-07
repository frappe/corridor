from typing import TYPE_CHECKING

import frappe
from frappe import _

if TYPE_CHECKING:
    from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

# Set by RequestCheck when a signed-in request arrives through the VPN Desk entrance.
ENTRANCE_SEEN = "internal_vpn:entrance_seen"
HUB_ADDRESSES = "internal_vpn:hub_addresses:{}"
PROBLEMS = ("Failed", "Stale", "Never Reported")


class SetupChecklist:
    """The one-time setup steps, in order, read from the network's own state. VPN Network shows it.
    Health after setup belongs to each VPN Server's status."""

    def __init__(self, network: "VPNNetwork"):
        self.network = network
        hub = network.hub and frappe.db.get_value(
            "VPN Server", network.hub, ["address", "status", "reported_at", "wake_missing"], as_dict=True
        )
        self.hub = hub or frappe._dict()

    def get_steps(self) -> list[dict]:
        network, hub = self.network, self.hub
        return [
            self.step("subnet", _("Choose the subnet"), bool(network.subnet)),
            self.step("hub", _("Enroll the hub"), bool(network.hub), **self.get_hub_candidate()),
            self.step(
                "agent",
                _("Hub agent is running"),
                self.is_hub_running,
                server=network.hub,
                problem=hub.status if hub.status in PROBLEMS else None,
                wake_missing=hub.wake_missing,
            ),
            self.step(
                "entrance",
                _("Sign in over the VPN"),
                bool(frappe.cache.get_value(ENTRANCE_SEEN)),
                url=network.get_desk_url_at(hub.address),
            ),
            self.step("vpn_only", _("Turn on VPN-Only Desk"), bool(network.vpn_only_desk)),
            self.step("guests", _("Deny guest requests"), network.guest_requests == "Deny"),
        ]

    @property
    def is_hub_running(self) -> bool:
        """It has reported and nothing is wrong. Pending after a report only means a change is being applied."""
        hub = self.hub
        return bool(hub.reported_at) and hub.status not in PROBLEMS and not hub.wake_missing

    @staticmethod
    def step(key: str, label: str, done: bool, **data) -> dict:
        return {"key": key, "label": label, "done": done, **data}

    def get_hub_candidate(self) -> dict:
        """Before a hub is set, the server that enrolled as the hub and the endpoints its agent suggested."""
        if self.network.hub:
            return {}
        server = frappe.get_all(
            "VPN Server", {"public_key": ("is", "set")}, ["name", "label"], order_by="creation asc", limit=1
        )
        if not server:
            return {}
        addresses = frappe.cache.get_value(HUB_ADDRESSES.format(server[0].name)) or []
        endpoints = [f"[{address}]:51820" if ":" in address else f"{address}:51820" for address in addresses]
        return {"server": server[0].name, "server_label": server[0].label, "endpoints": endpoints}
