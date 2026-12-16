from typing import TYPE_CHECKING

import frappe
from frappe import _

from corridor.corridor.desk_entrance import DeskEntrance

if TYPE_CHECKING:
    from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork

ENTRANCE_SEEN = "corridor:entrance_seen"
HUB_ADDRESSES = "corridor:hub_addresses:{}"
PROBLEMS = ("Failed", "Stale", "Never Reported")


class SetupChecklist:
    def __init__(self, network: "VPNNetwork"):
        self.network = network
        hub = network.hub and frappe.db.get_value(
            "VPN Server", network.hub, ["address", "status", "reported_at", "wake_missing"], as_dict=True
        )
        self.hub = hub or frappe._dict()

    def get_steps(self) -> list[dict]:
        network, hub, entrance = self.network, self.hub, DeskEntrance(self.network)
        return [
            self.get_step("subnet", _("Choose the subnet"), bool(network.subnet)),
            self.get_step("hub", _("Enroll the hub"), bool(network.hub), **self.get_hub_candidate()),
            self.get_step(
                "agent",
                _("Hub agent is running"),
                self.is_hub_running,
                server=network.hub,
                problem=hub.status if hub.status in PROBLEMS else None,
                wake_missing=hub.wake_missing,
            ),
            self.get_step(
                "entrance",
                _("Sign in over the VPN"),
                bool(frappe.cache.get_value(ENTRANCE_SEEN)),
                url=entrance.get_url(),
                certificate_problem=entrance.get_certificate_problem(),
            ),
            self.get_step(
                "vpn_only",
                _("Enforce VPN-Only Desk"),
                bool(network.vpn_only_desk and not network.vpn_only_log),
            ),
            self.get_step("guests", _("Choose a guest policy"), network.guest_requests in ("Off", "Deny")),
        ]

    @property
    def is_hub_running(self) -> bool:
        """It has reported and nothing is wrong. Pending after a report only means a change is being applied."""
        hub = self.hub
        return bool(hub.reported_at) and hub.status not in PROBLEMS and not hub.wake_missing

    @staticmethod
    def get_step(key: str, label: str, done: bool, **data) -> dict:
        return {"key": key, "label": label, "done": done, **data}

    def get_hub_candidate(self) -> dict:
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
