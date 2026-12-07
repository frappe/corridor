from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import frappe
from frappe import _
from frappe.utils import cint, get_bench_path, get_url

import internal_vpn

if TYPE_CHECKING:
    from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

# Set by RequestCheck when a signed-in request arrives through the VPN Desk entrance.
ENTRANCE_SEEN = "internal_vpn:entrance_seen"
HUB_ADDRESSES = "internal_vpn:hub_addresses:{}"


class SetupChecklist:
    """What is left to set up, in order, read from the network's own state. VPN Network shows it."""

    def __init__(self, network: "VPNNetwork"):
        self.network = network
        hub = network.hub and frappe.db.get_value(
            "VPN Server",
            network.hub,
            ["label", "address", "status", "reported_at", "wake_missing"],
            as_dict=True,
        )
        self.hub = hub or frappe._dict()

    def get_steps(self) -> list[dict]:
        network, hub = self.network, self.hub
        return [
            self.step("subnet", _("Choose the subnet"), bool(network.subnet)),
            self.step("hub", _("Enroll the hub"), bool(network.hub), **self.get_hub_candidate()),
            self.step("agent", _("Hub agent applies changes"), hub.status == "Current"),
            self.step(
                "wake", _("Hub applies changes at once"), bool(hub.reported_at) and not hub.wake_missing
            ),
            self.step("host_name", _("Spokes can reach this site"), self.has_https_url),
            self.step("spoke", _("First server joins"), self.has_current_spoke),
            self.step("device", _("First engineer connects"), self.has_connected_device),
            self.get_entrance_step(),
            self.step("vpn_only", _("Staff use Desk only over the VPN"), bool(network.vpn_only_desk)),
            self.step("guests", _("Guests reach only sign-in"), network.guest_requests == "Deny"),
        ]

    @staticmethod
    def step(key: str, label: str, done: bool, **data) -> dict:
        return {"key": key, "label": label, "done": done, **data}

    def get_entrance_step(self) -> dict:
        done = bool(frappe.cache.get_value(ENTRANCE_SEEN))
        data = {"file": self.get_entrance_file()} if self.network.hub and not done else {}
        return self.step("entrance", _("VPN Desk entrance works"), done, **data)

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

    @property
    def has_https_url(self) -> bool:
        return urlsplit(get_url(allow_header_override=False)).scheme == "https"

    @property
    def has_current_spoke(self) -> bool:
        filters = {"status": "Current", "name": ("!=", self.network.hub or "")}
        return bool(frappe.db.exists("VPN Server", filters))

    @property
    def has_connected_device(self) -> bool:
        return bool(frappe.db.exists("VPN Device", {"last_handshake": ("is", "set")}))

    def get_entrance_file(self) -> str:
        """The nginx file for the VPN Desk entrance, filled in for this site and hub."""
        template = Path(internal_vpn.__file__).parent.parent / "deploy" / "internal-vpn-desk.conf"
        text = template.read_text().split("\n", 2)[2]  # without the two lines about filling it in
        for placeholder, value in (
            ("<bench path>", get_bench_path()),
            ("<site>", frappe.local.site),
            ("<hub VPN address>", self.hub.address),
            ("<bench web port>", cint(frappe.conf.get("webserver_port")) or 8000),
            ("<bench realtime port>", cint(frappe.conf.get("socketio_port")) or 9000),
        ):
            text = text.replace(placeholder, str(value))
        return text
