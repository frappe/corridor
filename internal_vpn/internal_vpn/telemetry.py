from datetime import UTC, datetime
from pathlib import Path

import frappe
import tomllib
from frappe import _
from frappe.integrations.utils import make_post_request
from frappe.query_builder import DocType
from frappe.query_builder.functions import Count, Max, Sum
from frappe.utils import cint, get_bench_path

from internal_vpn.host import WireGuard

CONNECTED_SECONDS = 180
KINDS = {"VPN Server": "server", "VPN Device": "device"}


class Telemetry:
    """VPN health for Datum, sent by the hub. It reads what the hub's interface has and the stored
    statuses without the network lock, so a slow Datum never holds up membership changes."""

    def __init__(self, network):
        self.network = network
        self.now = datetime.now(UTC)
        self.rows = []

    def credential(self) -> tuple[str, str]:
        """The Datum endpoint and token of the chosen source."""
        if self.network.telemetry == "Pilot":
            path = Path(get_bench_path()).parent / "common_config.toml"
            config = tomllib.loads(path.read_text()).get("telemetry", {}) if path.exists() else {}
            if not config.get("enabled", True):
                frappe.throw(_("Pilot telemetry is turned off on this server"))
            endpoint, token = config.get("endpoint"), config.get("token")
        else:
            endpoint = frappe.conf.get("internal_vpn_datum_endpoint")
            token = frappe.conf.get("internal_vpn_datum_token")
        if not endpoint or not token:
            frappe.throw(_("No Datum endpoint and token for {0} telemetry").format(_(self.network.telemetry)))
        return endpoint.rstrip("/"), token

    @classmethod
    def send_from_hub(cls):
        """Only the hub's site, with Datum Telemetry chosen, sends."""
        network = frappe.get_doc("VPN Network")
        if frappe.conf.get("internal_vpn_interface") and network.hub and network.telemetry:
            cls(network).send()

    def send(self):
        endpoint, token = self.credential()
        make_post_request(
            f"{endpoint}/v1/ingest",
            headers={"Authorization": f"Bearer {token}"},
            json={"samples": self.samples()},
            timeout=10,
        )

    def samples(self) -> list[dict]:
        """Counts only: no series per server or device."""
        interface = frappe.conf.get("internal_vpn_interface")
        self.add_peers(WireGuard(interface, sudo=True).handshakes())
        self.add_traffic(interface)
        self.add_statuses()
        self.add_hub_pings()
        return self.rows

    def add(self, metric: str, value: float, **labels: str):
        self.rows.append({"metric": metric, "value": value, "ts": self.now.isoformat(), "labels": labels})

    def add_peers(self, handshakes: dict[str, int]):
        """Peers on the hub's interface by kind, and those with a handshake in the last 3 minutes.
        Spokes keep their tunnel alive, so a spoke without a recent handshake is disconnected."""
        kinds = {
            key: kind
            for doctype, kind in KINDS.items()
            for key in frappe.get_all(doctype, filters={"public_key": ("is", "set")}, pluck="public_key")
        }
        for kind in KINDS.values():
            seen = [handshakes[key] for key in handshakes if kinds.get(key) == kind]
            self.add("internal_vpn_peers", len(seen), kind=kind)
            connected = sum(self.now.timestamp() - seconds < CONNECTED_SECONDS for seconds in seen)
            self.add("internal_vpn_peers_connected", connected, kind=kind)

    def add_traffic(self, interface: str):
        """The machine metric for the tunnel's bytes. The kernel counts them, so no sudo is needed."""
        statistics = Path("/sys/class/net", interface, "statistics")
        for direction, counter in (("receive", "rx_bytes"), ("transmit", "tx_bytes")):
            value = int((statistics / counter).read_text())
            self.add(f"system_network_{direction}_bytes_total", value, interface=interface)

    def add_statuses(self):
        """Servers by status, with zeros, and whether the hub applied the current revision."""
        counts = dict.fromkeys(frappe.get_meta("VPN Server").get_field("status").options.split("\n"), 0)
        server = DocType("VPN Server")
        query = frappe.qb.from_(server).select(server.status, Count("*")).groupby(server.status)
        counts.update({status: count for status, count in query.run() if status in counts})
        for status, count in counts.items():
            self.add("internal_vpn_servers", count, status=frappe.scrub(status))
        hub = frappe.db.get_value(
            "VPN Server", self.network.hub, ["reported_revision", "apply_success"], as_dict=True
        )
        self.add("internal_vpn_hub_revision_lag", cint(self.network.revision) - cint(hub.reported_revision))
        self.add("internal_vpn_hub_apply_success", cint(hub.apply_success))

    def add_hub_pings(self):
        """From the spokes' reports: how many got no answer from the hub, and the slowest answer."""
        server = DocType("VPN Server")
        ((unreachable, slowest),) = (
            frappe.qb.from_(server)
            .select(Sum(server.hub_unreachable), Max(server.hub_rtt_ms))
            .where((server.enabled == 1) & (server.name != self.network.hub))
            .run()
        )
        self.add("internal_vpn_servers_hub_unreachable", cint(unreachable))
        if slowest:
            self.add("internal_vpn_hub_rtt_max_seconds", slowest / 1000)


def send_telemetry():
    """Scheduled."""
    Telemetry.send_from_hub()
