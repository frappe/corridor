import ipaddress
import re
import shlex
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import frappe
from frappe import _
from frappe.share import add_docshare
from frappe.utils import add_to_date, cint, get_datetime, get_url, now_datetime

import corridor.host
from corridor.corridor.checklist import HUB_ADDRESSES
from corridor.corridor.desk_entrance import DeskEntrance
from corridor.corridor.doctype.vpn_network.vpn_network import VPNMember, VPNNetwork
from corridor.host import MAX_PEERS, WireGuard

ENROLL_MINUTES = 30
HUB_REPORTED = "corridor_hub_reported"


class VPNServer(VPNMember):
    # begin: auto-generated types
    # This code is auto-generated. Do not modify anything in this block.

    from typing import TYPE_CHECKING

    if TYPE_CHECKING:
        from frappe.types import DF

        address: DF.Data | None
        agent_outdated: DF.Check
        apply_success: DF.Check
        enabled: DF.Check
        enroll_before: DF.Datetime | None
        hub_rtt_ms: DF.Float
        hub_unreachable: DF.Check
        label: DF.Data
        last_handshake: DF.Datetime | None
        public_key: DF.Data | None
        reported_at: DF.Datetime | None
        reported_digest: DF.Data | None
        reported_revision: DF.Int
        routed_addresses: DF.SmallText | None
        status: DF.Literal["Not Enrolled", "Pending", "Current", "Failed", "Stale", "Never Reported"]
        user: DF.Link | None
        wake_missing: DF.Check
    # end: auto-generated types

    system_fields = (
        "address",
        "last_handshake",
        "status",
        "reported_revision",
        "apply_success",
        "reported_at",
        "reported_digest",
        "agent_outdated",
        "enroll_before",
        "hub_rtt_ms",
        "hub_unreachable",
        "wake_missing",
    )

    def before_insert(self):
        super().before_insert()
        if not self.user:
            self.user = self.create_host_user()
        self.enroll_before = add_to_date(now_datetime(), minutes=ENROLL_MINUTES)
        # Set here too: statuses are computed only once the network has a hub.
        self.status = "Pending" if self.public_key else "Not Enrolled"

    def validate(self):
        network = super().validate()
        self.validate_routed_addresses(network)
        if not self.is_new():
            return
        if not VPNNetwork.is_eligible(self.user, self.doctype):
            frappe.throw(_("The host user must be enabled and have the VPN Host role"))
        if not self.has_dedicated_user():
            frappe.throw(_("The host user must have only the VPN Host role"))

    def validate_routed_addresses(self, network: VPNNetwork):
        values = (self.routed_addresses or "").replace(",", " ").split()
        parsed = {VPNNetwork.parse_or_throw(WireGuard.parse_routed_address, value) for value in values}
        self.routed_addresses = "\n".join(str(address) for address in sorted(parsed)) or None
        if not self.routed_addresses or not self.has_value_changed("routed_addresses"):
            return
        if self.name == network.hub:
            frappe.throw(_("The hub cannot have routed addresses"))
        taken = set(VPNNetwork.get_routed_addresses(name=("!=", self.name))) | {network.hub_endpoint_host}
        if clash := [address for address in self.routed_addresses.split() if address in taken]:
            frappe.throw(
                _("Routed by another server or used as the hub's endpoint: {0}").format(", ".join(clash))
            )

    def on_trash(self):
        super().on_trash()
        if self.name == VPNNetwork.load_locked().hub:
            frappe.throw(_("The hub cannot be deleted"))

    def after_delete(self):
        """Its host user's token must stop working with it. Each server has its own user."""
        super().after_delete()
        if not self.has_dedicated_user():
            return
        user = frappe.get_doc("User", self.user, for_update=True)
        user.enabled = 0
        user.api_key = None
        user.save(ignore_permissions=True)

    def after_insert(self):
        add_docshare(
            self.doctype, self.name, self.user, read=1, agent=1, flags={"ignore_share_permission": True}
        )
        self.issue_token()

    def onload(self):
        network_hub = frappe.db.get_single_value("VPN Network", "hub")
        self.set_onload("is_hub", self.name == network_hub)  # the hub cannot enroll again
        if self.wake_missing:
            self.set_onload("wake", str(VPNNetwork.get_wake_path()))
        if self.public_key or not self.has_permission("write") or not self.has_dedicated_user():
            return
        if not self.enroll_before or now_datetime() > get_datetime(self.enroll_before):
            self.set_onload("enrollment", {"expired": True})
            return
        # Until the network has a hub, a server enrolls as the hub, on this site's own machine.
        hub = not network_hub
        enrollment = {"expired": False, "expires": self.enroll_before, "hub": hub}
        # Not the request's host: managers may work at the hub's VPN address, which a new host cannot reach.
        url = self.hub_url if hub else get_url(allow_header_override=False).rstrip("/")
        if not hub and urlsplit(url).scheme != "https":
            enrollment["error"] = _(
                "The enrollment command needs this site's HTTPS address, but it is {0}. "
                "Set host_name in the site config, for example https://vpn.example.com."
            ).format(url)
        else:
            enrollment["command"] = self.get_enrollment_command(url, hub)
        self.set_onload("enrollment", enrollment)

    @property
    def hub_url(self) -> str:
        """The hub's agent calls this bench on its own machine, with no DNS, proxy or certificate in the
        way. Pilot writes the bench's port as webserver_port."""
        return f"http://127.0.0.1:{cint(frappe.conf.get('webserver_port')) or 8000}"

    def get_enrollment_command(self, url: str, hub: bool) -> str:
        user = frappe.get_doc("User", self.user)
        token = f"{user.api_key}:{user.get_password('api_secret')}"
        agent = f"{url}/api/method/run_doc_method?" + urlencode(
            {"dt": self.doctype, "dn": self.name, "method": "agent"}
        )
        site = shlex.quote(frappe.local.site)
        host = f" -H {shlex.quote('Host: ' + frappe.local.site)}" if hub else ""
        # The token goes through stdin, so it stays out of process lists and sudo's log.
        command = (
            f"printf 'Authorization: token %s\\n' '{token}' | "
            f'curl -fsS --connect-timeout 10 --max-time 60 -H @-{host} "{agent}" -o /tmp/corridor-host.py && '
            f"printf '%s\\n' '{token}' | "
            f"sudo python3 /tmp/corridor-host.py enroll --url {shlex.quote(url)} --server {self.name}"
        )
        if hub:
            command += f" --site {site} --hub-wake {shlex.quote(str(VPNNetwork.get_wake_path()))}"
        return command

    def create_host_user(self) -> str:
        email = f"{frappe.scrub(self.label)}-{frappe.generate_hash(length=6)}@vpn-host.test"
        user = frappe.get_doc(
            {
                "doctype": "User",
                "email": email,
                "first_name": self.label,
                "send_welcome_email": 0,
                "roles": [{"role": "VPN Host"}],
            }
        )
        user.insert(ignore_permissions=True)
        # Other apps' hooks may grant new users roles, such as Central's Central User.
        if any(row.role != "VPN Host" for row in user.roles):
            user.set("roles", [row for row in user.roles if row.role == "VPN Host"])
            user.save(ignore_permissions=True)
        return user.name

    def has_dedicated_user(self) -> bool:
        """Managers see this user's token, so it must not hold more than the VPN Host role. A locked read:
        Frappe caches roles. Administrator has its own Has Role rows."""
        roles = frappe.qb.get_query(
            "Has Role",
            fields=["role"],
            filters={"parenttype": "User", "parent": self.user},
            for_update=True,
        ).run(pluck=True)
        return set(roles) <= {"VPN Host"}

    def issue_token(self) -> str:
        if not self.has_dedicated_user():
            frappe.throw(_("The host user must have only the VPN Host role"))
        user = frappe.get_doc("User", self.user, for_update=True)
        user.api_key = user.api_key or frappe.generate_hash(length=15)
        secret = frappe.generate_hash(length=15)
        user.api_secret = secret
        user.save(ignore_permissions=True)
        return f"{user.api_key}:{secret}"

    @frappe.whitelist(methods=["POST"])
    def enroll(self, public_key: str, hub: bool = False, addresses: list[str] | None = None) -> dict:
        """Accept the host's public key once, before the window closes, and replace its token. The first
        server enrolls as the hub; a manager then sets it as the network's hub."""
        self.check_permission("agent")
        network = self.load_locked()
        if hub and network.hub:
            frappe.throw(_("The network already has a hub. Enroll this server as a spoke."))
        if not hub and (not network.hub or self.name == network.hub):
            frappe.throw(_("Enroll spokes only, after the hub is set up"))
        if self.public_key:
            frappe.throw(_("This server is already enrolled. A manager can start a new enrollment."))
        if not self.enroll_before or now_datetime() > get_datetime(self.enroll_before):
            frappe.throw(_("The enrollment window has closed. A manager can start a new enrollment."))
        self.public_key = public_key
        self.save(ignore_permissions=True)
        if hub:  # no hub to compute statuses yet
            self.db_set("status", "Pending", update_modified=False)
            self.keep_hub_addresses(addresses or [])
        result = {"subnet": network.subnet, "address": self.address, "token": self.issue_token()}
        if not hub:
            result["hub_public_key"] = frappe.db.get_value(
                "VPN Server", network.hub, "public_key", for_update=True
            )
        return result

    def keep_hub_addresses(self, addresses: list[str]):
        try:
            addresses = [str(ipaddress.ip_address(address)) for address in addresses[:4]]
        except (TypeError, ValueError):
            frappe.throw(_("Expected the hub's public addresses"))
        frappe.cache.set_value(HUB_ADDRESSES.format(self.name), addresses, expires_in_sec=7 * 24 * 3600)

    @frappe.whitelist(methods=["GET"])
    def agent(self):
        self.check_permission("agent")
        frappe.local.response.update(
            {
                "type": "download",
                "filename": "host.py",
                "filecontent": Path(corridor.host.__file__).read_bytes(),
                "content_type": "text/x-python",
            }
        )

    @frappe.whitelist(methods=["POST"])
    def new_enrollment(self):
        self.check_permission("write")
        if self.name == self.load_locked().hub:
            frappe.throw(_("The hub cannot enroll again: every spoke pins its key"))
        self.public_key = None
        self.save()
        self.db_set(
            "enroll_before", add_to_date(now_datetime(), minutes=ENROLL_MINUTES), update_modified=False
        )
        self.issue_token()

    @frappe.whitelist(methods=["POST"])
    def get_configuration(self) -> dict:
        self.check_permission("agent")
        return self.load_locked().get_configuration(self)

    @frappe.whitelist(methods=["POST"])
    def report(
        self,
        revision: int,
        success: bool,
        agent: str,
        digest: str | None = None,
        hub_ping: dict | None = None,
        handshakes: dict | None = None,
        wake: bool | None = None,
        entrance: dict | None = None,
    ) -> dict:
        self.check_permission("agent")
        if revision < 1:
            frappe.throw(_("Expected a positive integer revision"))
        if success and not re.fullmatch(r"[0-9a-f]{64}", digest or ""):
            frappe.throw(_("Expected the applied configuration digest"))
        if hub_ping is not None and not self.is_hub_ping(hub_ping):
            frappe.throw(_("Expected the ping to the hub: reachable, and the round trip in milliseconds"))
        network = self.load_locked()
        if (handshakes is not None or wake is not None or entrance is not None) and self.name != network.hub:
            frappe.throw(_("Only the hub reports handshakes, its wake file and its Desk entrance"))
        if handshakes is not None and not self.is_handshakes(handshakes):
            frappe.throw(_("Expected the hub's latest handshake per peer key, in Unix seconds"))
        if entrance is not None and not DeskEntrance.is_report(entrance, network.subnet):
            frappe.throw(
                _("Expected the Desk entrance: HTTPS, name, expiry date, CA certificate and last error")
            )
        self.record_report(network, revision, digest if success else None, agent, hub_ping, wake)
        if handshakes:
            network.record_handshakes(handshakes)
        if entrance is not None:
            DeskEntrance(network).record(entrance)
        return {"accepted": True}

    @staticmethod
    def is_handshakes(handshakes: dict) -> bool:
        return len(handshakes) <= MAX_PEERS and all(
            isinstance(key, str) and type(seconds) is int and seconds >= 0
            for key, seconds in handshakes.items()
        )

    @staticmethod
    def is_hub_ping(ping: dict) -> bool:
        if set(ping) != {"reachable", "rtt_ms"} or type(ping["reachable"]) is not bool:
            return False
        round_trip = ping["rtt_ms"]
        if not ping["reachable"]:
            return round_trip is None
        return type(round_trip) in (int, float) and 0 <= round_trip < 60000

    def record_report(
        self,
        network,
        revision: int,
        digest: str | None,
        agent: str,
        hub_ping: dict | None,
        wake: bool | None,
    ):
        if not (self.reported_revision or 0) <= revision <= network.revision:
            frappe.throw(_("Report revision is out of order"))
        values = {
            "reported_revision": revision,
            "apply_success": digest is not None,
            "reported_digest": digest,
            "reported_at": now_datetime(),
            "agent_outdated": agent != WireGuard.get_agent_digest(),
            "hub_rtt_ms": (hub_ping or {}).get("rtt_ms") or 0,
            "hub_unreachable": bool(hub_ping) and not hub_ping["reachable"],
        }
        if wake is not None:
            values["wake_missing"] = not wake
        self.db_set(values, update_modified=False)
        if self.name == network.hub and digest is not None:
            network.release_addresses(revision)
        network.refresh_statuses(self.name)
        if self.name == network.hub:  # an open VPN Network form refreshes its checklist
            frappe.publish_realtime(
                HUB_REPORTED, doctype=network.doctype, docname=network.name, after_commit=True
            )
