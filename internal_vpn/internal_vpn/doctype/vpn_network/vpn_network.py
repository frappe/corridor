import ipaddress
import logging
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

import frappe
from frappe import _
from frappe.model.document import Document
from frappe.query_builder import DocType
from frappe.query_builder.functions import Min
from frappe.utils import add_to_date, cint, convert_utc_to_system_timezone, get_datetime, now_datetime
from werkzeug.exceptions import abort
from werkzeug.utils import redirect

from internal_vpn.host import MAX_PEERS, Host, WireGuard
from internal_vpn.internal_vpn.telemetry import Telemetry

MEMBER_ROLES = {"VPN Server": "VPN Host", "VPN Device": "VPN Engineer"}
MEMBER_OWNERS = {"VPN Server": "user", "VPN Device": "owner"}
# What a guest may reach: Frappe's sign-in with each of its settings and what its page loads,
# invitations, Pilot's uptime ping, and the Flow server's callback, which checks its own token.
GUEST_PATHS = frozenset(
    {
        "/login",
        "/website_script.js",
        "/api/method/frappe.translate.get_boot_translations",
        "/api/method/login",
        "/api/method/logout",
        "/api/method/frappe.www.login.send_login_link",
        "/api/method/frappe.www.login.login_via_key",
        "/update-password",
        "/api/method/frappe.core.doctype.user.user.reset_password",
        "/api/method/frappe.core.doctype.user.user.update_password",
        "/api/method/frappe.core.doctype.user.user.test_password_strength",
        "/qrcode",
        "/api/method/frappe.core.api.user_invitation.accept_invitation",
        "/api/method/ping",
        "/api/method/frappe.flow.daemon.callback.callback",
    }
)
GUEST_PATH_PREFIXES = ("/assets/", "/files/")
# What VPN-only staff reach off the VPN: the page that sends them there, and sign-out.
OFF_VPN_PATHS = frozenset({"/use-vpn", "/logout"})
# The realtime server checks sessions through these, from the server, not over the VPN.
REALTIME_PATHS = frozenset(
    {"/api/method/frappe.realtime.get_user_info", "/api/method/frappe.realtime.has_permission"}
)


class VPNNetwork(Document):
    """Network settings. The row lock serializes allocation and revisions. Reads after it lock their
    rows too: Pilot turns MariaDB snapshot isolation off, so plain reads could return an older snapshot."""

    # begin: auto-generated types
    # This code is auto-generated. Do not modify anything in this block.

    from typing import TYPE_CHECKING

    if TYPE_CHECKING:
        from frappe.types import DF

        access_control: DF.Check
        guest_requests: DF.Literal["Log", "Deny"]
        hub: DF.Link | None
        hub_digest: DF.Data | None
        hub_endpoint: DF.Data | None
        onboarding_minutes: DF.Int
        retired_addresses: DF.JSON | None
        revision: DF.Int
        stale_minutes: DF.Int
        subnet: DF.Data | None
        telemetry: DF.Literal["", "Pilot", "Site Config"]
        vpn_only_desk: DF.Check
    # end: auto-generated types

    @staticmethod
    def load_locked() -> "VPNNetwork":
        return frappe.get_doc("VPN Network", "VPN Network", for_update=True)

    @staticmethod
    def parse_or_throw(parser, value):
        try:
            return parser(value)
        except (TypeError, ValueError) as error:
            frappe.throw(str(error))

    def validate(self):
        # System fields come from the locked row: members bump the revision without touching `modified`.
        locked = frappe.db.get_singles_dict(self.doctype, for_update=True, cast=True)
        before = self.get_doc_before_save() or frappe._dict()
        for field in ("revision", "hub_digest", "retired_addresses"):
            self.set(field, locked.get(field))
        if self.subnet:
            self.subnet = str(self.parse_or_throw(WireGuard.parse_subnet, self.subnet))
        if self.subnet != before.subnet and any(
            frappe.qb.get_query(doctype, fields=["name"], limit=1, for_update=True).run()
            for doctype in MEMBER_ROLES
        ):
            frappe.throw(_("Change the subnet before adding servers or devices"))
        if self.hub_endpoint:
            self.hub_endpoint = self.parse_or_throw(WireGuard.parse_endpoint, self.hub_endpoint)
        if 0 < cint(self.stale_minutes) < 2:
            frappe.throw(_("Stale After must be at least 2 minutes, as spokes report about once a minute"))
        self.validate_hub(before.hub)
        if self.telemetry and self.telemetry != before.telemetry:
            Telemetry(self).credential()
        if any(
            self.get(field) != before.get(field)
            for field in ("subnet", "hub", "hub_endpoint", "access_control")
        ):
            self.revision = cint(self.revision) + 1
            self.hub_digest = None
            self.enqueue_hub_apply()

    def on_update(self):
        if self.has_value_changed("revision") or self.has_value_changed("stale_minutes"):
            self.refresh_statuses()
        if self.has_value_changed("vpn_only_desk") and self.vpn_only_desk:
            self.clear_staff_sessions()

    def clear_staff_sessions(self):
        """Sessions from before VPN-Only Desk may belong to the public domain, and realtime accepts
        any session. The current one stays, so this save completes."""
        from frappe.sessions import clear_sessions

        sessions = frappe.qb.DocType("Sessions")
        for user in frappe.qb.from_(sessions).select(sessions.user).distinct().run(pluck=True):
            if self.is_vpn_required(user):
                clear_sessions(user, keep_current=user == frappe.session.user, force=True)

    def end_onboarding_sessions(self):
        """An engineer may sign in on the public domain inside the onboarding window, and realtime would
        still accept that session after it. A session started after the window came over the VPN."""
        from frappe.sessions import delete_session

        if not self.vpn_only_desk:
            return
        device, sessions = DocType("VPN Device"), DocType("Sessions")
        firsts = frappe.qb.from_(device).select(device.owner, Min(device.creation)).groupby(device.owner)
        ends = {}
        for user, first in firsts.run():
            end = add_to_date(first, minutes=cint(self.onboarding_minutes))
            if end < now_datetime():
                ends[user] = end
        if not ends:
            return
        query = frappe.qb.from_(sessions).select(sessions.sid, sessions.user, sessions.sessiondata)
        for sid, user, data in query.where(sessions.user.isin(list(ends))).run():
            started = frappe.parse_json(data).get("creation")  # get_datetime(None) is now
            if (not started or get_datetime(started) < ends[user]) and self.is_vpn_required(user):
                delete_session(sid_hash=sid, user=user, reason="Onboarding window ended")

    def validate_hub(self, previous: str | None):
        if previous and self.hub != previous:
            frappe.throw(_("Replacing the hub needs explicit reprovisioning"))
        if not self.hub:
            return
        if not self.subnet or not self.hub_endpoint:
            frappe.throw(_("The hub requires a subnet and a UDP endpoint"))
        hub = frappe.db.get_value(
            "VPN Server", self.hub, ["user", "enabled", "public_key"], as_dict=True, for_update=True
        )
        if not hub or not hub.enabled or not hub.public_key or not self.is_eligible(hub.user, "VPN Server"):
            frappe.throw(_("The hub must be an enabled server with a key, whose user has the VPN Host role"))

    def advance_revision(self) -> int:
        self.db_set({"revision": cint(self.revision) + 1, "hub_digest": None}, update_modified=False)
        if self.hub:
            self.enqueue_hub_apply()
        self.refresh_statuses()
        return self.revision

    def refresh_statuses(self, name: str | None = None):
        """Store each server's status, or only server `name`'s after its report. A change runs the
        VPN Server Health notification."""
        if not self.hub:
            return
        hub, members = self.get_membership(name)
        deadline = add_to_date(now_datetime(), minutes=-(cint(self.stale_minutes) or 5))
        filters = {"name": name} if name else None
        servers = frappe.qb.get_query(
            "VPN Server", fields=["*"], filters=filters, order_by="name asc", for_update=True
        )
        for server in servers.run(as_dict=True):
            status = self.get_server_status(server, hub, members, deadline)
            if status != server.status:
                frappe.get_doc("VPN Server", server.name).db_set("status", status, update_modified=False)

    @staticmethod
    def record_handshakes(handshakes: dict[str, int]):
        """Store each member's latest handshake from the hub. Moves under a minute are not written,
        so an active peer costs about one write per WireGuard rekey."""
        for doctype in MEMBER_ROLES:
            for member in frappe.get_all(doctype, fields=["name", "public_key", "last_handshake"], limit=0):
                seconds = handshakes.get(member.public_key)
                if not seconds:
                    continue
                seen = convert_utc_to_system_timezone(datetime.fromtimestamp(seconds, UTC)).replace(
                    tzinfo=None
                )
                if not member.last_handshake or abs((seen - member.last_handshake).total_seconds()) >= 60:
                    frappe.db.set_value(doctype, member.name, "last_handshake", seen, update_modified=False)

    def get_server_status(self, server, hub, members, deadline) -> str:
        """A missing report outranks the applied state: the host may have stopped running."""
        if not server.reported_at:
            return "Never Reported" if get_datetime(server.creation) < deadline else "Pending"
        if get_datetime(server.reported_at) < deadline:
            return "Stale"
        if self.is_current(server, hub, members):
            return "Current"
        if not server.apply_success:
            return "Failed"
        return "Pending"

    @staticmethod
    def enqueue_hub_apply():
        """Apply on the hub after commit. The scheduled run catches anything missed."""
        if frappe.conf.get("internal_vpn_interface"):
            frappe.enqueue(apply_hub, queue="short", enqueue_after_commit=True)

    @staticmethod
    def is_eligible(user: str, doctype: str) -> bool:
        enabled = frappe.db.get_value("User", user, "enabled")
        return bool(enabled) and MEMBER_ROLES[doctype] in frappe.get_roles(user)

    def is_vpn_required(self, user: str) -> bool:
        """Whether VPN-Only Desk limits this user. Engineers are exempt until their first device is
        older than the onboarding window."""
        if not self.vpn_only_desk or frappe.get_cached_value("User", user, "user_type") != "System User":
            return False
        roles = frappe.get_roles(user)
        if user == "Administrator" or "VPN Manager" in roles or "VPN Engineer" not in roles:
            return True
        first = frappe.get_all(
            "VPN Device", {"owner": user}, pluck="creation", order_by="creation asc", limit=1
        )
        return bool(first) and get_datetime(first[0]) < add_to_date(
            now_datetime(), minutes=-cint(self.onboarding_minutes)
        )

    @property
    def is_request_over_vpn(self) -> bool:
        """Only nginx sets X-Real-IP: Pilot from the address it verified, the VPN entrance from the
        WireGuard peer. A missing or foreign address is not the VPN."""
        address = frappe.get_request_header("X-Real-IP")
        try:
            return ipaddress.ip_address(address) in WireGuard.parse_subnet(self.subnet)
        except (TypeError, ValueError):
            return False

    def get_desk_url(self) -> str | None:
        address = frappe.db.get_value("VPN Server", self.hub, "address") if self.hub else None
        return f"http://{address}" if address else None

    def allocate_address(self) -> str:
        """Reserve capacity for disabled members too, so enabling one cannot overflow the hub."""
        if not self.subnet:
            frappe.throw(_("Set the network subnet first"))
        used = {
            address
            for doctype in MEMBER_ROLES
            for address in frappe.qb.get_query(doctype, fields=["address"], for_update=True).run(pluck=True)
        } | set(self.get_retired_addresses())
        if len(used) >= MAX_PEERS + 1:
            frappe.throw(_("Network member limit reached; delete unused members first"))
        address = next(
            (str(ip) for ip in WireGuard.parse_subnet(self.subnet).hosts() if str(ip) not in used), None
        )
        if not address:
            frappe.throw(_("Subnet exhausted"))
        return address

    def retire_address(self, address: str):
        """Keep a deleted member's address until the hub applies the current revision, which lacks it."""
        if not self.hub:
            return
        retired = self.get_retired_addresses()
        retired[address] = cint(self.revision)
        self.db_set("retired_addresses", frappe.as_json(retired), update_modified=False)

    def release_addresses(self, applied: int):
        """The hub applied revision `applied`: the addresses retired by then are free."""
        retired = self.get_retired_addresses()
        kept = {address: revision for address, revision in retired.items() if revision > applied}
        if kept != retired:
            self.db_set("retired_addresses", frappe.as_json(kept) if kept else None, update_modified=False)

    def get_retired_addresses(self) -> dict[str, int]:
        return dict(frappe.parse_json(self.retired_addresses or "{}"))

    def get_membership(self, name: str | None = None) -> tuple[dict, dict[str, dict]]:
        """Enabled members with enabled, eligible owners. With `name`, only that member and the hub."""
        names = [self.hub, name] if name and name != self.hub else None
        members = {}
        for doctype, role in MEMBER_ROLES.items():
            for row in self.query_members(doctype, role, names):
                members[row.name] = frappe._dict(row, doctype=doctype)
        hub = members.get(self.hub)
        if not hub:
            frappe.throw(_("Select an active hub before configuring the network"))
        return hub, dict(sorted(members.items()))

    @staticmethod
    def query_members(doctype: str, role: str, names: list[str] | None) -> list[dict]:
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

    def is_current(self, member, hub, members) -> bool:
        """Match the applied state, not tunnel health."""
        desired = WireGuard.digest(self.build_configuration(member, hub, members))
        return bool(
            member.apply_success
            and member.reported_digest == desired
            and (member.name != hub.name or member.reported_revision == self.revision)
        )

    def get_configuration(self, member) -> dict:
        snapshot = self.build_configuration(member, *self.get_membership(member.name))
        if member.name == self.hub:
            self.issue_hub_digest(snapshot)
        return snapshot

    def issue_hub_digest(self, snapshot: dict):
        """One hub digest per revision, so owner changes that skip User hooks still advance it."""
        digest = WireGuard.digest(snapshot)
        if self.hub_digest == digest:
            return
        if self.hub_digest:
            snapshot["revision"] = self.advance_revision()
        self.db_set("hub_digest", digest, update_modified=False)

    def build_configuration(self, member, hub, members) -> dict:
        """Protocol v3 snapshot. The hub lists every member as a /32, plus the servers for its rules;
        a spoke lists only the hub."""

        def entry(peer, endpoint, allowed_ips):
            return {
                "public_key": peer.public_key,
                "address": peer.address,
                "endpoint": endpoint,
                "allowed_ips": allowed_ips,
            }

        is_hub = member.name == hub.name
        if member.name not in members:
            peers = []
        elif is_hub:
            peers = [
                entry(peer, None, f"{peer.address}/32") for name, peer in members.items() if name != hub.name
            ]
        else:
            peers = [entry(hub, self.hub_endpoint, self.subnet)]
        return {
            "version": 3,
            "topology": "hub" if is_hub else "spoke",
            "name": member.name,
            "revision": self.revision,
            "subnet": self.subnet,
            "address": member.address,
            "public_key": member.public_key,
            "peers": peers,
            "access": self.build_access(hub, members) if is_hub else None,
        }

    def build_access(self, hub, members) -> dict:
        """Hub rules: servers reach each other, devices reach servers, and nothing opens a device.
        With access control on, a device reaches only the servers its owner is granted in VPN Access."""
        services = [
            peer for name, peer in members.items() if peer.doctype == "VPN Server" and name != hub.name
        ]
        access = {
            "restricted": bool(self.access_control),
            "services": [s.address for s in services],
            "rules": [],
        }
        if not self.access_control:
            return access
        addresses = {service.name: service.address for service in services}
        grants = defaultdict(list)
        for grant in frappe.qb.get_query(
            "VPN Access", fields=["server", "user", "ports"], order_by="server asc", for_update=True
        ).run(as_dict=True):
            if grant.server in addresses:
                grants[grant.user].append(grant)
        for device in (peer for peer in members.values() if peer.doctype == "VPN Device"):
            for grant in grants[device.owner]:
                access["rules"].append(
                    {
                        "source": device.address,
                        "destination": addresses[grant.server],
                        "ports": grant.ports or "",
                    }
                )
        return access

    @frappe.whitelist(methods=["POST"])
    def invite_engineers(self, emails: str) -> dict[str, list[str]]:
        """Frappe checks that the inviter may grant VPN Engineer."""
        from frappe.core.api.user_invitation import invite_by_email

        return invite_by_email(emails, ["VPN Engineer"], "/desk/vpn-device", "internal_vpn")

    def on_user_change(self, user, method: str):
        """Track owner eligibility changes; keep the hub eligible."""
        relevant = set(MEMBER_ROLES.values())
        roles = {row.role for row in user.roles}
        previous = user.get_doc_before_save()
        unchanged = (
            previous
            and previous.enabled == user.enabled
            and {row.role for row in previous.roles} & relevant == roles & relevant
        )
        if method != "on_trash" and unchanged:
            return

        hub_user = frappe.db.get_value("VPN Server", self.hub, "user", for_update=True) if self.hub else None
        if hub_user == user.name and (method == "on_trash" or not user.enabled or "VPN Host" not in roles):
            frappe.throw(_("The hub account must stay enabled with the VPN Host role"))
        if any(
            frappe.db.get_value(doctype, {owner: user.name, "enabled": 1}, for_update=True)
            for doctype, owner in MEMBER_OWNERS.items()
        ):
            self.advance_revision()

    def apply_on_hub(self):
        """Apply membership to the hub's own interface. Only the hub's site has `internal_vpn_interface`."""
        interface = frappe.conf.get("internal_vpn_interface")
        if not interface or not self.hub:
            return
        hub = frappe.get_doc("VPN Server", self.hub, for_update=True)
        config = {"name": hub.name, "address": hub.address, "public_key": hub.public_key}
        host = Host({**config, "interface": interface, "subnet": self.subnet, "topology": "hub"}, sudo=True)
        state = Path(frappe.conf.get("internal_vpn_state_dir") or "/var/lib/internal-vpn")
        try:
            host.converge(
                state,
                lambda: self.get_configuration(hub),
                lambda revision, digest: hub.record_report(self, revision, digest),
            )
            host.stage = "handshakes"
            self.record_handshakes(host.wireguard.handshakes())
        except Exception:  # noqa: BLE001 - keep the recorded failure report instead of rolling it back
            frappe.log_error(title=f"Internal VPN hub apply failed at {host.stage}")

    def check_request(self):
        """Guests reach only sign-in, and with VPN-Only Desk on, staff reach this site only over the VPN."""
        user = frappe.session.user
        if user in ("", "Guest"):
            self.check_guest()
        else:
            self.check_staff(user)

    @staticmethod
    def get_request_path() -> str:
        """What Frappe serves: it runs a `cmd` form field on any path, before routing."""
        cmd = frappe.form_dict.cmd
        return f"/api/method/{cmd}" if cmd else frappe.request.path.rstrip("/") or "/"

    def check_staff(self, user: str):
        path = self.get_request_path()
        if path in REALTIME_PATHS or path in OFF_VPN_PATHS or self.is_open_path(path):
            return
        if not self.is_vpn_required(user) or self.is_request_over_vpn:
            return
        request = frappe.request
        if request.method in ("GET", "HEAD") and not path.startswith("/api/"):
            abort(redirect("/use-vpn?" + urlencode({"redirect-to": request.full_path.rstrip("?")})))
        raise frappe.PermissionError(_("Use the VPN to reach this site"))

    @staticmethod
    def is_open_path(path: str) -> bool:
        return path in GUEST_PATHS or (path.startswith(GUEST_PATH_PREFIXES) and ".." not in path)

    def check_guest(self):
        if len(frappe.get_request_header("Authorization", "").split(" ")) == 2:
            return  # Frappe refuses a token that did not sign in, right after the auth hooks
        request = frappe.request
        path = self.get_request_path()
        if self.is_open_path(path):
            return
        # The realtime server checks every socket, guests' too: logging those would hide the rest.
        if request.path not in REALTIME_PATHS:
            log = frappe.logger("internal_vpn.guest")
            log.setLevel(logging.INFO)  # Frappe keeps only errors outside developer mode
            log.info("%s %s %r from %s", self.guest_requests, request.method, path, frappe.local.request_ip)
        if self.guest_requests != "Deny":
            return
        if request.method in ("GET", "HEAD") and not path.startswith("/api/"):
            abort(redirect("/login?" + urlencode({"redirect-to": request.full_path.rstrip("?")})))
        raise frappe.PermissionError

    def login_via_key(self, key: str):
        """Send VPN-only staff to the hub's VPN address before the one-time key is used, so their
        session starts there."""
        from frappe.www.login import login_via_key

        user = frappe.cache.get_value(f"one_time_login_key:{key}")
        desk_url = (
            user and self.is_vpn_required(user) and not self.is_request_over_vpn and self.get_desk_url()
        )
        if desk_url:
            frappe.local.response["type"] = "redirect"
            frappe.local.response["location"] = (
                f"{desk_url}/api/method/frappe.www.login.login_via_key?{urlencode({'key': key})}"
            )
            return
        login_via_key(key)


class VPNMember(Document):
    """A VPN Server or VPN Device. Its address is reused only after it is deleted and the hub has
    applied that; membership changes advance the network revision."""

    system_fields = ("address", "last_handshake")

    def before_insert(self):
        for field in self.system_fields:
            self.set(field, None)
        self.address = VPNNetwork.load_locked().allocate_address()

    def validate(self):
        network = VPNNetwork.load_locked()
        before = self.get_doc_before_save()
        if before:
            for field in self.system_fields:
                self.set(field, before.get(field))
        # A server has no key until it enrolls; a device checks for its own.
        self.public_key = (
            VPNNetwork.parse_or_throw(WireGuard.validate_public_key, self.public_key)
            if self.public_key
            else None
        )
        if self.public_key and any(
            frappe.db.get_value(
                doctype, {"public_key": self.public_key, "name": ("!=", self.name)}, for_update=True
            )
            for doctype in MEMBER_ROLES
        ):
            frappe.throw(_("This WireGuard key is already in use"), frappe.UniqueValidationError)
        if not self.enabled and self.name == network.hub:
            frappe.throw(_("The hub must stay enabled"))

    def on_update(self):
        if self.has_value_changed("enabled") or self.has_value_changed("public_key"):
            VPNNetwork.load_locked().advance_revision()

    def on_trash(self):
        """Lock before Frappe deletes the row, or allocation could deadlock on it."""
        VPNNetwork.load_locked()

    def after_delete(self):
        """Always a new revision: this copy's `enabled` may be older than the locked row's."""
        network = VPNNetwork.load_locked()
        network.advance_revision()
        network.retire_address(self.address)

    def load_locked(self) -> VPNNetwork:
        """Lock the network, then reload this member from the database with a row lock."""
        network = VPNNetwork.load_locked()
        self.flags.for_update = True
        self.reload()
        return network


def has_desk_access() -> bool:
    return bool(frappe.has_permission("VPN Device", "read") or frappe.has_permission("VPN Network", "read"))


def apply_hub():
    VPNNetwork.load_locked().apply_on_hub()


def check_request():
    frappe.get_cached_doc("VPN Network").check_request()


@frappe.whitelist(allow_guest=True, methods=["GET"])  # nosemgrep
def login_via_key(key: str):
    """Overrides Frappe's sign-in link, which must stay open to guests."""
    frappe.get_cached_doc("VPN Network").login_via_key(key)


def end_onboarding_sessions():
    frappe.get_cached_doc("VPN Network").end_onboarding_sessions()


def refresh_statuses():
    """Scheduled, so servers that stop reporting turn Stale."""
    VPNNetwork.load_locked().refresh_statuses()


def on_user_change(user, method=None):
    VPNNetwork.load_locked().on_user_change(user, method)


def after_install():
    """Sign in with an email link only; Administrator gets in with `bench browse`."""
    frappe.db.set_single_value("System Settings", {"login_with_email_link": 1, "disable_user_pass_login": 1})
