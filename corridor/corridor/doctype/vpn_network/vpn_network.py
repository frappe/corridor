import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import frappe
from frappe import _
from frappe.model.document import Document
from frappe.utils import (
    add_to_date,
    cint,
    convert_utc_to_system_timezone,
    get_datetime,
    now_datetime,
)

from corridor.corridor.checklist import SetupChecklist
from corridor.corridor.desk_entrance import REPORTED_FIELDS, DeskEntrance
from corridor.corridor.invitations import APP, Invitations
from corridor.corridor.membership import MEMBER_OWNERS, MEMBER_ROLES, Membership
from corridor.corridor.request_check import RequestCheck
from corridor.corridor.telemetry import Telemetry
from corridor.host import MAX_PEERS, WireGuard


class VPNNetwork(Document):
    """Network settings. The row lock serializes allocation and revisions. Reads after it lock their
    rows too: Pilot turns MariaDB snapshot isolation off, so plain reads could return an older snapshot."""

    # begin: auto-generated types
    # This code is auto-generated. Do not modify anything in this block.

    from typing import TYPE_CHECKING

    if TYPE_CHECKING:
        from frappe.types import DF

        access_control: DF.Check
        desk_ca_certificate: DF.LongText | None
        desk_ca_fingerprint: DF.Data | None
        desk_certificate_error: DF.SmallText | None
        desk_certificate_expires: DF.Date | None
        desk_hostname: DF.Data | None
        desk_https: DF.Check
        desk_served_name: DF.Data | None
        guest_requests: DF.Literal["Off", "Log", "Deny"]
        hub: DF.Link | None
        hub_digest: DF.Data | None
        hub_endpoint: DF.Data | None
        https_entrance: DF.Check
        onboarding_minutes: DF.Int
        retired_addresses: DF.JSON | None
        revision: DF.Int
        send_telemetry: DF.Check
        stale_minutes: DF.Int
        subnet: DF.Data | None
        telemetry: DF.Literal["Pilot", "Site Config"]
        vpn_only_desk: DF.Check
        vpn_only_log: DF.Check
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
        # Not get_singles_dict(cast=True): it casts an empty Date to 0001-01-01.
        locked = self.load_locked()
        before = self.get_doc_before_save() or frappe._dict()
        for field in ("revision", "hub_digest", "retired_addresses", *REPORTED_FIELDS):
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
        DeskEntrance(self).validate(before)
        if self.send_telemetry and (not before.send_telemetry or self.telemetry != before.telemetry):
            Telemetry(self).get_credential()
        if any(
            self.get(field) != before.get(field)
            for field in (
                "subnet",
                "hub",
                "hub_endpoint",
                "access_control",
                "desk_hostname",
                "https_entrance",
            )
        ):
            self.revision = cint(self.revision) + 1
            self.hub_digest = None
            self.wake_hub()

    def on_update(self):
        if self.has_value_changed("revision") or self.has_value_changed("stale_minutes"):
            self.refresh_statuses(
                adds_rules=self.has_value_changed("access_control") or self.has_value_changed("hub")
            )
        enforced = self.vpn_only_desk and not self.vpn_only_log
        if enforced and (self.has_value_changed("vpn_only_desk") or self.has_value_changed("vpn_only_log")):
            # Frappe commits after each deleted session, which would end this save's transaction early.
            frappe.db.after_commit.add(RequestCheck(self).clear_staff_sessions)

    def validate_hub(self, previous: str | None):
        if previous and self.hub != previous:
            frappe.throw(_("Replacing the hub needs explicit reprovisioning"))
        if not self.hub:
            return
        if not self.subnet or not self.hub_endpoint:
            frappe.throw(_("The hub requires a subnet and a UDP endpoint"))
        hub = frappe.db.get_value(
            "VPN Server",
            self.hub,
            ["user", "enabled", "public_key", "routed_addresses"],
            as_dict=True,
            for_update=True,
        )
        if not hub or not hub.enabled or not hub.public_key or not self.is_eligible(hub.user, "VPN Server"):
            frappe.throw(_("The hub must be an enabled server with a key, whose user has the VPN Host role"))
        if hub.routed_addresses:
            frappe.throw(_("The hub cannot have routed addresses"))
        # A device routes these into its tunnel, so routing the hub's endpoint would loop it.
        changed = self.hub != previous or self.has_value_changed("hub_endpoint")
        if changed and self.hub_endpoint_host in self.get_routed_addresses():
            frappe.throw(_("A server routes the hub endpoint's address through the VPN"))

    @property
    def hub_endpoint_host(self) -> str | None:
        return urlsplit(f"//{self.hub_endpoint}").hostname if self.hub_endpoint else None

    @staticmethod
    def get_routed_addresses(**filters) -> list[str]:
        filters["routed_addresses"] = ("is", "set")
        query = frappe.qb.get_query(
            "VPN Server", fields=["routed_addresses"], filters=filters, for_update=True
        )
        return [address for value in query.run(pluck=True) for address in value.split()]

    def advance_revision(self, adds_rules: bool = False) -> int:
        """`adds_rules` when the change can add access rules, such as a new member or grant."""
        self.db_set({"revision": cint(self.revision) + 1, "hub_digest": None}, update_modified=False)
        if self.hub:
            self.wake_hub()
        self.refresh_statuses(adds_rules=adds_rules)
        return self.revision

    def refresh_statuses(self, name: str | None = None, adds_rules: bool = False):
        """Store each server's status, or only server `name`'s after its report. A change runs the
        VPN Server Health notification. Only a change that adds access rules checks their limit, so
        removing grants or devices always works."""
        if not self.hub:
            return
        membership = Membership.load(self, name)
        if adds_rules:
            membership.validate_access_rules()
        deadline = add_to_date(now_datetime(), minutes=-(cint(self.stale_minutes) or 5))
        filters = {"name": name} if name else None
        servers = frappe.qb.get_query(
            "VPN Server", fields=["*"], filters=filters, order_by="name asc", for_update=True
        )
        for server in servers.run(as_dict=True):
            status = self.get_server_status(server, membership, deadline)
            if status != server.status:
                document = frappe.get_doc("VPN Server", server.name, for_update=True)
                document.db_set("status", status, update_modified=False)

    @staticmethod
    def record_handshakes(handshakes: dict[str, int]):
        """Store each member's latest handshake from the hub. Moves under a minute are not written,
        so an active peer costs about one write per WireGuard rekey. An older report never moves it back."""
        received = time.time()
        for doctype in MEMBER_ROLES:
            changes = {}
            fields = ["name", "public_key", "last_handshake"]
            for member in frappe.qb.get_query(doctype, fields=fields, for_update=True).run(as_dict=True):
                seconds = handshakes.get(member.public_key)
                if not seconds or seconds > received:  # a hub clock running ahead
                    continue
                seen = convert_utc_to_system_timezone(datetime.fromtimestamp(seconds, UTC)).replace(
                    tzinfo=None
                )
                if not member.last_handshake or (seen - member.last_handshake).total_seconds() >= 60:
                    changes[member.name] = {"last_handshake": seen}
            frappe.db.bulk_update(doctype, changes, update_modified=False)

    @staticmethod
    def get_server_status(server, membership: Membership, deadline) -> str:
        """A missing report outranks the applied state: the host may have stopped running."""
        if not server.public_key:
            return "Not Enrolled"
        if not server.reported_at:
            return "Never Reported" if get_datetime(server.creation) < deadline else "Pending"
        if get_datetime(server.reported_at) < deadline:
            return "Stale"
        if membership.is_current(server):
            return "Current"
        if not server.apply_success:
            return "Failed"
        return "Pending"

    @staticmethod
    def wake_hub():
        """After commit, tell the hub's agent to apply: a root systemd path unit watches this file.
        The agent's timer catches anything missed."""
        frappe.db.after_commit.add(VPNNetwork.write_wake)

    @staticmethod
    def write_wake():
        path = VPNNetwork.get_wake_path()
        path.parent.mkdir(exist_ok=True)
        path.write_text(str(time.time_ns()))  # a new value, so the path unit and the agent both see it

    @staticmethod
    def get_wake_path() -> Path:
        return Path(frappe.get_site_path("corridor", "wake")).absolute()

    @staticmethod
    def is_eligible(user: str, doctype: str) -> bool:
        """Locked reads: Frappe caches roles, and a plain read can be older than the network lock.
        Frappe gives Administrator every role without Has Role rows."""
        if not frappe.db.get_value("User", user, "enabled", for_update=True):
            return False
        role = {"parenttype": "User", "parent": user, "role": MEMBER_ROLES[doctype]}
        return user == "Administrator" or bool(frappe.db.get_value("Has Role", role, for_update=True))

    def allocate_address(self) -> str:
        """Reserve capacity for disabled members too, so enabling one cannot overflow the hub."""
        if not self.subnet:
            frappe.throw(_("Set the network subnet first"))
        used = set(self.get_retired_addresses())
        for doctype in MEMBER_ROLES:
            used.update(frappe.qb.get_query(doctype, fields=["address"], for_update=True).run(pluck=True))
        if len(used) >= MAX_PEERS + 1:
            frappe.throw(_("The network has its maximum number of members. Delete unused members first."))
        for host in WireGuard.parse_subnet(self.subnet).hosts():
            if str(host) not in used:
                return str(host)
        frappe.throw(
            _(
                "The subnet has no free address. Delete unused members; their addresses free up once the hub applies that."
            )
        )

    def retire_address(self, address: str):
        """Keep a deleted member's address until the hub applies the current revision, which lacks it."""
        if not self.hub:
            return
        retired = self.get_retired_addresses()
        retired[address] = cint(self.revision)
        self.db_set("retired_addresses", frappe.as_json(retired), update_modified=False)

    def release_addresses(self, applied: int):
        retired = self.get_retired_addresses()
        kept = {address: revision for address, revision in retired.items() if revision > applied}
        if kept != retired:
            self.db_set("retired_addresses", frappe.as_json(kept) if kept else None, update_modified=False)

    def get_retired_addresses(self) -> dict[str, int]:
        return dict(frappe.parse_json(self.retired_addresses or "{}"))

    def get_configuration(self, member) -> dict:
        snapshot = Membership.load(self, member.name).get_configuration(member)
        if member.name == self.hub:
            snapshot["revision"] = self.issue_hub_digest(WireGuard.get_digest(snapshot))
        return snapshot

    def issue_hub_digest(self, digest: str) -> int:
        """One hub digest per revision, so owner changes that skip User hooks still advance it. Returns
        the revision for this digest."""
        if self.hub_digest != digest:
            if self.hub_digest:
                self.advance_revision()
            self.db_set("hub_digest", digest, update_modified=False)
        return self.revision

    @frappe.whitelist(methods=["POST"])
    def invite_engineers(self, emails: str) -> dict:
        """Frappe checks that the inviter may grant VPN Engineer."""
        from frappe.core.api.user_invitation import invite_by_email

        since = now_datetime()
        result = invite_by_email(emails, ["VPN Engineer"], "/desk/vpn-device", APP)
        return {**result, "mail": Invitations.get_mail(result["invited_emails"], since)}

    @frappe.whitelist(methods=["GET"])
    def get_setup(self) -> list[dict]:
        return SetupChecklist(self).get_steps()

    @frappe.whitelist(methods=["GET"])
    def get_invitations(self) -> dict:
        return Invitations.get_pending()

    @frappe.whitelist(methods=["POST"])
    def resend_invitation(self, invitation: str) -> dict:
        self.check_permission("write")
        return Invitations.resend(invitation)

    @frappe.whitelist(methods=["POST"])
    def cancel_invitation(self, invitation: str):
        self.check_permission("write")
        Invitations.cancel(invitation)

    @staticmethod
    def is_membership_change(user, method: str) -> bool:
        """Whether a User change can change membership or the hub: only these take the network lock."""
        relevant = set(MEMBER_ROLES.values())
        previous = user.get_doc_before_save()
        return (
            method == "on_trash"
            or not previous
            or previous.enabled != user.enabled
            or {row.role for row in previous.roles} & relevant != {row.role for row in user.roles} & relevant
        )

    def on_user_change(self, user, method: str):
        """Refuse a User change in `validate`, before Frappe writes it: its save commits when it signs the
        user out for a changed user type. Then track owner eligibility."""
        roles = {row.role for row in user.roles}
        hub_user = frappe.db.get_value("VPN Server", self.hub, "user", for_update=True) if self.hub else None
        if hub_user == user.name and (method == "on_trash" or not user.enabled or "VPN Host" not in roles):
            frappe.throw(_("The hub account must stay enabled with the VPN Host role"))
        if not self.has_members(user.name):
            return
        if method != "validate":
            self.advance_revision()
            return
        previous = user.get_doc_before_save()
        previous_roles = {row.role for row in previous.roles} if previous and previous.enabled else set()
        if (
            self.hub
            and self.access_control
            and user.enabled
            and (roles - previous_roles) & set(MEMBER_ROLES.values())
        ):
            Membership.load(self, user=user).validate_access_rules()

    @staticmethod
    def has_members(user: str) -> bool:
        return any(
            frappe.db.get_value(doctype, {owner: user, "enabled": 1}, for_update=True)
            for doctype, owner in MEMBER_OWNERS.items()
        )


class VPNMember(Document):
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
        if before and self.public_key != before.public_key:  # the last handshake was the old key's
            self.last_handshake = None
        if self.public_key and any(
            frappe.db.get_value(
                doctype, {"public_key": self.public_key, "name": ("!=", self.name)}, for_update=True
            )
            for doctype in MEMBER_ROLES
        ):
            frappe.throw(_("This WireGuard key is already in use"), frappe.UniqueValidationError)
        if not self.enabled and self.name == network.hub:
            frappe.throw(_("The hub must stay enabled"))
        return network

    def on_update(self):
        if any(self.has_value_changed(field) for field in ("enabled", "public_key", "routed_addresses")):
            before = self.get_doc_before_save()
            is_joining = bool(
                self.enabled and self.public_key and not (before and before.enabled and before.public_key)
            )
            VPNNetwork.load_locked().advance_revision(adds_rules=is_joining)

    def on_trash(self):
        """Frappe has locked this row already, so a concurrent change may deadlock and be retried."""
        VPNNetwork.load_locked()

    def after_delete(self):
        """Always a new revision: this copy's `enabled` may be older than the locked row's."""
        network = VPNNetwork.load_locked()
        network.advance_revision()
        network.retire_address(self.address)

    def load_locked(self) -> VPNNetwork:
        network = VPNNetwork.load_locked()
        self.flags.for_update = True
        self.reload()
        return network


def has_desk_access() -> bool:
    return bool(frappe.has_permission("VPN Device", "read") or frappe.has_permission("VPN Network", "read"))


def refresh_statuses():
    VPNNetwork.load_locked().refresh_statuses()


def on_user_change(user, method=None):
    if VPNNetwork.is_membership_change(user, method):
        VPNNetwork.load_locked().on_user_change(user, method)
