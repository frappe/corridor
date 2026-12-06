import frappe
from frappe import _

from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNMember


class VPNDevice(VPNMember):
    """An engineer's device. The engineer who creates it owns it."""

    # begin: auto-generated types
    # This code is auto-generated. Do not modify anything in this block.

    from typing import TYPE_CHECKING

    if TYPE_CHECKING:
        from frappe.types import DF

        address: DF.Data | None
        enabled: DF.Check
        label: DF.Data
        last_handshake: DF.Datetime | None
        public_key: DF.Data | None
    # end: auto-generated types

    def validate(self):
        super().validate()
        # Not mandatory in the form: it makes the keys on save when the field is empty.
        if not self.public_key:
            frappe.throw(
                _("Enter this device's WireGuard public key, or save it from its form, which makes one")
            )

    def onload(self):
        network = self.load_locked()
        if network.hub:
            self.set_onload("configuration", network.get_configuration(self))


def on_doctype_update():
    """VPN-Only Desk looks up each engineer's first device on every request."""
    frappe.db.add_index("VPN Device", ["owner", "creation"])
