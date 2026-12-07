import frappe
from frappe import _

no_cache = 1


def get_context(context):
    if frappe.session.user == "Guest":
        raise frappe.PermissionError
    path = frappe.form_dict.get("redirect-to") or "/desk"
    if not path.startswith("/"):  # the VPN address stays the host
        path = "/desk"
    desk_url = frappe.get_cached_doc("VPN Network").get_desk_url()
    context.vpn_url = desk_url + path if desk_url else None
    context.title = _("Use the VPN")
