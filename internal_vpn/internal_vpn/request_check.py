import ipaddress
import logging
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import frappe
from frappe import _
from werkzeug.exceptions import abort
from werkzeug.utils import redirect

from internal_vpn.host import WireGuard
from internal_vpn.internal_vpn.checklist import ENTRANCE_SEEN

if TYPE_CHECKING:
    from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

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


class RequestCheck:
    """Runs before Frappe handles each request: guests reach only sign-in, and with VPN-Only Desk on,
    limited staff reach this site only over the VPN."""

    def __init__(self, network: "VPNNetwork"):
        self.network = network

    def check(self):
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
        if self.is_request_over_vpn and not frappe.cache.get_value(ENTRANCE_SEEN):
            frappe.cache.set_value(ENTRANCE_SEEN, 1)  # for the setup checklist
        path = self.get_request_path()
        if path in REALTIME_PATHS or path in OFF_VPN_PATHS or self.is_open_path(path):
            return
        if not self.network.is_vpn_required(user) or self.is_request_over_vpn:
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
            log.info(
                "%s %s %r from %s", self.network.guest_requests, request.method, path, frappe.local.request_ip
            )
        if self.network.guest_requests != "Deny":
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
            user
            and self.network.is_vpn_required(user)
            and not self.is_request_over_vpn
            and self.network.get_desk_url()
        )
        if desk_url:
            frappe.local.response["type"] = "redirect"
            frappe.local.response["location"] = (
                f"{desk_url}/api/method/frappe.www.login.login_via_key?{urlencode({'key': key})}"
            )
            return
        login_via_key(key)

    @property
    def is_request_over_vpn(self) -> bool:
        """Only nginx sets X-Real-IP: Pilot from the address it verified, the VPN entrance from the
        WireGuard peer. A missing or foreign address is not the VPN."""
        address = frappe.get_request_header("X-Real-IP")
        try:
            return ipaddress.ip_address(address) in WireGuard.parse_subnet(self.network.subnet)
        except (TypeError, ValueError):
            return False


def check_request():
    RequestCheck(frappe.get_cached_doc("VPN Network")).check()


@frappe.whitelist(allow_guest=True, methods=["GET"])  # nosemgrep
def login_via_key(key: str):
    """Overrides Frappe's sign-in link, which must stay open to guests."""
    RequestCheck(frappe.get_cached_doc("VPN Network")).login_via_key(key)
