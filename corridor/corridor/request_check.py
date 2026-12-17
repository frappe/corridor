import hmac
import ipaddress
import logging
from typing import TYPE_CHECKING
from urllib.parse import urlencode, urlsplit, urlunsplit

import frappe
from frappe import _
from frappe.query_builder import DocType
from frappe.query_builder.functions import Min
from frappe.utils import add_to_date, cint, get_datetime, now_datetime
from werkzeug.exceptions import abort
from werkzeug.utils import redirect

from corridor.corridor.checklist import ENTRANCE_SEEN
from corridor.corridor.desk_entrance import DeskEntrance
from corridor.host import WireGuard

if TYPE_CHECKING:
    from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork

# The Flow server's callback checks its own token.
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
        "/corridor-desk-ca.crt",
    }
)
GUEST_PATH_PREFIXES = ("/assets/", "/files/")
OFF_VPN_PATHS = frozenset({"/use-vpn", "/logout"})
# A connected device handshakes about every 2 minutes, and the hub reports it within a minute or so.
CONNECTED_MINUTES = 4
# The realtime server checks sockets through these with its shared secret, from the server, so a
# request's address cannot show whether the socket came over the VPN.
REALTIME_PATHS = frozenset(
    {"/api/method/frappe.realtime.get_user_info", "/api/method/frappe.realtime.has_permission"}
)


class RequestCheck:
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
        command = frappe.form_dict.cmd
        return f"/api/method/{command}" if command else frappe.request.path.rstrip("/") or "/"

    def check_staff(self, user: str):
        if self.is_request_over_vpn and not frappe.cache.get_value(ENTRANCE_SEEN):
            frappe.cache.set_value(ENTRANCE_SEEN, 1)
        path = self.get_request_path()
        if path in OFF_VPN_PATHS or self.is_open_path(path) or self.is_realtime_session_check(path):
            return
        if not self.is_vpn_required(user) or self.is_request_over_vpn:
            return
        request = frappe.request
        if self.network.vpn_only_log:
            self.log("staff", user, path)
            return
        if request.method in ("GET", "HEAD") and not path.startswith("/api/"):
            abort(redirect("/use-vpn?" + urlencode({"redirect-to": request.full_path.rstrip("?")})))
        raise frappe.PermissionError(_("Use the VPN to reach this site"))

    @staticmethod
    def is_realtime_session_check(path: str) -> bool:
        """Sessions start only over the VPN for staff who need it, so a session is trusted here. An API
        token can be used from anywhere, so it is not."""
        from frappe.realtime import get_socketio_secret

        secret = frappe.get_request_header("X-Frappe-Socket-Secret") or ""
        return (
            path in REALTIME_PATHS
            and not frappe.get_request_header("Authorization")
            and hmac.compare_digest(secret.encode(), get_socketio_secret().encode())
        )

    @staticmethod
    def is_open_path(path: str) -> bool:
        return path in GUEST_PATHS or (path.startswith(GUEST_PATH_PREFIXES) and ".." not in path)

    def check_guest(self):
        if self.network.guest_requests == "Off":
            return
        if len(frappe.get_request_header("Authorization", "").split(" ")) == 2:
            return  # Frappe refuses a token that did not sign in, right after the auth hooks
        request = frappe.request
        path = self.get_request_path()
        if self.is_open_path(path):
            return
        # The realtime server checks every socket, guests' too: logging those would hide the rest.
        if request.path not in REALTIME_PATHS:
            self.log("guest", self.network.guest_requests, path)
        if self.network.guest_requests != "Deny":
            return
        if request.method in ("GET", "HEAD") and not path.startswith("/api/"):
            abort(redirect("/login?" + urlencode({"redirect-to": request.full_path.rstrip("?")})))
        raise frappe.PermissionError

    @staticmethod
    def log(name: str, subject: str, path: str):
        log = frappe.logger(f"corridor.{name}")
        log.setLevel(logging.INFO)  # Frappe keeps only errors outside developer mode
        # The address the check used. Frappe's request_ip takes the client's X-Forwarded-For.
        address = frappe.get_request_header("X-Real-IP")
        log.info("%s %s %r from %s", subject, frappe.request.method, path, address)

    def login_via_key(self, key: str):
        """Send VPN-only staff to the VPN Desk entrance before the one-time key is used, so their
        session starts there."""
        from frappe.www.login import login_via_key

        user = frappe.cache.get_value(f"one_time_login_key:{key}")
        path = self.get_local_path(frappe.form_dict.get("redirect-to"))
        desk_url = (
            user
            and not self.network.vpn_only_log
            and self.is_vpn_required(user)
            and not self.is_request_over_vpn
            and DeskEntrance(self.network).get_url()
        )
        if desk_url:
            frappe.local.response["type"] = "redirect"
            frappe.local.response["location"] = self.get_key_url(desk_url, key, path)
            return
        login_via_key(key)
        # Frappe sends the new session to host_name, the public URL. Over the VPN it stays on the entrance.
        if self.is_request_over_vpn and frappe.local.response.get("type") == "redirect":
            location = urlsplit(frappe.local.response["location"])
            chosen = urlunsplit(("", "", location.path, location.query, ""))
            frappe.local.response["location"] = path or self.get_local_path(chosen) or "/desk"

    def hand_over(self, path: str, connected: bool) -> str | None:
        """Where /use-vpn sends a signed-in user: to `path` here when they may stay, or to the entrance with
        a one-time key once one of their devices is connected. The public session ends, so the key carries
        the sign-in. None keeps them on the page."""
        user = frappe.session.user
        if self.network.vpn_only_log or not self.is_vpn_required(user) or self.is_request_over_vpn:
            return path
        desk_url = DeskEntrance(self.network).get_url()
        if not desk_url or not (connected or self.is_connected(user)):
            return None
        key = frappe.generate_hash()
        frappe.cache.set_value(f"one_time_login_key:{key}", user, expires_in_sec=120)
        frappe.local.login_manager.logout()
        return self.get_key_url(desk_url, key, path)

    @staticmethod
    def is_connected(user: str) -> bool:
        since = add_to_date(now_datetime(), minutes=-CONNECTED_MINUTES)
        filters = {"owner": user, "enabled": 1, "last_handshake": (">", since)}
        return bool(frappe.get_all("VPN Device", filters, limit=1))

    @staticmethod
    def get_key_url(desk_url: str, key: str, path: str | None) -> str:
        query = {"key": key, **({"redirect-to": path} if path else {})}
        return f"{desk_url}/api/method/frappe.www.login.login_via_key?{urlencode(query)}"

    @staticmethod
    def get_local_path(path: str | None) -> str | None:
        """A path on this host. Browsers read "//x" and "/\\x" as another host, and drop tabs and newlines."""
        if (
            isinstance(path, str)
            and path.startswith("/")
            and not path.startswith(("//", "/\\"))
            and not any(character in path for character in "\t\r\n")
        ):
            return path
        return None

    def is_vpn_required(self, user: str) -> bool:
        """Whether VPN-Only Desk limits this user. Engineers are exempt until their first device is
        older than the onboarding window. VPN Exempt is for service users that call the site from elsewhere.
        VPN Host is the host agents' own user."""
        if (
            not self.network.vpn_only_desk
            or frappe.get_cached_value("User", user, "user_type") != "System User"
        ):
            return False
        if user == "Administrator":  # who holds every role
            return True
        roles = frappe.get_roles(user)
        if "VPN Exempt" in roles or "VPN Host" in roles:
            return False
        if "VPN Manager" in roles or "VPN Engineer" not in roles:
            return True
        first = frappe.get_all(
            "VPN Device", {"owner": user}, pluck="creation", order_by="creation asc", limit=1
        )
        return bool(first) and get_datetime(first[0]) < add_to_date(
            now_datetime(), minutes=-cint(self.network.onboarding_minutes)
        )

    def clear_staff_sessions(self):
        """Sessions from before VPN-Only Desk may belong to the public domain, and realtime accepts
        any session. The current one stays, so this save completes."""
        from frappe.sessions import clear_sessions

        sessions = DocType("Sessions")
        for user in frappe.qb.from_(sessions).select(sessions.user).distinct().run(pluck=True):
            if self.is_vpn_required(user):
                clear_sessions(user, keep_current=user == frappe.session.user, force=True)

    def end_onboarding_sessions(self):
        """An engineer may sign in on the public domain inside the onboarding window, and realtime would
        still accept that session after it. A session started after the window came over the VPN."""
        from frappe.sessions import delete_session

        if not self.network.vpn_only_desk or self.network.vpn_only_log:
            return
        device, sessions, users = DocType("VPN Device"), DocType("Sessions"), DocType("User")
        roles = DocType("Has Role")
        exempt = (
            frappe.qb.from_(roles)
            .select(roles.parent)
            .where(roles.parenttype == "User")
            .where(roles.role == "VPN Exempt")
        )
        # Past the window, VPN-Only Desk holds every System User not exempt, so no per-user check is needed.
        firsts = (
            frappe.qb.from_(device)
            .join(users)
            .on(users.name == device.owner)
            .select(device.owner, Min(device.creation))
            .where(users.user_type == "System User")
            .where(device.owner.notin(exempt))
            .where(device.owner.isin(frappe.qb.from_(sessions).select(sessions.user).distinct()))
            .groupby(device.owner)
        )
        ends = {}
        for user, first in firsts.run():
            end = add_to_date(first, minutes=cint(self.network.onboarding_minutes))
            if end < now_datetime():
                ends[user] = end
        if not ends:
            return
        query = frappe.qb.from_(sessions).select(sessions.sid, sessions.user, sessions.sessiondata)
        for sid, user, data in query.where(sessions.user.isin(list(ends))).run():
            started = frappe.parse_json(data).get("creation")  # get_datetime(None) is now
            if not started or get_datetime(started) < ends[user]:
                delete_session(sid_hash=sid, user=user, reason="Onboarding window ended")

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


def end_onboarding_sessions():
    RequestCheck(frappe.get_cached_doc("VPN Network")).end_onboarding_sessions()


def extend_bootinfo(bootinfo):
    bootinfo.corridor_connected_minutes = CONNECTED_MINUTES


@frappe.whitelist(allow_guest=True, methods=["GET"])  # nosemgrep
def login_via_key(key: str):
    RequestCheck(frappe.get_cached_doc("VPN Network")).login_via_key(key)
