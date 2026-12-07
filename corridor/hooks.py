app_name = "corridor"
app_title = "Corridor"
app_publisher = "Frappe"
app_description = "Staff VPN control plane"
app_email = "developers@frappe.io"
app_license = "mit"
export_python_type_annotations = True

add_to_apps_screen = [
    {
        "name": "corridor",
        "title": "Corridor",
        "logo": "/assets/frappe/images/frappe-framework-logo.svg",
        "route": "/desk/vpn-device",
        "has_permission": "corridor.corridor.doctype.vpn_network.vpn_network.has_desk_access",
    }
]

fixtures = [{"dt": "Role", "filters": [["name", "in", ["VPN Manager", "VPN Engineer", "VPN Host"]]]}]
after_install = "corridor.corridor.doctype.vpn_network.vpn_network.after_install"
user_invitation = {"allowed_roles": {"VPN Manager": ["VPN Engineer"]}}
auth_hooks = ["corridor.corridor.request_check.check_request"]
override_whitelisted_methods = {
    "frappe.www.login.login_via_key": "corridor.corridor.request_check.login_via_key"
}
doc_events = {
    "User": {
        "on_update": "corridor.corridor.doctype.vpn_network.vpn_network.on_user_change",
        "on_trash": "corridor.corridor.doctype.vpn_network.vpn_network.on_user_change",
    }
}
scheduler_events = {
    "cron": {
        "* * * * *": [
            "corridor.corridor.doctype.vpn_network.vpn_network.refresh_statuses",
        ],
        "*/5 * * * *": [
            "corridor.corridor.telemetry.send_telemetry",
            "corridor.corridor.request_check.end_onboarding_sessions",
        ],
    }
}
