# Corridor

A Frappe app that runs a hub-and-spoke WireGuard network for internal servers and engineer devices ([frappe/central#641](https://github.com/frappe/central/issues/641)).

```text
Engineer devices --WireGuard--> Hub (Central) --WireGuard--> Servers (Atlas, Cargo, ...)
```

- The app runs on the hub and owns membership. It never sees a private key and needs no sudo.
- Every host runs `host.py` as root. It fetches its configuration, applies it to `cor0` and reports back. On the hub it runs at once after each change, and on all hosts about a minute after each run.
- Revoking a member takes effect when the hub applies it.
- The VPN adds reachability only. Services keep their own login.

## Code

| Path | Purpose |
| --- | --- |
| `corridor/corridor/doctype/vpn_network` | Network settings (Single): subnet, hub, revisions, addresses, server statuses, invitations |
| `corridor/corridor/doctype/vpn_server` | A hub or service host: enrollment, reports, status |
| `corridor/corridor/doctype/vpn_device` | An engineer's device and its configuration |
| `corridor/corridor/doctype/vpn_access` | One engineer's access to one server, optionally on some ports |
| `corridor/corridor/membership.py` | Active members, and the configuration each host applies |
| `corridor/corridor/request_check.py` | Who reaches the site: guest policy (see [Guest requests](deploy/README.md#guest-requests) in the host guide), VPN-only staff only over the VPN |
| `corridor/corridor/desk_entrance.py` | The hub's HTTPS entrance to Desk: hostname, hub reports, the Desk URL and certificate problems |
| `corridor/corridor/checklist.py` | The setup checklist on VPN Network |
| `corridor/corridor/invitations.py` | Pending engineer invitations and the state of their emails |
| `corridor/corridor/telemetry.py` | Optional VPN health counts for Datum |
| `corridor/www/` | The `/use-vpn` page and the hub's public CA certificate |
| `corridor/host.py` | The host agent: `enroll`, `update`, `upgrade`, `units`, `entrance`. Standard library only |
| `beacon/` | Beacon alert rules, charts and runbooks for the hub's telemetry |
| `deploy/` | The [host guide](deploy/README.md) |

## Roles

| Role | Can |
| --- | --- |
| VPN Manager | Edit the network, invite engineers, manage servers and access, edit any device |
| VPN Engineer | Manage their own devices |
| VPN Host | Fetch its server's configuration and report, through the `agent` right on its VPN Server. One user per server. A System User, so sites that limit other users' API calls, such as Central, let it through. VPN-Only Desk never limits it |
| VPN Exempt | Reach this site outside the VPN with VPN-Only Desk on. For service users only. Grants no Desk access |

The hub allows servers to reach each other and devices to reach servers. Nothing opens a connection to a device. With **Access Control** on, a device reaches only the servers granted in VPN Access. The network holds one hub and up to 10,000 other members. Their routed addresses and grants must also fit in the hub's 4 MiB configuration.

With **Access Control** on, the hub holds up to 1,000 rules, and each grant adds a rule per device of its engineer. Every forwarded packet checks the rules in order, so more would slow the hub. Desk refuses a change that adds rules past it. Removing grants or devices always works.

## Install

1. Install this app on a site of its own or on an existing one, using Pilot and Python 3.14+.
2. Set up an outgoing Email Account. On a site of its own, turn on **Login with email link** and turn off password sign-in in System Settings. The app leaves them alone, so it can share a site.
3. Sign in as Administrator with Pilot's login, finish the setup wizard, and create users with **VPN Manager**. Keep signup off.
4. Follow the setup checklist on VPN Network and the [host guide](deploy/README.md).

## Tests

Both commands wipe VPN records. Use a throwaway site with `corridor_test_site: 1`, and for the second set `VPN_TEST_SITE` and an absolute `VPN_TEST_SITES_PATH`.

```sh
bench --site <test site> run-tests --app corridor
(cd sites && PYTHONPATH=../apps/corridor/tests ../env/bin/python -m unittest test_host test_network test_requests)
```

The first runs the DocType tests. The second runs from the bench folder, and runs the tests that need real HTTP and several connections. The host agent tests need no site.
