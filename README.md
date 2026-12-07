# Internal VPN

A Frappe app that runs a hub-and-spoke WireGuard network for internal servers and engineer devices ([frappe/central#641](https://github.com/frappe/central/issues/641)). Not in production yet.

```text
Engineer devices --WireGuard--> Hub --WireGuard--> Servers (Central, Atlas, Cargo, ...)
```

- The app runs on the hub and owns membership. It never sees a private key and needs no sudo.
- Every host runs `host.py` as root. It fetches its configuration, applies it to `ivpn0` and reports back. On the hub it runs at once after each change, and every minute on all hosts.
- Revoking a member takes effect when the hub applies it.
- The VPN adds reachability only. Services keep their own login.

## Code

| Path | Purpose |
| --- | --- |
| `internal_vpn/internal_vpn/doctype/vpn_network` | Network settings (Single): subnet, hub, revisions, addresses, server statuses, invitations |
| `internal_vpn/internal_vpn/doctype/vpn_server` | A hub or service host: enrollment, reports, status |
| `internal_vpn/internal_vpn/doctype/vpn_device` | An engineer's device and its configuration |
| `internal_vpn/internal_vpn/doctype/vpn_access` | One engineer's access to one server, optionally on some ports |
| `internal_vpn/internal_vpn/membership.py` | Active members, and the configuration each host applies |
| `internal_vpn/internal_vpn/request_check.py` | Who reaches the site: guests only sign-in, VPN-only staff only over the VPN |
| `internal_vpn/internal_vpn/checklist.py` | The setup checklist on VPN Network |
| `internal_vpn/internal_vpn/invitations.py` | Pending engineer invitations and the state of their emails |
| `internal_vpn/internal_vpn/telemetry.py` | Optional VPN health counts for Datum |
| `internal_vpn/host.py` | The host agent: `enroll`, `update`, `upgrade`. Standard library only |
| `deploy/` | The [host guide](deploy/README.md) |

## Roles

| Role | Can |
| --- | --- |
| VPN Manager | Edit the network, invite engineers, manage servers and access, edit any device |
| VPN Engineer | Manage their own devices |
| VPN Host | Fetch its server's configuration and report, through the `agent` right on its VPN Server. One user per server |

The hub allows servers to reach each other and devices to reach servers. Nothing opens a connection to a device. With **Access Control** on, a device reaches only the servers granted in VPN Access. The network holds one hub and up to 10,000 other members.

## Install

1. Create a dedicated site with this app, using Pilot and Python 3.14+.
2. Set up an outgoing Email Account. The app turns on email link sign-in and turns off password sign-in for every user.
3. Sign in as Administrator with Pilot's login, finish the setup wizard, and create users with **VPN Manager**. Keep signup off.
4. Follow the setup checklist on VPN Network and the [host guide](deploy/README.md).

## Tests

```sh
bench --site <test site> run-tests --app internal_vpn
PYTHONPATH=.:tests python -m unittest discover -s tests
```

The first runs the DocType tests. The second needs a bench Python, and runs the tests that need real HTTP and several connections. Set `VPN_TEST_SITE` and an absolute `VPN_TEST_SITES_PATH` to a throwaway site with `internal_vpn_test_site: 1`; both wipe VPN records. The host agent tests need no site.
