# Internal VPN

A Frappe app that runs a hub-and-spoke WireGuard network for internal servers and engineer devices ([frappe/central#641](https://github.com/frappe/central/issues/641)). Not in production yet.

```text
Engineer devices --WireGuard--> Hub --WireGuard--> Servers (Central, Atlas, Cargo, ...)
                                 |
                     host.py applies hub peers
```

- The app runs on the hub and owns membership. It never sees a private key, and it needs no sudo.
- Every host, the hub included, runs `host.py` as root. It fetches its peer list, applies it to `ivpn0` and reports back.
- On the hub, the app writes a wake file after each change, and a systemd path unit runs the agent at once. A timer runs it every minute too.
- Revocation takes effect when the hub applies it. Spokes need no refresh.
- The VPN adds reachability only. Services keep their own login.

## Code

| Path | Purpose |
| --- | --- |
| `internal_vpn/internal_vpn/doctype/vpn_network` | The network settings (Single): subnet, hub, revisions, server status, waking the hub's agent, who VPN-only Desk limits, user hooks. Shared member rules |
| `internal_vpn/internal_vpn/doctype/vpn_server` | A hub or service host: key, enablement, configuration, reports, status |
| `internal_vpn/internal_vpn/doctype/vpn_device` | An engineer's device: key, enablement, configuration |
| `internal_vpn/internal_vpn/doctype/vpn_access` | Grants one engineer's devices access to one server, optionally limited to ports |
| `internal_vpn/internal_vpn/notification` | **VPN Server Health** tells managers when a server turns Failed or Stale and when it recovers. **VPN Device Registered** tells them about every new device |
| `internal_vpn/internal_vpn/request_check.py` | Runs before every request: guests reach only sign-in, and VPN-only staff reach the site only over the VPN |
| `internal_vpn/internal_vpn/checklist.py` | The setup checklist on VPN Network, with the VPN Desk entrance file filled in |
| `internal_vpn/internal_vpn/telemetry.py` | Optional: the hub sends VPN health to Datum every 5 minutes |
| `internal_vpn/host.py` | Host agent on the hub and every spoke: `enroll`, `update`, `upgrade`. Runs as root from systemd units it installs. Standard library only |
| `deploy/` | The VPN Desk entrance for nginx, and the [host guide](deploy/README.md) |

## Roles

In Desk, **Internal VPN** opens the device list. Servers and devices use the standard forms. Hosts call `get_configuration` and `report` on their VPN Server through `run_doc_method`.

| Role | Can |
| --- | --- |
| VPN Manager | Edit the network settings, invite engineers, grant VPN Access, view status. Create, edit and delete servers. Edit and delete any device |
| VPN Engineer | Create, edit and delete their own devices |
| VPN Host | Fetch its server's configuration and report back, through the `agent` right on its shared VPN Server. One user per server |

A member keeps its address until deleted, and can be deleted only when disabled and after the hub has applied that. The network holds one hub and up to 10,000 other members.

The hub enforces who reaches whom: servers reach each other, devices reach servers, and nothing on the VPN can open a connection to a device. With **Access Control** on VPN Network, a device reaches only the servers its owner is granted in VPN Access, on the granted ports.

## Install

1. Create a dedicated site with this app, using Pilot or bench and Python 3.14+.
2. Set up an outgoing Email Account. Installing the app turns on email link sign-in and turns off password sign-in for every user, Administrator included.
3. Open Desk as Administrator with Pilot's login as Administrator (or `bench --site <site> browse --user Administrator`) and finish the setup wizard. Until then, Frappe sends other users to it.
4. Create operator users with `VPN Manager`. Keep signup off in Website Settings.
5. Managers invite engineers with **Invite Engineer** on VPN Network. Frappe emails the invitation; accepting it adds `VPN Engineer`.
6. Set up the hosts with the [host guide](deploy/README.md).

## Tests

DocType tests use Frappe's `IntegrationTestCase` and run with the bench:

```sh
bench --site <test site> run-tests --app internal_vpn
```

Tests in `tests/` need what that runner cannot give: real HTTP requests, several connections at once, and Frappe's Version history, which its runner turns off. Run them with a bench Python:

```sh
PYTHONPATH=.:tests python -m unittest discover -s tests
```

The host agent tests need no site. The others need a throwaway site with this app and `internal_vpn_test_site: 1`; set `VPN_TEST_SITE` and an absolute `VPN_TEST_SITES_PATH`. Both kinds wipe VPN records.
