# Host guide

Every host runs `host.py` as root. A VPN Server's form shows a one-time enrollment command for 30 minutes. The first server enrolls as the hub. VPN Network's setup checklist shows the next step.

## Prerequisites

- Every host: systemd, Python 3.10+, `curl` and `wireguard-tools`.
- Hub: the machine that runs this site's bench, with nginx, `nftables`, a public address and UDP 51820 open inbound. Engineers on IPv4-only networks cannot reach an IPv6-only hub.
- Spokes: HTTPS to this site outside the tunnel. This site's `host_name` config must be that HTTPS address.
- Frappe Cloud: a paid image server for the hub. Run the commands as root in the server's **Web console**.

## Set up the hub

1. On VPN Network, keep the subnet `100.100.0.0/20` (4,094 members) or set another inside `100.64.0.0/10`. It is fixed once members exist.
2. Create a VPN Server for the hub and run its command as root on the machine that runs this site.
3. On VPN Network, choose the hub address that spokes and devices dial.

The command makes the keys on the host and installs:

- `ivpn0` on port 51820, with forwarding on.
- The hub firewall, which loads before `ivpn0`. Members reach only ping and Desk on port 80. Restarting `internal-vpn-firewall` also restarts `ivpn0`; the agent restores the peers within a minute.
- The agent's units: a timer every minute, and a path unit that runs the agent when the app writes `sites/<site>/internal_vpn/wake`. The agent calls the bench on `127.0.0.1`.
- The VPN Desk entrance in `/etc/nginx/conf.d/internal-vpn-desk.conf`, checked with `nginx -t`. Pilot leaves this file alone.

## Add a spoke

Create a VPN Server and run its command as root on the server, or in its cloud-init user data. It makes the keys on the host, sends only the public key, and installs the agent with its timer. The command works once. If the window closes or the host is rebuilt, use **New Enrollment**.

Keep `/var/lib/internal-vpn` on every host. Its revision watermark rejects stale data.

## Operate

| Task | Steps |
| --- | --- |
| Add an engineer | **Invite Engineer** on VPN Network. The engineer accepts the email, creates a VPN Device and imports the configuration it downloads. |
| Revoke | Clear **Enabled** on the member, or disable the user or remove their VPN role. |
| Watch | The VPN Server list shows each server's status, and **VPN Server Health** emails managers when one turns Failed or Stale and when it recovers. The VPN Device list shows when each device last connected. |
| Limit access | Create a VPN Access record per engineer and server, then turn on **Access Control**. Until then, every device reaches every server. |
| Free an address | Delete a disabled member after the hub applies the change. |
| Rotate a key | Device: **New Configuration**. Spoke: **New Enrollment**, then on the spoke run `sudo systemctl disable --now internal-vpn-update.timer wg-quick@ivpn0`, remove `/etc/wireguard/ivpn0.conf` and `/etc/internal-vpn/host.json`, and run the new command. Hub: change **WireGuard Public Key**, install the new key on `ivpn0`, and update `hub_public_key` on every spoke. |
| Upgrade an agent | When a server shows **Outdated Agent**, run `sudo python3 /opt/internal-vpn/host.py upgrade --config /etc/internal-vpn/host.json` on it. |
| Rotate a host token | Change the host user's API secret and `token` in `host.json`. |

Agent errors print only a stage. Read the details with `journalctl -u internal-vpn-update`.

## VPN-only Desk

With **VPN-Only Desk** on, staff use this site only at `http://<hub VPN address>`. Administrator and managers are limited at once. An engineer is limited when their first device is older than **Onboarding Window (Minutes)**, so they can download its configuration first. Sign-in links opened outside the VPN send staff to the VPN address.

The app trusts `X-Real-IP`, which only nginx sets: Pilot from the verified client, the entrance from the WireGuard peer.

If the VPN is down, run `ssh -L 8080:<hub VPN address>:80 <hub>` and open `http://localhost:8080`. If `ivpn0` is down, turn the switch off in `bench --site <site> console` on the hub:

```python
network = frappe.get_doc("VPN Network")
network.vpn_only_desk = 0
network.save()
frappe.db.commit()
```

## Guest requests

Visitors who are not signed in always reach Frappe's sign-in, invitations, `/api/method/ping`, `/assets/` and `/files/`. **Guest Requests** decides the rest. Log, the default, passes them and writes them to `logs/internal_vpn.guest.log`. Deny refuses them. Switch to Deny once the log shows only scanners. To switch back without Desk, set `guest_requests = "Log"` with the console snippet above.

## Telemetry

With **Datum Telemetry** set and `internal_vpn_interface` set to `ivpn0` in the site config, the hub sends counts to Datum every 5 minutes. **Pilot** uses Pilot's credential from `common_config.toml`. **Site Config** uses `internal_vpn_datum_endpoint` and `internal_vpn_datum_token`, which expire after 7 days.

| Metric | Meaning |
| --- | --- |
| `internal_vpn_peers{kind}`, `internal_vpn_peers_connected{kind}` | Servers or devices, and those with a handshake in the last 4 minutes |
| `internal_vpn_servers{status}` | Servers by status |
| `internal_vpn_hub_revision_lag`, `internal_vpn_hub_apply_success` | Revisions the hub has not applied, and whether its last apply succeeded |
| `internal_vpn_servers_hub_unreachable`, `internal_vpn_hub_rtt_max_seconds` | Spokes that cannot ping the hub, and the slowest ping |
| `system_network_receive_bytes_total`, `system_network_transmit_bytes_total` | Bytes through `ivpn0` |

For alerts, add the region's ClickHouse to Insights with Datum's `insights` user, make one query per alert, and send it to a Raven webhook every 5 minutes. For example:

```sql
SELECT resource_id, value FROM datum.latest_value(metric = 'internal_vpn_hub_apply_success', window = 900) WHERE value = 0
```

## Database recovery

Schedule site backups. A restored backup may miss revocations.

1. Stop `internal-vpn-update.timer` on every host, and `internal-vpn-update.path` on the hub. Keep VPN traffic isolated.
2. Note the highest revision in any host's `/var/lib/internal-vpn/revision.json`.
3. Fix owners, keys and enablement in the VPN forms.
4. Raise the revision above it in `bench --site <site> console`:

    ```python
    from internal_vpn.internal_vpn.doctype.vpn_network.vpn_network import VPNNetwork

    network = VPNNetwork.load_locked()
    network.revision = max(network.revision, highest_observed_revision)
    network.advance_revision()
    frappe.db.commit()
    ```

5. Start the agents again. Restore traffic once every server is Current. Never delete watermarks or lower revisions.
