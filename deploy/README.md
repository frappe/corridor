# Host guide

Every host runs `host.py` as root. A VPN Server's form shows a one-time enrollment command for 30 minutes. The first server enrolls as the hub. VPN Network's setup checklist shows the next step.

## Prerequisites

- Every host: systemd, Python 3.10+ and `curl`. Enrollment installs `wireguard-tools`, with `nftables` on the hub and `iputils-ping` on spokes, using `apt-get` when they are missing. A spoke enrolled by an older agent needs `/usr/bin/ping` for its hub check.
- Hub: the machine that runs this site's bench, with nginx, OpenSSL 3, a public address and UDP 51820 open inbound. Engineers on IPv4-only networks cannot reach an IPv6-only hub.
- Spokes: HTTPS to this site outside the tunnel. This site's `host_name` config must be that HTTPS address.
- Frappe Cloud: a paid image server for the hub. Run the commands as root in the server's **Web console**.
- Scheduler: Frappe checks for due jobs every 4 minutes by default, so the per-minute status job runs every 4 minutes. Run `pilot -b <bench> frappe set-config -g -p scheduler_tick_interval 60` and restart the scheduler. This applies to the whole bench.

## Set up the hub

1. On VPN Network, keep the subnet `100.100.0.0/20` (4,094 members) or set another inside `100.64.0.0/10`. It is fixed once members exist. The app treats any request from the subnet as the VPN, so pick one that no other network reaches the hub from. Tailscale and carrier-grade NAT also use `100.64.0.0/10`.
2. Create a VPN Server for the hub and run its command as root on the machine that runs this site.
3. On VPN Network, choose the hub address that spokes and devices dial. Behind NAT, as on AWS, use **Set as Hub** and enter the public address as **Hub Endpoint**.

The command makes the keys on the host and installs:

- `cor0` on port 51820, with forwarding on.
- The hub firewall, which loads before `cor0`. Members reach only ping and Desk on ports 80 and 443. Restarting `corridor-firewall` also restarts `cor0`; the agent restores the peers within a minute.
- The agent's units: a timer that runs it about a minute after each run, and a path unit that runs the agent when the app writes `sites/<site>/corridor/wake`. The agent calls the bench on `127.0.0.1`.
- The VPN Desk entrance in `/etc/nginx/conf.d/corridor-desk.conf`, checked with `nginx -t`. Pilot leaves this file alone. `corridor-entrance.service` writes it again when the entrance settings change, and every hour.

## HTTPS entrance

Browsers treat `http://<hub VPN address>` as insecure, so they hide WebCrypto and similar features. The hub can serve Desk over HTTPS with a certificate from its own CA. Each device trusts that CA once.

`corridor-entrance.service` makes the CA in `/var/lib/corridor/ca/` on the hub's first run. The CA carries name constraints for the VPN subnet and **Desk Hostname**. Devices that enforce them, as current browsers and operating systems do, refuse it for other sites. The hub renews its 90-day certificate when under 30 days remain.

1. Optional: in public DNS, add `desk.<domain> A <hub VPN address>`, and set **Desk Hostname** on VPN Network. The name works only through the tunnel. Changing it makes a new CA, which every device must trust again.
2. Each engineer clicks **Download CA Certificate** on their VPN Device form and trusts the file. The form shows its SHA-256 fingerprint: check that the device shows the same one. The file is also at `https://<site>/corridor-desk-ca.crt` without sign-in, for a device that sees a certificate error after the CA changes.
   - macOS: run `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db <file>`. Keychain Access can refuse the file with error -25294.
   - Windows: open the file, then **Install Certificate** into **Trusted Root Certification Authorities**.
   - iOS: open the file, install the profile in Settings, then turn it on under **General > About > Certificate Trust Settings**.
   - Android: **Settings > Security > Encryption & credentials > Install a certificate > CA certificate**.
   - Linux: copy it to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`. Chrome and Firefox keep their own stores: import it there too.
3. Turn on **HTTPS Entrance** on VPN Network.

Then the entrance serves Desk on port 443, and port 80 redirects to HTTPS. A device without the CA sees a certificate error. Desk links switch to HTTPS once the hub reports it. VPN Network shows certificate errors. Read details with `journalctl -u corridor-entrance`.

If a file in `/var/lib/corridor/ca/` is damaged or missing, or a renewal fails, the entrance keeps serving what it served before and VPN Network shows the error. Restore the folder from a backup. Removing it makes a new CA, which every device must trust again. Turning **HTTPS Entrance** off still moves the entrance to HTTP while renewal fails.

## Add a spoke

Create a VPN Server and run its command as root on the server, or in its cloud-init user data. It makes the keys on the host, sends only the public key, and installs the agent with its timer. The command works once. If the window closes or the host is rebuilt, use **New Enrollment**.

Keep `/var/lib/corridor` on every host. Its revision watermark rejects stale data.

## Operate

| Task | Steps |
| --- | --- |
| Add an engineer | **Invite Engineer** on VPN Network. The engineer accepts the email, creates a VPN Device and imports the configuration it downloads. |
| Revoke | Clear **Enabled** on the member, or disable the user or remove their VPN role. |
| Watch | The VPN Server list shows each server's status, and **VPN Server Health** notifies managers in Desk when an enabled server turns Failed or Stale and when it recovers. The VPN Device list shows when each device last connected. |
| Limit access | Create a VPN Access record per engineer and server, then turn on **Access Control**. Until then, every device reaches every server. |
| Free an address | Delete the member. Its address is free once the hub applies the deletion. |
| Rotate a device key | **New Configuration** on the device. |
| Rotate a spoke key | **New Enrollment**, then on the spoke run `sudo systemctl disable --now corridor-update.timer wg-quick@cor0`, remove `/etc/wireguard/cor0.conf` and `/etc/corridor/host.json`, and run the new command. |
| Rotate the hub key | On the hub, pause updates as in step 1 of [Database recovery](#database-recovery), make a key with `wg genkey`, put it in `/etc/wireguard/cor0.conf` and on `cor0` with `wg set cor0 private-key`, and set `public_key` in `/etc/corridor/host.json` to its `wg pubkey`. Then set **WireGuard Public Key** on the hub's VPN Server, start the hub's updates again, update `hub_public_key` in `host.json` on every spoke, and ask engineers for **New Configuration**. Check that every server reports again and that a device connects. |
| Upgrade an agent | When a server shows **Outdated Agent**, run `sudo python3 /opt/corridor/host.py upgrade --config /etc/corridor/host.json` on it. On the hub, changed firewall rules reload, and member access pauses until the agent runs again, a few seconds. If an upgrade stops partway, compare `/opt/corridor/host.py` and the `corridor-*` units in `/etc/systemd/system/` with the release, then run it again. |
| Rotate a host token | Change the host user's API secret and `token` in `host.json`. |

Agent errors name the failed stage, and a detail only when it holds no secrets. Read them with `journalctl -u corridor-update`, then check that stage on the host.

## Routed addresses

Some sites on a server resolve to its public address, such as sites behind a regional proxy. For devices to reach them through the VPN, so the server sees their VPN address, list those public IPv4 addresses in **Routed Addresses** on its VPN Server. Each must be on the server's own interface, not behind NAT, and cannot be the hub's endpoint.

The hub sends device traffic for these addresses to the server, and **Access Control** treats them as the server's. The hub's own traffic and other servers' traffic keep their usual routes. Upgrade the hub's agent first, as an older one refuses the change.

Routed addresses on the hub itself are for sites you cannot enroll, such as a proxy run by another team. The hub sends device traffic for them out of its public address, so the site sees the hub's public address, not the device's. Every member reaches them, and **Access Control** does not apply.

Devices pick up a change with **New Configuration**. While its VPN is up, a device reaches these addresses only through the VPN, so it loses them while the server is down or disabled. Only IPv4 is routed: a site that also has an IPv6 address may be reached around the VPN.

## VPN-only Desk

With **VPN-Only Desk** on, staff use this site only through the VPN Desk entrance: `https://<Desk Hostname or hub VPN address>` with **HTTPS Entrance** on, else `http://<hub VPN address>`. Administrator and managers are limited at once. An engineer is limited when their first device is older than **Onboarding Window (Minutes)**, so they can download its configuration first. Sign-in links opened outside the VPN send staff to the VPN Desk entrance, where they stay after signing in. Staff with a session on the public address see a page that moves them to the entrance, signed in, once the hub sees one of their devices connected, or when they click **I Am Connected**. That ends the public session.

Users with **VPN Exempt** are never limited, except Administrator. Give it only to service users that call this site from other servers with their API keys.

Select **VPN-Only Desk** and **Log Only** together, then save. Saving VPN-Only Desk alone signs limited staff out. With Log Only, staff keep their access, and each request that VPN-Only Desk would refuse goes to `sites/<site>/logs/corridor.staff.log`. Clear Log Only and save once the log shows only what you expect. That signs limited staff out.

Ask engineers to bookmark the entrance. They sign in there with the site's usual sign-in method.

The app trusts `X-Real-IP`, which only nginx sets: Pilot from the verified client, the entrance from the WireGuard peer. With Pilot's Cloudflare setting on, Pilot takes the client from `CF-Connecting-IP` on any connection from a Cloudflare address.

Realtime updates reach any session of limited staff, wherever its socket connects, since the realtime server checks sessions from the bench. Sessions of limited staff start only over the VPN. Their API tokens do not reach realtime.

If the VPN is down and **HTTPS Entrance** is off, run `ssh -L 8080:<hub VPN address>:80 <hub>` and open `http://localhost:8080`. With **HTTPS Entrance** on, port 80 redirects to **Desk Hostname** or the hub's VPN address, so use the console instead. If `cor0` is down, turn the switch off in `bench --site <site> console` on the hub:

```python
network = frappe.get_doc("VPN Network")
network.vpn_only_desk = 0
network.save()
frappe.db.commit()
```

## Guest requests

Visitors who are not signed in always reach Frappe's sign-in, invitations, `/api/method/ping`, `/assets/`, `/files/` and the hub's CA certificate. **Guest Requests** decides the rest. Off leaves them to the site, for a site that serves its own guests. Log, the default, passes them and writes them to `sites/<site>/logs/corridor.guest.log`. Deny refuses them. On a site of its own, switch to Deny once the log shows only scanners. To switch back without Desk, set `guest_requests = "Log"` with the console snippet above.

## Telemetry

Telemetry is off by default. With **Send Telemetry** on and `corridor_interface` set to `cor0` in the site config, the hub sends counts to Datum every 5 minutes. **Datum Credential** picks the token. **Pilot** uses the server's own credential from `common_config.toml`: Central issues it to Pilot for this server, and Pilot renews it. **Site Config** uses `corridor_datum_endpoint` and `corridor_datum_token`. Renew the token before it expires after 7 days.

| Metric | Meaning |
| --- | --- |
| `corridor_peers{kind}`, `corridor_peers_connected{kind}` | Enabled servers or devices with a key, and those with a handshake in the last 4 minutes |
| `corridor_servers{status}` | Enabled servers by status |
| `corridor_hub_revision_lag`, `corridor_hub_apply_success` | Revisions the hub has not applied, and whether its last apply succeeded |
| `corridor_servers_hub_unreachable`, `corridor_hub_rtt_max_seconds` | Reporting spokes that cannot ping the hub, and the slowest ping |
| `corridor_desk_certificate_expiry_seconds` | Time left on the Desk certificate, while the hub serves HTTPS |
| `system_network_receive_bytes_total`, `system_network_transmit_bytes_total` | Bytes through `cor0` |

A failed send is an Error Log titled "Corridor telemetry failed". After turning telemetry on, check that the first sample reaches Datum.

Frappe keeps no log of a failed Cron job, so the status and session jobs fail silently. To record their failures, turn on **Create Log** on their Scheduled Job Types as System Manager, and check it again after each migration. With the tick at 60 seconds, that is about 1,700 logs a day.

Beacon raises the alerts. The rules, charts and runbooks are in [`beacon/`](../beacon). To turn them on, add this repository as a Definition Source in Beacon Settings with the folder `beacon`, then select **Sync Definitions**. Beacon keeps only rows from resources in its registry, so the hub must send with Pilot's credential, as the Atlas virtual machine it runs on.

| Rule | Fires when | Severity |
| --- | --- | --- |
| `corridor-silent` | The hub sent no metrics for 10 minutes while Pilot still sends | High |
| `corridor-hub-not-applying` | The hub's last apply failed, or it is behind for 15 minutes | High |
| `corridor-spokes-cut-off` | Servers cannot ping the hub through the tunnel for 10 minutes | High |
| `corridor-servers-failing` | Servers are Failed, Stale or Never Reported for 15 minutes | Medium |
| `corridor-desk-certificate` | The Desk certificate has under 21 days left, so renewal failed | Medium, High under 3 days |

Turning **Send Telemetry** off fires `corridor-silent` until the old samples expire after 2 days, so silence it in Beacon.

## Database recovery

Schedule site backups. A restored backup may miss revocations.

1. Isolate VPN traffic. Run `sudo systemctl stop corridor-update.timer` on every host. On the hub also stop `corridor-update.path`, `corridor-entrance.timer` and `corridor-entrance.path`, since the entrance starts an update when it finishes. A stopped timer leaves a running service alone, so wait until `systemctl is-active corridor-update.service corridor-entrance.service` prints `inactive` on each.
2. Note the highest revision in any host's `/var/lib/corridor/revision.json`.
3. Restore the site with its encryption key and site config, and on each host `/etc/wireguard/cor0.conf`, `/etc/corridor/host.json` and `/var/lib/corridor/` with the hub's CA. Keep each host's current `revision.json` if it is newer than the backup's. Then reconcile owners, roles, enablement, keys, grants and deleted members in the VPN forms with what changed since the backup.
4. Raise the revision above it in `bench --site <site> console`:

    ```python
    from corridor.corridor.doctype.vpn_network.vpn_network import VPNNetwork

    highest_observed_revision = int(input("Highest host revision: "))
    network = VPNNetwork.load_locked()
    network.revision = max(network.revision, highest_observed_revision)
    network.advance_revision()
    frappe.db.commit()
    ```

5. Start the stopped timers and path units again. Before you restore traffic, check that the hub and every enabled server report Current at the new revision, that the entrance serves its certificate, and that revoked members cannot connect. Never delete watermarks or lower revisions.
