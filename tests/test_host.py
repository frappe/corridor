import base64
import fcntl
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import corridor.host as agent
from corridor.host import (
    IP,
    MAX_ACCESS_RULES,
    NFT,
    PEERS_PER_SET,
    WG,
    ControlPlane,
    Entrance,
    Host,
    Installer,
    NoRedirect,
    WireGuard,
    main,
)

# Real OpenSSL 3, for the hub's CA. macOS's /usr/bin/openssl is LibreSSL, so take the one on PATH.
OPENSSL = shutil.which("openssl")


def key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


def root_owned(config):
    real = Path.stat

    def stat(path, *args, **kwargs):
        if path == config:
            return SimpleNamespace(st_uid=0, st_mode=0o100600)
        return real(path, *args, **kwargs)

    return stat


CONFIG = {
    "name": "service-1",
    "subnet": "100.100.64.0/24",
    "address": "100.100.64.1",
    "public_key": key(1),
    "interface": "cor0",
    "topology": "hub",
    "url": "https://vpn.example",
    "token": "never-print-me",
}
SNAPSHOT = {
    "version": 3,
    "revision": 3,
    "topology": "hub",
    "name": "service-1",
    "subnet": "100.100.64.0/24",
    "address": "100.100.64.1",
    "public_key": key(1),
    "peers": [
        {"public_key": key(2), "address": "100.100.64.2", "endpoint": None, "allowed_ips": "100.100.64.2/32"}
    ],
    "access": {"restricted": False, "services": ["100.100.64.2"], "rules": []},
}
ROUTED = dict(
    SNAPSHOT,
    peers=[dict(SNAPSHOT["peers"][0], allowed_ips="100.100.64.2/32,11.0.0.10/32,11.0.0.11/32")],
)
ACCESS = {
    "restricted": True,
    "services": ["100.100.64.2"],
    "rules": [{"source": "100.100.64.3", "destination": "100.100.64.2", "ports": "22,8000-8005"}],
}


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.host = Host(CONFIG)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)

    def test_rejects_untrusted_shapes_and_addresses(self):
        mutations = [
            lambda d: d.update(post_up="echo dangerous"),
            lambda d: d.update(revision=True),
            lambda d: d.update(version=True),
            lambda d: d.update(name="another-service"),
            lambda d: d.update(public_key=key(3)),
            lambda d: d["peers"][0].update(address="0.0.0.0/0"),
            lambda d: d["peers"][0].update(address="100.100.65.2"),
            lambda d: d["peers"][0].update(address=1684291586),
            lambda d: d["peers"][0].update(address="100.100.64.255"),
            lambda d: d["peers"][0].update(address=CONFIG["address"]),
            lambda d: d["peers"].append(deepcopy(d["peers"][0])),
            lambda d: d["peers"][0].update(public_key=key(0)),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.0/24"),
            lambda d: d["peers"][0].update(allowed_ips=None),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32,127.0.0.1/32"),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32,192.168.1.1/32"),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32,100.100.64.9/32"),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32,11.0.0.0/24"),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32,11.0.0.10"),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32, 11.0.0.10/32"),
            lambda d: d["peers"][0].update(allowed_ips="100.100.64.2/32,11.0.0.10/32,11.0.0.10/32"),
            lambda d: d.update(access=None),
            lambda d: d.update(access={"restricted": False, "services": [], "rules": [], "extra": 1}),
            lambda d: d.update(access={"restricted": 0, "services": [], "rules": []}),
            lambda d: d.update(access={"restricted": False, "services": ["10.0.0.1"], "rules": []}),
            lambda d: d.update(access=dict(ACCESS, restricted=False)),
            lambda d: d.update(access=dict(ACCESS, rules=[dict(ACCESS["rules"][0], ports="22; drop")])),
            lambda d: d.update(access=dict(ACCESS, rules=[dict(ACCESS["rules"][0], ports="22,22")])),
            lambda d: d.update(access=dict(ACCESS, rules=[dict(ACCESS["rules"][0], source="100.100.65.3")])),
            lambda d: d.update(access=dict(ACCESS, rules=ACCESS["rules"] * (MAX_ACCESS_RULES + 1))),
            lambda d: d.update(desk_hostname="100.100.64.1"),
            lambda d: d.update(desk_name="desk.example.test"),
            lambda d: d.update(https_entrance=False),
            lambda d: d.update(https_entrance=1),
            lambda d: d.update(egress=[]),
            lambda d: d.update(egress="11.0.0.30"),
            lambda d: d.update(egress=["10.0.0.1"]),
            lambda d: d.update(egress=["11.0.0.30", "11.0.0.30"]),
            lambda d: d.update(egress=["011.0.0.30"]),
            lambda d: d.update(egress=["11.0.0.30/32"]),
            lambda d: d.update(egress=["11.0.0.10"], peers=ROUTED["peers"]),
            lambda d: d.update(topology="spoke", egress=["11.0.0.30"]),
        ]
        self.host.validate(SNAPSHOT)
        self.host.validate(ROUTED)
        self.host.validate(dict(SNAPSHOT, access=ACCESS))
        self.host.validate(dict(SNAPSHOT, desk_hostname="desk.example.test", https_entrance=True))
        self.host.validate(dict(ROUTED, egress=["11.0.0.30", "11.0.0.31"]))
        for mutate in mutations:
            snapshot = deepcopy(SNAPSHOT)
            mutate(snapshot)
            with self.subTest(snapshot=snapshot), self.assertRaises((TypeError, ValueError)):
                self.host.validate(snapshot)

    def test_hostname_parser_normalizes_and_rejects_addresses(self):
        self.assertEqual(WireGuard.parse_hostname(" Desk.Example.COM. "), "desk.example.com")
        for name in (
            "desk",
            "100.100.0.1",
            "-desk.example.com",
            "desk_1.example.com",
            "a..b",
            None,
            "a." * 127 + "com",
        ):
            with self.subTest(name=name), self.assertRaises((TypeError, ValueError)):
                WireGuard.parse_hostname(name)

    def test_endpoint_parser_normalizes_and_rejects_commands_and_ports(self):
        self.assertEqual(WireGuard.parse_endpoint("192.0.2.1:051820"), "192.0.2.1:51820")
        self.assertEqual(WireGuard.parse_endpoint("[2001:DB8:0::0001]:51820"), "[2001:db8::1]:51820")
        for endpoint in (
            "host;echo bad:123",
            "192.0.2.2:65536",
            "0.0.0.0:1",
            None,
            "169.254.1.1:51820",
            "2001:db8::1:51820",
            "[2001:db8::1]",
            "[::]:51820",
            "[fe80::1]:51820",
            "[ff02::1]:51820",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises((TypeError, ValueError)):
                WireGuard.parse_endpoint(endpoint)

    def test_revision_survives_restart_and_stale_snapshots_never_reach_wireguard(self):
        path = self.state / "revision.json"
        Host.accept_revision(path, 3, "three")
        Host.accept_revision(path, 3, "three")
        for revision, digest in ((2, "two"), (3, "different")):
            with self.assertRaises(ValueError):
                Host.accept_revision(path, revision, digest)
        Host.accept_revision(path, 4, "four")
        self.assertEqual(json.loads(path.read_text())["revision"], 4)
        with self.assertRaises(ValueError):
            self.update()
        self.applied.assert_not_called()
        self.reported.assert_not_called()

    def apply(self, *rows, host=None, snapshot=SNAPSHOT, shown=None):
        columns = ["\n".join(f"{row[0]}\t{row[i]}" for row in rows) for i in (1, 2, 3)]

        def execute(*command, **kwargs):
            listed = (shown or {}).get(command[2], "") if command[0] == IP else ""
            missing = listed is None
            return SimpleNamespace(
                stdout="" if missing else listed,
                stderr="Error: ipv4: FIB table does not exist." if missing else "",
                returncode=2 if missing else 0,
            )

        with (
            patch.object(WireGuard, "show", side_effect=[(host or self.host).public_key, *columns]),
            patch.object(WireGuard, "set_peers") as set_peers,
            patch.object(WireGuard, "execute", side_effect=execute) as execute,
        ):
            (host or self.host).apply(snapshot)
        self.nft = [call.kwargs["input"] for call in execute.call_args_list if call.args[0] == NFT]
        self.ip = [call.args[2:] for call in execute.call_args_list if call.args[0] == IP]
        return [change for call in set_peers.call_args_list for change in call.args[0]]

    def test_port_lists_are_merged_and_bounded(self):
        self.assertEqual(WireGuard.parse_ports(""), "")
        self.assertEqual(WireGuard.parse_ports(" 443, 22,8003-8010,8000-8005,23"), "22-23,443,8000-8010")
        self.assertEqual(WireGuard.parse_ports("  "), "")
        for ports in ("0", "65536", "22-21", "ssh", "22;", None, ", ,", "22-", "22,,443", "22,"):
            with self.subTest(ports=ports), self.assertRaises((TypeError, ValueError)):
                WireGuard.parse_ports(ports)

    def test_hub_replaces_access_rules_atomically(self):
        link = 'iifname "cor0" oifname "cor0"'
        servers = f"{link} ip daddr {{ 100.100.64.2 }} accept"
        replies = f"{link} ip saddr {{ 100.100.64.2 }} ct state established,related accept"
        common = (
            f"{link} ip saddr {{ 100.100.64.2 }} ip daddr {{ 100.100.64.2 }} accept",
            f"{link} counter drop",
        )
        self.apply()
        (script,) = self.nft
        self.assertTrue(
            script.startswith(
                "flush set inet corridor routed\nflush set inet corridor egress\ntable inet corridor_access\ndelete table inet corridor_access\n"
            )
        )
        for line in (*common, servers, replies):
            self.assertIn(line, script)
        self.apply(snapshot=dict(SNAPSHOT, access=ACCESS))
        (script,) = self.nft
        for line in (
            *common,
            "ip saddr 100.100.64.3 ip daddr 100.100.64.2 tcp dport { 22, 8000-8005 } accept",
            "ip saddr 100.100.64.3 ip daddr 100.100.64.2 udp dport { 22, 8000-8005 } accept",
            "ip saddr 100.100.64.2 ip daddr 100.100.64.3 ct state established tcp sport { 22, 8000-8005 } accept",
            "ip saddr 100.100.64.2 ip daddr 100.100.64.3 ct state established udp sport { 22, 8000-8005 } accept",
            "ip saddr 100.100.64.2 ip daddr 100.100.64.3 ct state related ip protocol icmp accept",
        ):
            self.assertIn(line, script)
        self.assertNotIn(servers, script)
        self.assertNotIn("ct state established,related", script)
        spoke = Host(dict(CONFIG, topology="spoke", address="100.100.64.2", public_key=key(2)))
        hub = {"public_key": key(1), "address": "100.100.64.1", "endpoint": "192.0.2.1:51820"}
        self.apply(
            host=spoke,
            snapshot=dict(SNAPSHOT, topology="spoke", peers=[dict(hub, allowed_ips="100.100.64.0/24")]),
        )
        self.assertEqual(self.nft, [])

    def test_the_hub_routes_servers_public_addresses_from_the_tunnel(self):
        rule = ("rule", "add", "iif", "cor0", "lookup", "51820", "priority", "32700")
        stale = "198.51.100.9 dev cor0 scope link \n11.0.0.10 dev eth0 scope link \n11.0.0.11 dev cor0 scope link \n"
        self.apply(snapshot=ROUTED, shown={"rule": "51820:\tfrom all iif cor0 lookup 51820", "route": stale})
        self.assertEqual(
            self.ip,
            [
                ("rule", "show"),
                rule,
                ("route", "show", "table", "51820"),
                ("route", "del", "198.51.100.9", "table", "51820"),
                ("route", "replace", "11.0.0.10", "dev", "cor0", "table", "51820"),
            ],
        )
        (script,) = self.nft
        self.assertTrue(
            script.startswith(
                "flush set inet corridor routed\nflush set inet corridor egress\n"
                "add element inet corridor routed { 11.0.0.10, 11.0.0.11 }\n"
            )
        )
        link = 'iifname "cor0" oifname "cor0"'
        targets = "{ 100.100.64.2, 11.0.0.10, 11.0.0.11 }"
        self.assertIn(f"{link} ip daddr {targets} accept", script)
        self.assertIn(f"{link} ip saddr {targets} ct state established,related accept", script)
        self.assertIn(f"{link} ip saddr {{ 100.100.64.2 }} ip daddr {{ 100.100.64.2 }} accept", script)

        self.apply(
            snapshot=dict(ROUTED, access=ACCESS),
            shown={"rule": "32700:\tfrom all iif cor0 lookup 51820", "route": None},
        )
        self.assertNotIn(rule, self.ip)
        self.assertIn(("route", "replace", "11.0.0.10", "dev", "cor0", "table", "51820"), self.ip)
        (script,) = self.nft
        self.assertIn(
            f"ip saddr 100.100.64.3 ip daddr {targets} tcp dport {{ 22, 8000-8005 }} accept", script
        )
        self.assertIn(f"ip saddr {targets} ip daddr 100.100.64.3 ct state established tcp sport", script)

        live = (key(2), "11.0.0.11/32 100.100.64.2/32 11.0.0.10/32", "(none)", "off")
        self.assertEqual(self.apply(live, snapshot=ROUTED), [])

    def test_the_hub_sends_its_own_routed_addresses_out_of_its_public_address(self):
        self.apply(snapshot=dict(ROUTED, egress=["11.0.0.30", "11.0.0.31"]))
        (script,) = self.nft
        self.assertIn("add element inet corridor egress { 11.0.0.30, 11.0.0.31 }\n", script)
        self.assertNotIn(("route", "replace", "11.0.0.30", "dev", "cor0", "table", "51820"), self.ip)

    def test_handshakes_are_read_per_peer(self):
        with patch.object(WireGuard, "show", return_value=f"{key(2)}\t1700000000\n{key(3)}\t0") as show:
            self.assertEqual(self.host.wireguard.get_handshakes(), {key(2): 1700000000, key(3): 0})
        show.assert_called_once_with("latest-handshakes")

    def test_reports_carry_the_agent_digest(self):
        import hashlib

        import corridor.host as agent

        with patch.object(ControlPlane, "_call") as call:
            ControlPlane(CONFIG).report(3, "a" * 64)
        sent = call.call_args.args[1]
        self.assertEqual(sent["agent"], hashlib.sha256(Path(agent.__file__).read_bytes()).hexdigest())
        self.assertEqual((sent["revision"], sent["success"], sent["digest"]), (3, True, "a" * 64))

    def test_removal_precedes_updates_and_private_key_is_untouched(self):
        calls = self.apply((key(3), "100.100.64.3/32", "(none)", "off"))
        self.assertEqual(calls[0], (key(3), "remove"))
        self.assertIn("100.100.64.2/32", calls[1])
        self.assertNotIn("private-key", str(calls))

    def test_peer_changes_go_in_ordered_batches(self):
        changes = [(key(9), "remove")] + [
            (f"peer-{n}", "allowed-ips", f"100.100.{n // 250}.{n % 250 + 1}/32")
            for n in range(PEERS_PER_SET * 2)
        ]
        with patch.object(WireGuard, "execute") as execute:
            self.host.wireguard.set_peers(changes)
        calls = [call.args for call in execute.call_args_list]
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(call[:3] == (WG, "set", "cor0") for call in calls))
        self.assertEqual(calls[0][3:6], ("peer", key(9), "remove"))
        sent = [part for call in calls for part in call[3:]]
        self.assertEqual(sent, [part for change in changes for part in ("peer", *change)])
        with patch.object(WireGuard, "execute") as execute:
            self.host.wireguard.set_peers([])
        execute.assert_not_called()

    def test_unchanged_peers_are_skipped_and_drift_is_corrected(self):
        self.assertEqual(self.apply((key(2), "100.100.64.2/32", "198.51.100.7:4000", "off")), [])
        for drift in (("100.100.64.9/32", "(none)", "off"), ("100.100.64.2/32", "(none)", "25")):
            with self.subTest(drift=drift):
                self.assertEqual(len(self.apply((key(2), *drift))), 1)

    def test_spoke_pins_hub_endpoint_and_keepalive(self):
        spoke = Host(dict(CONFIG, topology="spoke", address="100.100.64.2", public_key=key(2)))
        hub = {"public_key": key(1), "address": "100.100.64.1", "endpoint": "192.0.2.1:51820"}
        snapshot = dict(SNAPSHOT, topology="spoke", peers=[dict(hub, allowed_ips="100.100.64.0/24")])
        current = (key(1), "100.100.64.0/24", "192.0.2.1:51820", "25")
        self.assertEqual(self.apply(current, host=spoke, snapshot=snapshot), [])
        moved = (key(1), "100.100.64.0/24", "192.0.2.5:51820", "25")
        self.assertIn("192.0.2.1:51820", self.apply(moved, host=spoke, snapshot=snapshot)[0])
        ipv6 = dict(snapshot, peers=[dict(snapshot["peers"][0], endpoint="[2001:db8::1]:51820")])
        current = (key(1), "100.100.64.0/24", "[2001:db8::1]:51820", "25")
        self.assertEqual(self.apply(current, host=spoke, snapshot=ipv6), [])
        for field in ({"desk_hostname": "desk.example.test"}, {"https_entrance": True}):
            with self.subTest(field=field), self.assertRaises(ValueError):
                spoke.validate(dict(snapshot, **field))

    def test_wrong_interface_identity_prevents_mutation(self):
        with (
            patch.object(WireGuard, "show", return_value=key(7)),
            patch.object(WireGuard, "set_peers") as set_peers,
            self.assertRaises(ValueError),
        ):
            self.host.apply(SNAPSHOT)
        set_peers.assert_not_called()

    def update(self, snapshot=SNAPSHOT, apply=None, report=None):
        with (
            patch.object(ControlPlane, "get_configuration", return_value=snapshot),
            patch.object(ControlPlane, "report", side_effect=report) as reported,
            patch.object(Host, "apply", side_effect=apply) as applied,
            patch.object(Host, "get_latest_handshakes", return_value={key(2): 1700000000}),
        ):
            try:
                self.host.update(self.state)
            finally:
                self.reported, self.applied = reported, applied

    def test_the_hub_asks_for_its_entrance_and_reports_it(self):
        served = {
            "https": True,
            "name": "desk.example.test",
            "expires": "2027-03-01",
            "ca_certificate": "PEM",
        }
        served.update(ca_fingerprint="ab", error=None)
        (self.state / "entrance.json").write_text(json.dumps(served))
        snapshot = dict(SNAPSHOT, desk_hostname="desk.example.test", https_entrance=True)
        self.update(snapshot=snapshot)
        wanted = json.loads((self.state / "desk.json").read_text())
        self.assertEqual(wanted, {"name": "desk.example.test", "https": True})
        self.assertEqual(self.reported.call_args.kwargs["entrance"], served)
        written = (self.state / "desk.json").stat().st_mtime_ns
        self.update(snapshot=snapshot)
        self.assertEqual((self.state / "desk.json").stat().st_mtime_ns, written)
        self.update(snapshot=dict(SNAPSHOT, revision=4))
        self.assertEqual(json.loads((self.state / "desk.json").read_text()), {"name": None, "https": False})
        (self.state / "desk.json").write_bytes(b"\xff")
        self.update(snapshot=dict(SNAPSHOT, revision=5))
        self.assertEqual(json.loads((self.state / "desk.json").read_text()), {"name": None, "https": False})
        (self.state / "entrance.json").write_text('{"https": true}')
        self.update(snapshot=dict(SNAPSHOT, revision=6))
        self.assertIsNone(self.reported.call_args.kwargs["entrance"])

    def test_a_second_update_stops_while_one_runs(self):
        fetch = Mock()
        with (self.state / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(ValueError, "Another update is running"):
                self.host.converge(self.state, fetch, Mock())
        fetch.assert_not_called()
        self.assertEqual(self.host.stage, "lock")

    def test_failed_apply_keeps_watermark_and_reports_failure(self):
        with self.assertRaises(OSError):
            self.update(apply=OSError)
        self.assertEqual(json.loads((self.state / "revision.json").read_text())["revision"], 3)
        self.reported.assert_called_once_with(3, None, handshakes=None, wake=False, entrance=None)

    def test_unavailable_control_plane_does_not_apply_cached_membership(self):
        with (
            patch.object(ControlPlane, "get_configuration", side_effect=OSError),
            patch.object(Host, "apply") as applied,
            self.assertRaises(OSError),
        ):
            self.host.update(self.state)
        applied.assert_not_called()

    def test_report_failure_does_not_undo_applied_membership(self):
        with self.assertRaises(OSError):
            self.update(report=OSError("report unreachable"))
        self.applied.assert_called_once_with(SNAPSHOT)
        self.reported.assert_called_once_with(
            3, WireGuard.get_digest(SNAPSHOT), handshakes={key(2): 1700000000}, wake=False, entrance=None
        )

    def test_spokes_report_a_ping_to_the_hub(self):
        self.host = Host(
            dict(
                CONFIG,
                name="atlas",
                address="100.100.64.2",
                public_key=key(2),
                topology="spoke",
                hub_public_key=key(1),
            )
        )
        hub = {
            "public_key": key(1),
            "address": "100.100.64.1",
            "endpoint": "192.0.2.1:51820",
            "allowed_ips": "100.100.64.0/24",
        }
        snapshot = dict(
            SNAPSHOT,
            name="atlas",
            topology="spoke",
            address="100.100.64.2",
            public_key=key(2),
            peers=[hub],
            access=None,
        )
        reachable, unreachable = {"reachable": True, "rtt_ms": 1.5}, {"reachable": False, "rtt_ms": None}
        for ping, sent in (
            (reachable, reachable),
            (unreachable, unreachable),
            (ValueError("no probe"), None),
        ):
            with self.subTest(ping=ping), patch.object(Host, "ping", side_effect=[ping]) as probe:
                self.update(snapshot)
            probe.assert_called_once_with("100.100.64.1")
            self.reported.assert_called_once_with(3, WireGuard.get_digest(snapshot), hub_ping=sent)

    def test_a_wake_during_a_run_runs_it_again(self):
        """systemd drops a wake that comes while the agent runs."""
        wakes = iter([1, 1, 2, 2, 2, 2])
        with patch.object(Host, "get_wake_time_nanoseconds", side_effect=lambda: next(wakes)):
            self.update()
        self.assertEqual(self.applied.call_count, 2)

    def test_handshakes_never_stop_the_report(self):
        with patch.object(WireGuard, "get_handshakes", side_effect=OSError("wg failed")):
            self.assertIsNone(self.host.get_latest_handshakes())

    def test_https_only_and_no_redirects(self):
        for url in (
            "http://example.com",
            "https://user:password@example.com",
            "https://example.com?token=value",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                ControlPlane(dict(CONFIG, url=url))
        with self.assertRaises(ValueError):
            NoRedirect().redirect_request(None, None, 302, "redirect", {}, "https://other.example")

    def test_the_hub_calls_its_bench_over_loopback_by_site_name(self):
        for url, site in (
            ("http://127.0.0.1:8000", None),
            ("http://127.0.0.1:8000", "vpn example"),
            ("http://10.0.0.1:8000", "vpn.example"),
        ):
            with self.subTest(url=url, site=site), self.assertRaises(ValueError):
                ControlPlane(dict(CONFIG, url=url, site=site))
        control_plane = ControlPlane(dict(CONFIG, url="http://127.0.0.1:8000", site="vpn.example"))
        response = io.BytesIO(json.dumps({"message": {}}).encode())
        with patch.object(control_plane.opener, "open", return_value=response) as opened:
            control_plane.get_configuration()
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8000/api/method/run_doc_method")
        self.assertEqual(request.get_header("Host"), "vpn.example")
        self.assertEqual(request.get_header("Authorization"), "token never-print-me")

    def test_the_hub_reports_whether_it_sees_the_wake_file(self):
        wake = self.state / "wake"
        self.host = Host(dict(CONFIG, wake=str(wake)))
        for exists in (False, True):
            if exists:
                wake.write_text("1")
            with self.subTest(exists=exists):
                self.update()
                self.assertEqual(self.reported.call_args.kwargs["wake"], exists)

    def test_cli_failure_reports_stage_without_exception_details(self):
        config = self.state / "host.json"
        config.write_text(json.dumps(CONFIG))
        for target, stage in (
            ("corridor.host.Host.__init__", "configuration"),
            ("corridor.host.ControlPlane.get_configuration", "fetch"),
            ("corridor.host.Host.validate", "validation"),
            ("corridor.host.Host.accept_revision", "state"),
            ("corridor.host.Host.apply", "apply"),
            ("corridor.host.ControlPlane.report", "report"),
        ):
            output = io.StringIO()
            with (
                self.subTest(stage=stage),
                patch("sys.argv", ["host.py", "update", "--config", str(config), "--state", str(self.state)]),
                patch("os.geteuid", return_value=0),
                patch.object(Path, "stat", root_owned(config)),
                patch.object(ControlPlane, "get_configuration", return_value=SNAPSHOT),
                patch.object(ControlPlane, "report"),
                patch.object(Host, "apply"),
                patch(target, side_effect=OSError("secret-must-not-appear")),
                patch("sys.stdout", output),
                self.assertRaises(SystemExit) as error,
            ):
                main()
            self.assertEqual(error.exception.code, 1)
            self.assertEqual(
                json.loads(output.getvalue()),
                {"ok": False, "error": "update failed", "stage": stage},
            )

    def test_apply_and_failure_report_errors_keep_apply_stage(self):
        with self.assertRaises(OSError):
            self.update(apply=OSError("apply secret"), report=OSError("report secret"))
        self.assertEqual(self.host.stage, "apply")


class PingTests(unittest.TestCase):
    def setUp(self):
        self.host = Host(CONFIG)

    def test_ping_distinguishes_no_reply_error_and_latency(self):
        for code, output, reachable in ((0, "64 bytes time=1.25 ms", True), (1, "", False)):
            with patch.object(
                WireGuard, "execute", return_value=SimpleNamespace(returncode=code, stdout=output)
            ):
                result = self.host.ping("100.100.64.2")
            self.assertEqual(result["reachable"], reachable)
            self.assertEqual(result["rtt_ms"], 1.25 if reachable else None)
        with (
            patch.object(WireGuard, "execute", return_value=SimpleNamespace(returncode=2, stdout="")),
            self.assertRaises(ValueError),
        ):
            self.host.ping("100.100.64.2")


class InstallerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.paths = {name: root / name for name in ("wireguard", "config", "agent", "units", "sysctl")}
        for name, attribute in (
            ("wireguard", "WIREGUARD_DIR"),
            ("config", "CONFIG_DIR"),
            ("agent", "AGENT_DIR"),
            ("units", "UNIT_DIR"),
            ("sysctl", "SYSCTL_DIR"),
        ):
            patcher = patch.object(agent, attribute, self.paths[name])
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = root
        self.entrance = root / "nginx" / "corridor-desk.conf"
        tools = (("NGINX", sys.executable), ("WG", sys.executable), ("NFT", sys.executable))
        for attribute, value in (("ENTRANCE", self.entrance), ("OPENSSL", "openssl"), *tools):
            patcher = patch.object(agent, attribute, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.bench = root / "bench"
        (self.bench / "sites").mkdir(parents=True)
        (self.bench / "sites" / "common_site_config.json").write_text('{"socketio_port": 9100}')
        self.wake = str(self.bench / "sites" / "vpn.example" / "corridor" / "wake")
        self.nginx_test = self.routed_set_missing = 0
        self.commands, self.openssl_error = [], None

        def execute(_, *command, input=None, check=True, **kwargs):
            self.commands.append(command)
            if command[0] == "openssl" and self.openssl_error:
                raise subprocess.CalledProcessError(1, command, stderr=self.openssl_error)
            if command[0] == "openssl":
                return subprocess.run([OPENSSL, *command[1:]], capture_output=True, text=True, check=check)
            output = {"genkey": "private-key", "pubkey": key(5)}.get(
                command[1] if len(command) > 1 else "", ""
            )
            returncode = self.nginx_test if command[:2] == (sys.executable, "-t") else 0
            if command[1:3] == ("list", "set"):
                returncode = self.routed_set_missing
            stderr = 'nginx: [emerg] unknown directive "x"\nnginx: test failed\n' if returncode else ""
            return SimpleNamespace(stdout=output + "\n", stderr=stderr, returncode=returncode)

        patcher = patch.object(WireGuard, "execute", execute)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.response = {
            "subnet": "100.100.64.0/24",
            "address": "100.100.64.7",
            "hub_public_key": key(1),
            "token": "key:rotated",
        }

    def test_enroll_writes_the_host_and_starts_it(self):
        with patch.object(ControlPlane, "enroll", return_value=self.response) as enroll:
            result = Installer().enroll("https://vpn.example", "server-7", "key:once")
        enroll.assert_called_once_with(key(5), hub=False, addresses=None)
        self.assertEqual(result, {"name": "server-7", "address": "100.100.64.7", "enrolled": True})
        tunnel = self.paths["wireguard"] / "cor0.conf"
        self.assertEqual(
            tunnel.read_text(), "[Interface]\nPrivateKey = private-key\nAddress = 100.100.64.7/24\n"
        )
        config = json.loads((self.paths["config"] / "host.json").read_text())
        self.assertEqual(
            {k: config[k] for k in ("name", "address", "public_key", "topology", "hub_public_key", "token")},
            {
                "name": "server-7",
                "address": "100.100.64.7",
                "public_key": key(5),
                "topology": "spoke",
                "hub_public_key": key(1),
                "token": "key:rotated",
            },
        )
        for path, mode in (
            (tunnel, 0o600),
            (self.paths["config"] / "host.json", 0o600),
            (self.paths["agent"] / "host.py", 0o644),
            (self.paths["units"] / "corridor-update.timer", 0o644),
        ):
            self.assertEqual(path.stat().st_mode & 0o777, mode, path)
        self.assertEqual((self.paths["agent"] / "host.py").read_bytes(), Path(agent.__file__).read_bytes())
        self.assertEqual(
            [command for command in self.commands if command[0] == "/usr/bin/systemctl"],
            [
                ("/usr/bin/systemctl", "enable", "--now", "wg-quick@cor0"),
                ("/usr/bin/systemctl", "daemon-reload"),
                ("/usr/bin/systemctl", "enable", "corridor-update.timer"),
                ("/usr/bin/systemctl", "restart", "corridor-update.timer"),
            ],
        )

    def test_enroll_reads_the_token_from_stdin(self):
        argv = ["host.py", "enroll", "--url", "https://vpn.example", "--server", "server-7"]
        for stdin, called in (("key:once\n", True), ("\n", False)):
            with (
                self.subTest(stdin=stdin),
                patch("sys.argv", argv),
                patch("sys.stdin", io.StringIO(stdin)),
                patch("sys.stdout", io.StringIO()),
                patch("os.geteuid", return_value=0),
                patch.object(Installer, "enroll", return_value={"enrolled": True}) as enroll,
            ):
                if called:
                    main()
                    enroll.assert_called_once_with(
                        "https://vpn.example", "server-7", "key:once", None, None, None
                    )
                else:
                    with self.assertRaises(SystemExit):
                        main()
                    enroll.assert_not_called()
                    self.assertIn('"stage": "token"', sys.stdout.getvalue())

    def test_enroll_refuses_an_enrolled_host_before_calling_the_app(self):
        self.paths["config"].mkdir()
        (self.paths["config"] / "host.json").write_text("{}")
        with patch.object(ControlPlane, "enroll") as enroll, self.assertRaises(ValueError):
            Installer().enroll("https://vpn.example", "server-7", "key:once")
        enroll.assert_not_called()
        self.assertEqual(self.commands, [])

    def test_upgrade_replaces_the_agent_and_lets_it_write_its_units(self):
        self.paths["agent"].mkdir()
        (self.paths["agent"] / "host.py").write_text("old = 1\n")
        with patch.object(ControlPlane, "fetch_agent", return_value=b"new = 2\n"):
            result = Installer().upgrade(dict(CONFIG), Path("/etc/corridor/host.json"))
        self.assertTrue(result["changed"])
        self.assertEqual((self.paths["agent"] / "host.py").read_text(), "new = 2\n")
        agent_path = str(self.paths["agent"] / "host.py")
        self.assertEqual(
            self.commands,
            [("/usr/bin/python3", agent_path, "units", "--config", "/etc/corridor/host.json")],
        )

    def test_the_hub_enrolls_with_a_listen_port_and_a_wake_unit(self):
        wake = self.wake
        response = {k: v for k, v in self.response.items() if k != "hub_public_key"}
        with (
            patch.object(ControlPlane, "enroll", return_value=response) as enroll,
            patch.object(Installer, "get_public_addresses", return_value=["203.0.113.10"]),
        ):
            Installer().enroll("http://127.0.0.1:8000", "hub-1", "key:once", wake=wake, site="vpn.example")
        enroll.assert_called_once_with(key(5), hub=True, addresses=["203.0.113.10"])
        self.assertIn("ListenPort = 51820\n", (self.paths["wireguard"] / "cor0.conf").read_text())
        config = json.loads((self.paths["config"] / "host.json").read_text())
        self.assertEqual(
            (config["topology"], config["wake"], config["site"], config["url"]),
            ("hub", wake, "vpn.example", "http://127.0.0.1:8000"),
        )
        self.assertNotIn("hub_public_key", config)
        service = (self.paths["units"] / "corridor-update.service").read_text()
        self.assertIn(
            f"ProtectHome=tmpfs\nBindReadOnlyPaths=-{Path(wake).parent}\n",
            service,
        )
        self.assertIn(f"PathChanged={wake}\n", (self.paths["units"] / "corridor-update.path").read_text())
        entrance = (self.paths["units"] / "corridor-entrance.service").read_text()
        self.assertIn(" -/home\n", entrance)
        self.assertNotIn("ProtectHome", entrance)
        entrance_path = (self.paths["units"] / "corridor-entrance.path").read_text()
        self.assertIn("PathChanged=/var/lib/corridor/desk.json\n", entrance_path)
        self.assertIn(("/usr/bin/systemctl", "restart", "corridor-entrance.timer"), self.commands)
        self.assertIn("StartLimitIntervalSec=0\n", service)
        self.assertIn(("/usr/bin/systemctl", "restart", "corridor-update.path"), self.commands)
        self.assertIn("net.ipv4.ip_forward=1\n", (self.paths["sysctl"] / "90-corridor.conf").read_text())
        firewall = (self.paths["config"] / "hub.nft").read_text()
        self.assertIn(
            'iifname "cor0" oifname "cor0" ip saddr 100.100.64.0/24 ip daddr 100.100.64.0/24', firewall
        )
        self.assertEqual((self.paths["config"] / "hub.nft").stat().st_mode & 0o777, 0o600)
        self.assertIn(
            "RequiredBy=wg-quick@cor0.service\n",
            (self.paths["units"] / "corridor-firewall.service").read_text(),
        )
        firewall_on = self.commands.index(
            ("/usr/bin/systemctl", "enable", "--now", "corridor-firewall.service")
        )
        self.assertLess(
            firewall_on, self.commands.index(("/usr/bin/systemctl", "enable", "--now", "wg-quick@cor0"))
        )
        entrance = self.entrance.read_text()
        for line in (
            "listen 100.100.64.7:80;",
            "proxy_pass http://127.0.0.1:8000;",
            "server 127.0.0.1:9100 backup;",
            f"server unix:{self.bench}/config/socketio.sock max_fails=0;",
            "proxy_set_header X-Frappe-Site-Name vpn.example;",
            "proxy_set_header X-Real-IP $remote_addr;",
        ):
            self.assertIn(line, entrance)
        self.assertLess(
            self.commands.index((sys.executable, "-t")),
            self.commands.index(("/usr/bin/systemctl", "reload", "nginx")),
        )

    def test_enroll_installs_missing_tools_with_apt_first(self):
        missing = {"WG": "/nonexistent/wg", "NFT": "/nonexistent/nft", "PING": "/nonexistent/ping"}
        missing["APT_GET"] = sys.executable
        apt = ("/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", sys.executable)
        spoke, hub_packages = ("wireguard-tools", "iputils-ping"), ("wireguard-tools", "nftables")
        for hub, packages in ((False, spoke), (True, hub_packages)):
            with self.subTest(hub=hub), patch.multiple(agent, **missing):
                self.commands.clear()
                with (
                    patch.object(ControlPlane, "enroll", side_effect=OSError) as enroll,
                    self.assertRaises(OSError),
                ):
                    Installer().enroll(
                        "http://127.0.0.1:8000" if hub else "https://vpn.example",
                        "server-7",
                        "key:once",
                        **({"wake": self.wake, "site": "vpn.example"} if hub else {}),
                    )
                self.assertEqual(
                    self.commands[:2], [(*apt, "update", "-q"), (*apt, "install", "-y", "-q", *packages)]
                )
                enroll.assert_called_once()

    def test_missing_tools_without_apt_are_named(self):
        argv = ["host.py", "enroll", "--url", "https://vpn.example", "--server", "server-7"]
        output = io.StringIO()
        with (
            patch.multiple(agent, WG="/nonexistent/wg", APT_GET="/nonexistent/apt-get"),
            patch.object(ControlPlane, "enroll") as enroll,
            patch("sys.argv", argv),
            patch("sys.stdin", io.StringIO("key:once\n")),
            patch("sys.stdout", output),
            patch("os.geteuid", return_value=0),
            self.assertRaises(SystemExit),
        ):
            main()
        enroll.assert_not_called()
        self.assertEqual(
            json.loads(output.getvalue()),
            {
                "ok": False,
                "error": "enroll failed",
                "stage": "tools",
                "detail": "Install wireguard-tools, then run this again",
            },
        )

    def test_nginx_must_accept_the_entrance(self):
        config = {
            "wake": self.wake,
            "site": "vpn.example",
            "address": "100.100.64.1",
            "url": "http://127.0.0.1:8000",
        }
        Installer().install_entrance(config)
        working = self.entrance.read_text()
        self.nginx_test = 1
        for previous in (working, None):
            with self.subTest(previous=bool(previous)):
                if previous is None:
                    self.entrance.unlink()
                self.commands.clear()
                with self.assertRaises(ValueError):
                    Installer().install_entrance({**config, "address": "100.100.64.2"})
                self.assertEqual(self.entrance.read_text() if self.entrance.exists() else None, previous)
                self.assertNotIn(("/usr/bin/systemctl", "reload", "nginx"), self.commands)

    def test_the_hub_needs_its_wake_file_in_its_site_and_nginx(self):
        sites = self.bench / "sites"
        for wake, site in (
            (self.wake, "other.example"),
            (self.wake, ".."),
            (str(sites / "vpn.example" / "wake"), "vpn.example"),
            ("/wake", "vpn.example"),
        ):
            with (
                self.subTest(wake=wake, site=site),
                patch.object(ControlPlane, "enroll") as enroll,
                self.assertRaises(ValueError),
            ):
                Installer().enroll("http://127.0.0.1:8000", "hub-1", "key:once", wake=wake, site=site)
            enroll.assert_not_called()
        with (
            patch.object(agent, "NGINX", "/nonexistent/nginx"),
            patch.object(ControlPlane, "enroll") as enroll,
            self.assertRaises(ValueError),
        ):
            Installer().enroll(
                "http://127.0.0.1:8000", "hub-1", "key:once", wake=self.wake, site="vpn.example"
            )
        enroll.assert_not_called()

    def test_the_hub_suggests_only_public_default_route_addresses(self):
        routes = iter(['[{"prefsrc": "9.9.9.9"}]', '[{"prefsrc": "fd00::1"}]'])

        def execute(_, *command, **kwargs):
            return SimpleNamespace(stdout=next(routes), returncode=0)

        with patch.object(WireGuard, "execute", execute):
            # fd00::1 is private; documentation addresses such as 203.0.113.10 are not global either.
            self.assertEqual(Installer().get_public_addresses(), ["9.9.9.9"])

    def test_a_wake_file_must_be_a_plain_absolute_path(self):
        for wake in ("relative/wake", "/a/../etc/wake", "/a b/wake", "/a\nExecStart=/bin/sh", "/a/%h"):
            with (
                self.subTest(wake=wake),
                patch.object(ControlPlane, "enroll") as enroll,
                self.assertRaises(ValueError),
            ):
                Installer().enroll("https://vpn.example", "hub-1", "key:once", wake=wake)
            enroll.assert_not_called()

    def hub_config(self, **extra):
        return {
            "interface": "cor0",
            "topology": "hub",
            "wake": self.wake,
            "site": "vpn.example",
            "address": "100.100.64.1",
            "url": "http://127.0.0.1:8000",
            **extra,
        }

    def serve(self, name, https=False):
        state = self.root / "state"
        state.mkdir(exist_ok=True)
        (state / "desk.json").write_text(json.dumps({"name": name, "https": https}))
        self.commands.clear()
        return Entrance(self.hub_config(subnet="100.100.64.0/24"), state).serve()

    def certificate(self, name):
        path = self.root / "state" / "ca" / name
        return subprocess.run(
            [OPENSSL, "x509", "-noout", "-text", "-in", path], check=True, capture_output=True, text=True
        ).stdout

    @unittest.skipUnless(OPENSSL, "needs openssl")
    def test_the_entrance_keeps_a_constrained_ca_and_serves_https_when_turned_on(self):
        served = self.serve(None)
        self.assertEqual((served["https"], served["error"]), (False, None))
        self.assertTrue(served["ca_certificate"].startswith("-----BEGIN CERTIFICATE-----"))
        self.assertIn(
            "listen 100.100.64.1:80;\n    server_name _;\n    client_max_body_size", self.entrance.read_text()
        )
        self.assertNotIn("443", self.entrance.read_text())
        ca = self.certificate("ca.crt")
        for text in (
            "CA:TRUE, pathlen:0",
            "Name Constraints: critical",
            "IP:100.100.64.0/255.255.255.0",
            "DNS:invalid",
        ):
            self.assertIn(text, ca)

        on = self.serve(None, https=True)
        self.assertEqual((on["https"], on["ca_fingerprint"]), (True, served["ca_fingerprint"]))
        entrance = self.entrance.read_text()
        state = self.root / "state" / "ca"
        for line in (
            "return 302 https://100.100.64.1$request_uri;",
            "listen 100.100.64.1:443 ssl http2;",
            f"ssl_certificate {state}/desk.crt;",
            f"ssl_certificate_key {state}/desk.key;",
            "proxy_set_header X-Forwarded-Proto $scheme;",
            "proxy_set_header Origin $scheme://$http_host;",
        ):
            self.assertIn(line, entrance)
        self.assertNotIn("Strict-Transport-Security", entrance)
        self.assertLess(
            self.commands.index((sys.executable, "-t")),
            self.commands.index(("/usr/bin/systemctl", "reload", "nginx")),
        )
        self.assertEqual((state / "ca.key").stat().st_mode & 0o777, 0o600)

        named = self.serve("desk.example.test", https=True)
        self.assertEqual(named["name"], "desk.example.test")
        self.assertNotEqual(named["ca_fingerprint"], served["ca_fingerprint"])
        self.assertIn("DNS:desk.example.test", self.certificate("ca.crt"))
        # GnuTLS checks a subject CN against the DNS constraint, so the names are in a critical SAN alone.
        certificate = self.certificate("desk.crt")
        self.assertIn("Subject: \n", certificate)
        self.assertIn("Subject Alternative Name: critical", certificate)
        self.assertIn("IP Address:100.100.64.1, DNS:desk.example.test", certificate)
        self.assertIn("return 302 https://desk.example.test$request_uri;", self.entrance.read_text())
        verify = subprocess.run(
            [OPENSSL, "verify", "-CAfile", state / "ca.crt", state / "desk.crt"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(verify.returncode, 0, verify.stderr)

    @unittest.skipUnless(OPENSSL, "needs openssl")
    def test_the_entrance_renews_its_certificate_near_its_end(self):
        first = self.serve(None, https=True)
        before = self.certificate("desk.crt")
        self.serve(None, https=True)
        self.assertEqual(self.certificate("desk.crt"), before)
        key = (self.root / "state" / "ca" / "desk.key").read_bytes()
        with patch.object(agent, "RENEW_DAYS", 91):
            renewed = self.serve(None, https=True)
        self.assertNotEqual(self.certificate("desk.crt"), before)
        self.assertEqual((self.root / "state" / "ca" / "desk.key").read_bytes(), key)
        self.assertEqual(renewed["ca_fingerprint"], first["ca_fingerprint"])

    def test_a_certificate_failure_keeps_http(self):
        self.openssl_error = 'req: Can\'t open "ca.key" for writing\n'
        served = self.serve(None, https=True)
        self.assertFalse(served["https"])
        self.assertEqual(
            served["error"], "Could not make the hub's certificate: req: Can't open \"ca.key\" for writing"
        )
        self.assertNotIn("443", self.entrance.read_text())

    @unittest.skipUnless(OPENSSL, "needs openssl")
    def test_damaged_entrance_records_stop_it_keep_the_ca_and_reach_desk(self):
        served = self.serve("desk.example.test", https=True)
        state = self.root / "state"
        ca = state / "ca"
        other = subprocess.run(
            [OPENSSL, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        damage = {ca / "ca.json": ('{"name": "desk.exa', "{}", None), ca / "ca.key": (None, "", other)}
        damage[ca / "ca.crt"] = ("", "-----BEGIN CERTIFICATE-----\n")
        damage[state / "desk.json"] = ('{"name": "desk.exa', '{"name": null}', "[]", "{}", None)
        for path, contents in damage.items():
            saved = path.read_text()
            for text in contents:
                with self.subTest(path=path.name, text=text):
                    path.unlink() if text is None else path.write_text(text)
                    with self.assertRaises(agent.MissingRequirement) as raised:
                        Entrance(self.hub_config(subnet="100.100.64.0/24"), state).serve()
                    self.assertEqual(Entrance.get_served(state), {**served, "error": str(raised.exception)})
                    if path.parent == ca:
                        self.assertIn("Restore", str(raised.exception))
                    self.assertIn("listen 100.100.64.1:443", self.entrance.read_text())
            path.write_text(saved)
        self.assertEqual(
            self.serve("desk.example.test", https=True)["ca_fingerprint"], served["ca_fingerprint"]
        )
        (state / "entrance.json").write_text("{")
        self.assertIsNone(Entrance.get_served(state))
        shutil.rmtree(ca)
        self.assertNotEqual(self.serve("desk.example.test")["ca_fingerprint"], served["ca_fingerprint"])

    @unittest.skipUnless(OPENSSL, "needs openssl")
    def test_a_failed_renewal_keeps_serving_the_working_pair(self):
        served = self.serve(None, https=True)
        ca = self.root / "state" / "ca"
        pair = (ca / "desk.key").read_bytes(), (ca / "desk.crt").read_bytes()

        def failure(_, *command, **kwargs):
            if command[:2] == ("openssl", "req"):
                Path(command[command.index("-out") + 1]).write_text("partial")
                raise subprocess.CalledProcessError(1, command, stderr="req: interrupted\n")
            return execute(_, *command, **kwargs)

        execute = WireGuard.execute
        with (
            patch.object(WireGuard, "execute", failure),
            patch.object(agent, "RENEW_DAYS", 91),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.serve(None, https=True)
        error = "Could not make the hub's certificate: req: interrupted"
        self.assertEqual(Entrance.get_served(self.root / "state"), {**served, "error": error})
        self.assertEqual(((ca / "desk.key").read_bytes(), (ca / "desk.crt").read_bytes()), pair)
        self.assertIn("listen 100.100.64.1:443", self.entrance.read_text())

        with patch.object(WireGuard, "execute", failure), patch.object(agent, "RENEW_DAYS", 91):
            fallback = self.serve(None)
        self.assertEqual(fallback, {**served, "https": False, "error": error})
        self.assertNotIn("443", self.entrance.read_text())

    @unittest.skipUnless(OPENSSL, "needs openssl")
    def test_a_failed_hostname_change_keeps_the_working_pair(self):
        served = self.serve("desk.example.test", https=True)
        ca = self.root / "state" / "ca"
        files = {name: (ca / name).read_bytes() for name in ("ca.json", "ca.crt", "desk.crt", "desk.key")}
        entrance = self.entrance.read_text()

        def failure(_, *command, **kwargs):
            if command[:2] == ("openssl", "req"):
                raise subprocess.CalledProcessError(1, command, stderr="req: interrupted\n")
            return execute(_, *command, **kwargs)

        execute = WireGuard.execute
        with patch.object(WireGuard, "execute", failure), self.assertRaises(subprocess.CalledProcessError):
            self.serve("new.example.test", https=True)
        self.assertEqual({name: (ca / name).read_bytes() for name in files}, files)
        self.assertEqual(self.entrance.read_text(), entrance)
        self.assertEqual(Entrance.get_served(self.root / "state")["name"], served["name"])

    @unittest.skipUnless(OPENSSL, "needs openssl")
    def test_the_entrance_reports_a_failed_nginx_reload(self):

        def reload_fails(_, *command, **kwargs):
            if command[:2] == ("/usr/bin/systemctl", "reload"):
                raise subprocess.CalledProcessError(1, command, stderr="Job for nginx.service failed.\n")
            return execute(_, *command, **kwargs)

        execute = WireGuard.execute
        error = "Could not reload nginx: Job for nginx.service failed."
        for https in (False, True):
            with (
                patch.object(WireGuard, "execute", reload_fails),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                self.serve(None, https=https)
            self.assertEqual(Entrance.get_served(self.root / "state")["error"], error)
            self.assertFalse(Entrance.get_served(self.root / "state")["https"])
            self.assertFalse(self.entrance.exists())
        served = self.serve(None, https=True)
        before = self.entrance.read_bytes()
        with (
            patch.object(WireGuard, "execute", reload_fails),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.serve(None)
        self.assertEqual(Entrance.get_served(self.root / "state"), {**served, "error": error})
        self.assertEqual(self.entrance.read_bytes(), before)

    def test_the_entrance_reports_an_nginx_rejection(self):
        self.nginx_test = 1
        with self.assertRaises(ValueError):
            self.serve(None)
        record = json.loads((self.root / "state" / "entrance.json").read_text())
        self.assertEqual(
            record["error"], 'nginx rejected the VPN Desk entrance: nginx: [emerg] unknown directive "x"'
        )
        self.assertEqual(Entrance.get_served(self.root / "state")["error"], record["error"])

    def test_upgrade_reloads_changed_hub_firewall_rules(self):
        restart = ("/usr/bin/systemctl", "restart", "corridor-firewall.service")
        installer = Installer()
        cases = ((None, 0, False), ("same", 0, False), ("same", 1, True), ("old rules", 0, True))
        for previous, self.routed_set_missing, reloads in cases:
            with self.subTest(previous=previous, routed_set_missing=self.routed_set_missing):
                if previous == "old rules":
                    (self.paths["config"] / "hub.nft").write_text(previous)
                self.commands.clear()
                installer.install_hub_system("cor0", WireGuard.parse_subnet("100.100.64.0/24"))
                self.assertEqual(restart in self.commands, reloads)
                if reloads:
                    self.assertEqual(
                        self.commands[-1],
                        ("/usr/bin/systemctl", "start", "--no-block", "corridor-update.service"),
                    )
        rules = (self.paths["config"] / "hub.nft").read_text()
        self.assertIn('iifname "cor0" tcp dport { 80, 443 } accept', rules)
        self.assertIn('iifname "cor0" ip saddr 100.100.64.0/24 ip daddr @egress accept', rules)
        self.assertIn('oifname != "cor0" ip saddr 100.100.64.0/24 ip daddr @egress masquerade', rules)
        self.assertIn(
            "net.ipv4.ip_nonlocal_bind=1\n", (self.paths["sysctl"] / "90-corridor.conf").read_text()
        )

    def test_agent_download_must_be_python(self):
        response = io.BytesIO(b"<html>error</html>")
        control_plane = ControlPlane(CONFIG)
        with (
            patch.object(control_plane.opener, "open", return_value=response),
            self.assertRaises(SyntaxError),
        ):
            control_plane.fetch_agent()
