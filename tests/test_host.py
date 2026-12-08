import base64
import fcntl
import io
import json
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import corridor.host as agent
from corridor.host import (
    NFT,
    PEERS_PER_SET,
    WG,
    ControlPlane,
    Host,
    Installer,
    NoRedirect,
    WireGuard,
    main,
)


def key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


def root_owned(config):
    """Make only `config` look root-owned; other paths keep their real metadata."""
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
            lambda d: d.update(access=None),
            lambda d: d.update(access={"restricted": False, "services": [], "rules": [], "extra": 1}),
            lambda d: d.update(access={"restricted": 0, "services": [], "rules": []}),
            lambda d: d.update(access={"restricted": False, "services": ["10.0.0.1"], "rules": []}),
            lambda d: d.update(access=dict(ACCESS, restricted=False)),
            lambda d: d.update(access=dict(ACCESS, rules=[dict(ACCESS["rules"][0], ports="22; drop")])),
            lambda d: d.update(access=dict(ACCESS, rules=[dict(ACCESS["rules"][0], ports="22,22")])),
            lambda d: d.update(access=dict(ACCESS, rules=[dict(ACCESS["rules"][0], source="100.100.65.3")])),
        ]
        self.host.validate(SNAPSHOT)
        self.host.validate(dict(SNAPSHOT, access=ACCESS))
        for mutate in mutations:
            snapshot = deepcopy(SNAPSHOT)
            mutate(snapshot)
            with self.subTest(snapshot=snapshot), self.assertRaises((TypeError, ValueError)):
                self.host.validate(snapshot)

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
        # A restart that fetches an older snapshot neither applies nor reports it.
        with self.assertRaises(ValueError):
            self.update()
        self.applied.assert_not_called()
        self.reported.assert_not_called()

    def apply(self, *rows, host=None, snapshot=SNAPSHOT):
        """Apply over live `wg show` rows of (key, allowed IPs, endpoint, keepalive)."""
        columns = ["\n".join(f"{row[0]}\t{row[i]}" for row in rows) for i in (1, 2, 3)]
        with (
            patch.object(WireGuard, "show", side_effect=[(host or self.host).public_key, *columns]),
            patch.object(WireGuard, "set_peers") as set_peers,
            patch.object(WireGuard, "execute") as execute,
        ):
            (host or self.host).apply(snapshot)
        self.nft = [call.kwargs["input"] for call in execute.call_args_list if call.args[0] == NFT]
        return [change for call in set_peers.call_args_list for change in call.args[0]]

    def test_port_lists_are_merged_and_bounded(self):
        self.assertEqual(WireGuard.parse_ports(""), "")
        self.assertEqual(WireGuard.parse_ports(" 443, 22,8003-8010,8000-8005,23"), "22-23,443,8000-8010")
        for ports in ("0", "65536", "22-21", "ssh", "22;", None):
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
        self.assertTrue(script.startswith("table inet corridor_access\ndelete table inet corridor_access\n"))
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

    def test_handshakes_are_read_per_peer(self):
        with patch.object(WireGuard, "show", return_value=f"{key(2)}\t1700000000\n{key(3)}\t0") as show:
            self.assertEqual(self.host.wireguard.handshakes(), {key(2): 1700000000, key(3): 0})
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
            patch.object(Host, "read_handshakes", return_value={key(2): 1700000000}),
        ):
            try:
                self.host.update(self.state)
            finally:
                self.reported, self.applied = reported, applied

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
        self.reported.assert_called_once_with(3, None, handshakes=None, wake=False)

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
            3, WireGuard.digest(SNAPSHOT), handshakes={key(2): 1700000000}, wake=False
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
            self.reported.assert_called_once_with(3, WireGuard.digest(snapshot), hub_ping=sent)

    def test_a_wake_during_a_run_runs_it_again(self):
        """systemd drops a wake that comes while the agent runs."""
        # Each run reads the wake file before, in its report, and after: it changed during the first.
        wakes = iter([1, 1, 2, 2, 2, 2])
        with patch.object(Host, "woken", side_effect=lambda: next(wakes)):
            self.update()
        self.assertEqual(self.applied.call_count, 2)

    def test_handshakes_never_stop_the_report(self):
        with patch.object(WireGuard, "handshakes", side_effect=OSError("wg failed")):
            self.assertIsNone(self.host.read_handshakes())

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
        self.entrance = root / "nginx" / "corridor-desk.conf"
        # Tools found at these paths are installed: an existing file stands in for each.
        tools = (("NGINX", sys.executable), ("WG", sys.executable), ("NFT", sys.executable))
        for attribute, value in (("ENTRANCE", self.entrance), *tools):
            patcher = patch.object(agent, attribute, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        # The hub runs the bench, whose sites folder holds the wake file and Pilot's ports.
        self.bench = root / "bench"
        (self.bench / "sites").mkdir(parents=True)
        (self.bench / "sites" / "common_site_config.json").write_text('{"socketio_port": 9100}')
        self.wake = str(self.bench / "sites" / "vpn.example" / "corridor" / "wake")
        self.nginx_test = 0
        self.commands = []

        def execute(_, *command, input=None, **kwargs):
            self.commands.append(command)
            output = {"genkey": "private-key", "pubkey": key(5)}.get(
                command[1] if len(command) > 1 else "", ""
            )
            returncode = self.nginx_test if command[:2] == (sys.executable, "-t") else 0
            return SimpleNamespace(stdout=output + "\n", returncode=returncode)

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
            patch.object(Installer, "public_addresses", return_value=["203.0.113.10"]),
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
        self.assertIn("StartLimitIntervalSec=0\n", service)  # a burst of wakes must not stop the path unit
        self.assertIn(("/usr/bin/systemctl", "restart", "corridor-update.path"), self.commands)
        # Forwarding, then the firewall with this network's subnet, loaded before the tunnel comes up.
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
        # The VPN Desk entrance, from this host's own values, checked by nginx before it reloads.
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
        missing = {"WG": "/nonexistent/wg", "NFT": "/nonexistent/nft", "APT_GET": sys.executable}
        apt = ("/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", sys.executable)
        for hub, packages in ((False, ("wireguard-tools",)), (True, ("wireguard-tools", "nftables"))):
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
            self.assertEqual(Installer().public_addresses(), ["9.9.9.9"])

    def test_a_wake_file_must_be_a_plain_absolute_path(self):
        for wake in ("relative/wake", "/a/../etc/wake", "/a b/wake", "/a\nExecStart=/bin/sh", "/a/%h"):
            with (
                self.subTest(wake=wake),
                patch.object(ControlPlane, "enroll") as enroll,
                self.assertRaises(ValueError),
            ):
                Installer().enroll("https://vpn.example", "hub-1", "key:once", wake=wake)
            enroll.assert_not_called()

    def test_agent_download_must_be_python(self):
        response = io.BytesIO(b"<html>error</html>")
        control_plane = ControlPlane(CONFIG)
        with (
            patch.object(control_plane.opener, "open", return_value=response),
            self.assertRaises(SyntaxError),
        ):
            control_plane.fetch_agent()
