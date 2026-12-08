import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from string import Template
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

VPN_RANGE = ipaddress.IPv4Network("100.64.0.0/10")
SNAPSHOT_FIELDS = {
    "version",
    "topology",
    "name",
    "revision",
    "subnet",
    "address",
    "public_key",
    "peers",
    "access",
}
PEER_FIELDS = {"public_key", "address", "endpoint", "allowed_ips"}
ACCESS_FIELDS = {"restricted", "services", "rules"}
RULE_FIELDS = {"source", "destination", "ports"}
ACCESS_TABLE = "inet corridor_access"
# Absolute paths, so the agent never depends on PATH.
WG, NFT, SYSTEMCTL, PYTHON = "/usr/bin/wg", "/usr/sbin/nft", "/usr/bin/systemctl", "/usr/bin/python3"
IP, SYSCTL, NGINX, APT_GET = "/usr/sbin/ip", "/usr/sbin/sysctl", "/usr/sbin/nginx", "/usr/bin/apt-get"
HUB_PORT = 51820
MAX_PEERS = 10000
# Peers per `wg set` call, so a full hub fits in a few calls well under the kernel's argument limit.
PEERS_PER_SET = 200
WIREGUARD_DIR = Path("/etc/wireguard")
CONFIG_DIR = Path("/etc/corridor")
AGENT_DIR = Path("/opt/corridor")
UNIT_DIR = Path("/etc/systemd/system")
SYSCTL_DIR = Path("/etc/sysctl.d")
ENTRANCE = Path("/etc/nginx/conf.d/corridor-desk.conf")
SITE_NAME = r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}"
UPDATE_SERVICE = """[Unit]
Description=Apply current Corridor membership
# The hub's path unit may start it many times in a burst; a start limit would stop the path unit.
StartLimitIntervalSec=0
After=network-online.target wg-quick@cor0.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/corridor/host.py update --config /etc/corridor/host.json --state /var/lib/corridor
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
StateDirectory=corridor
StateDirectoryMode=0700
PrivateTmp=true
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
PrivateDevices=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"""
UPDATE_TIMER = """[Unit]
Description=Refresh Corridor membership

[Timer]
OnBootSec=10s
OnUnitInactiveSec=60s
AccuracySec=1s
Unit=corridor-update.service

[Install]
WantedBy=timers.target
"""
# The hub's agent also runs as soon as the app writes this file after a change.
WAKE_PATH = """[Unit]
Description=Apply Corridor membership as soon as it changes

[Path]
PathChanged={wake}
Unit=corridor-update.service

[Install]
WantedBy=paths.target
"""
# The hub routes between members and sends no redirects.
HUB_SYSCTL = (
    "net.ipv4.ip_forward=1\nnet.ipv4.conf.all.send_redirects=0\nnet.ipv4.conf.default.send_redirects=0\n"
)
# Members may ping the hub and reach Desk on port 80, but no other hub service. Loading it again resets
# both tables; the access table stays closed until the agent's first run.
HUB_FIREWALL = Template("""table inet corridor
delete table inet corridor
table inet corridor {
    # The hub routes. VPN members may ping it and reach Desk on port 80, but no other hub service.
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "$interface" ct state established,related accept
        iifname "$interface" icmp type echo-request accept
        iifname "$interface" tcp dport 80 accept
        iifname "$interface" counter drop
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "$interface" oifname "$interface" ip saddr $subnet ip daddr $subnet accept
        iifname "$interface" counter drop
        oifname "$interface" counter drop
    }
}

# Closed until the agent's first run replaces it with current rules.
table inet corridor_access
delete table inet corridor_access
table inet corridor_access {
    chain forward {
        type filter hook forward priority 10; policy accept;
        iifname "$interface" oifname "$interface" ct state established,related accept
        iifname "$interface" oifname "$interface" counter drop
    }
}
""")
HUB_FIREWALL_UNIT = Template("""[Unit]
Description=Load the Corridor hub firewall
Before=wg-quick@$interface.service
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/corridor/hub.nft

[Install]
WantedBy=multi-user.target
# The tunnel does not start without the firewall.
RequiredBy=wg-quick@$interface.service
""")
# The VPN Desk entrance: staff reach this site at the hub's VPN address. Pilot leaves this file alone.
# Pilot's realtime server listens on the bench's socket, or on its port; Pilot's own upstream lists both.
HUB_ENTRANCE = Template("""upstream corridor-realtime {
    server unix:$bench/config/socketio.sock max_fails=0;
    server 127.0.0.1:$realtime_port backup;
}

server {
    listen $address:80;
    server_name _;
    client_max_body_size 50m;

    location /assets {
        root $bench/sites;
        try_files $$uri =404;
    }

    # Frappe's FORCE_DOWNLOAD_EXTENSIONS, as in Pilot's template: inline markup would be stored XSS.
    location ~* ^/files/.*\\.(svg|svgz|html|htm|xhtml|xht|shtml|shtm|mhtml|mht|xml|xsl|xslt|swf)$$ {
        root $bench/sites/$site/public;
        add_header Content-Disposition "attachment";
        try_files $$uri @app;
    }

    location /files/ {
        root $bench/sites/$site/public;
        try_files $$uri @app;
    }

    location / {
        try_files /nonexistent @app;
    }

    location /socket.io {
        proxy_pass http://corridor-realtime;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $$host;
        proxy_set_header Origin http://$$http_host;
        proxy_set_header X-Frappe-Site-Name $site;
    }

    # Only nginx sets X-Real-IP, from the WireGuard peer: the app trusts it to tell VPN requests.
    location @app {
        proxy_pass http://127.0.0.1:$web_port;
        proxy_read_timeout 120;
        proxy_redirect off;
        proxy_set_header Host $$host;
        proxy_set_header X-Frappe-Site-Name $site;
        proxy_set_header X-Real-IP $$remote_addr;
        proxy_set_header X-Forwarded-For $$remote_addr;
        proxy_set_header X-Forwarded-Proto http;
    }
}
""")
# About 140 bytes per hub peer, so the response cap leaves room for MAX_PEERS.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class MissingRequirement(ValueError):
    """Something the host must provide. Its message holds no secrets, so the CLI prints it."""


class WireGuard:
    """The static parsers are shared with the VPN DocTypes."""

    def __init__(self, interface: str):
        if not isinstance(interface, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", interface):
            raise ValueError("Invalid local interface")
        self.interface = interface

    def execute(
        self, *command: str, timeout: int = 15, check: bool = True, input: str | None = None
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            list(command),
            input=input,
            check=check,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=dict(os.environ, LC_ALL="C"),
        )

    def show(self, field: str) -> str:
        # Never read dump or showconf: they contain private and preshared keys.
        return self.execute(WG, "show", self.interface, field).stdout.strip()

    def peers(self) -> dict[str, tuple[str, str | None, str]]:
        """Live allowed IPs, endpoint and keepalive per peer."""
        fields = [
            dict(line.split("\t", 1) for line in self.show(field).splitlines())
            for field in ("allowed-ips", "endpoints", "persistent-keepalive")
        ]
        return {
            key: (allowed, None if fields[1][key] == "(none)" else fields[1][key], fields[2][key])
            for key, allowed in fields[0].items()
        }

    def handshakes(self) -> dict[str, int]:
        """Unix time of each peer's latest handshake; 0 when there has been none."""
        return {
            key: int(seconds)
            for key, seconds in (line.split("\t", 1) for line in self.show("latest-handshakes").splitlines())
        }

    def set_peers(self, changes: list[tuple[str, ...]]):
        for start in range(0, len(changes), PEERS_PER_SET):
            arguments = [
                part for change in changes[start : start + PEERS_PER_SET] for part in ("peer", *change)
            ]
            self.execute(WG, "set", self.interface, *arguments)

    @staticmethod
    def validate_public_key(value) -> str:
        if not isinstance(value, str) or len(value) != 44:
            raise ValueError("Expected a WireGuard public key")
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32 or raw == bytes(32) or base64.b64encode(raw).decode() != value:
            raise ValueError("Invalid WireGuard public key")
        return value

    @staticmethod
    def parse_subnet(value) -> ipaddress.IPv4Network:
        network = ipaddress.IPv4Network(value)
        if not network.subnet_of(VPN_RANGE) or network.prefixlen > 29:
            raise ValueError("Choose a subnet inside 100.64.0.0/10 with room for peers")
        return network

    @staticmethod
    def parse_address(value, subnet: ipaddress.IPv4Network) -> ipaddress.IPv4Address:
        if not isinstance(value, str):
            raise TypeError("Expected an IPv4 address")
        address = ipaddress.IPv4Address(value)
        if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
            raise ValueError("Address outside the usable subnet")
        return address

    @staticmethod
    def parse_endpoint(value) -> str:
        """`ipv4:port` or `[ipv6]:port`, normalized as `wg show` prints it."""
        if not isinstance(value, str):
            raise TypeError("Expected an IP endpoint and UDP port")
        host, _, port = value.rpartition(":")
        if host.startswith("[") and host.endswith("]"):
            address = ipaddress.IPv6Address(host[1:-1])
        else:
            address = ipaddress.IPv4Address(host)
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_link_local
            or not port.isdecimal()
            or not 1 <= int(port) <= 65535
        ):
            raise ValueError("Invalid endpoint")
        return f"[{address}]:{int(port)}" if address.version == 6 else f"{address}:{int(port)}"

    @staticmethod
    def parse_ports(value) -> str:
        """`""` for all ports, else merged ports and ranges such as `22,443,8000-8005`."""
        if not isinstance(value, str):
            raise TypeError("Expected ports")
        ranges = []
        for part in [part.strip() for part in value.split(",") if part.strip()]:
            low, _, high = part.partition("-")
            if not low.isdecimal() or (high and not high.isdecimal()):
                raise ValueError(f"{part!r} is not a port or a range such as 8000-8005")
            low, high = int(low), int(high or low)
            if not 1 <= low <= high <= 65535:
                raise ValueError(f"{part!r} is outside 1-65535 or runs backwards")
            ranges.append((low, high))
        merged = []
        for low, high in sorted(ranges):
            if merged and low <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], high)
            else:
                merged.append([low, high])
        return ",".join(f"{low}-{high}" if high > low else str(low) for low, high in merged)

    @staticmethod
    def agent_digest() -> str:
        """SHA-256 of this file. The app compares it with its own copy to find outdated agents."""
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    @staticmethod
    def digest(snapshot: dict) -> str:
        """Identify desired state without the global revision, so unrelated membership changes keep it."""
        desired = {key: value for key, value in snapshot.items() if key != "revision"}
        return hashlib.sha256(json.dumps(desired, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Control-plane redirects are not allowed")


class ControlPlane:
    """Calls this host's own VPN Server methods over HTTPS, without proxies or redirects. The hub, which
    runs the app's bench, calls it over loopback HTTP instead, naming the site in the Host header."""

    def __init__(self, config: dict):
        url = urlsplit(config["url"])
        loopback = url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
        if (
            (url.scheme != "https" and not loopback)
            or not url.hostname
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise ValueError("Control plane requires HTTPS, or HTTP on this host's loopback")
        site = config.get("site")
        if loopback and not (isinstance(site, str) and re.fullmatch(SITE_NAME, site)):
            raise ValueError("Loopback requires the site's name")
        self.url = config["url"].rstrip("/") + "/api/method/run_doc_method"
        self.name = config["name"]
        self.headers = {"Authorization": "token " + config["token"], **({"Host": site} if loopback else {})}
        context = ssl.create_default_context(cafile=config.get("ca_file"))
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))

    def get_configuration(self) -> dict:
        return self._call("get_configuration", {})

    def report(
        self,
        revision: int,
        digest: str | None,
        hub_ping: dict | None = None,
        handshakes: dict[str, int] | None = None,
        wake: bool | None = None,
    ):
        """Report the applied digest, or None when applying failed. A spoke adds its ping to the hub;
        the hub its peers' latest handshakes and whether it sees the app's wake file."""
        args = {"revision": revision, "success": digest is not None, "digest": digest, "hub_ping": hub_ping}
        if handshakes is not None:
            args["handshakes"] = handshakes
        if wake is not None:
            args["wake"] = wake
        self._call("report", {**args, "agent": WireGuard.agent_digest()})

    def enroll(self, public_key: str, hub: bool, addresses: list[str] | None = None) -> dict:
        args = {"public_key": public_key, "hub": hub}
        if addresses is not None:
            args["addresses"] = addresses
        return self._call("enroll", args)

    def fetch_agent(self) -> bytes:
        """This app's host.py, refused unless it is Python."""
        query = urlencode({"dt": "VPN Server", "dn": self.name, "method": "agent"})
        request = Request(f"{self.url}?{query}", headers=self.headers)
        with self.opener.open(request, timeout=15) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("Response too large")
        compile(raw, "host.py", "exec")
        return raw

    def _call(self, method: str, args: dict):
        body = json.dumps({"dt": "VPN Server", "dn": self.name, "method": method, "args": args}).encode()
        headers = {**self.headers, "Content-Type": "application/json"}
        with self.opener.open(Request(self.url, data=body, headers=headers), timeout=15) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("Response too large")
        return json.loads(raw)["message"]


class Host:
    """Apply public peers; provisioning owns the interface and private key."""

    def __init__(self, config: dict):
        self.config = config
        self.stage = "configuration"
        self.wireguard = WireGuard(config["interface"])
        self.subnet = WireGuard.parse_subnet(config["subnet"])
        self.address = WireGuard.parse_address(config["address"], self.subnet)
        self.public_key = WireGuard.validate_public_key(config["public_key"])
        self.hub_address = None

    def update(self, state: Path) -> dict:
        control_plane = ControlPlane(self.config)
        hub = self.config["topology"] == "hub"

        def report(revision, digest):
            if hub:
                handshakes = self.read_handshakes() if digest else None
                control_plane.report(revision, digest, handshakes=handshakes, wake=self.woken() is not None)
            else:
                control_plane.report(revision, digest, hub_ping=self.hub_ping() if digest else None)

        # systemd drops a wake that comes while the agent runs, so the agent runs again.
        for _ in range(3):
            woken = self.woken()
            result = self.converge(state, control_plane.get_configuration, report)
            if self.woken() == woken:
                break
        return result

    def woken(self) -> int | None:
        wake = self.config.get("wake")
        try:
            return Path(wake).stat().st_mtime_ns if wake else None
        except OSError:
            return None

    def read_handshakes(self) -> dict[str, int] | None:
        """None when `wg` cannot answer, so a broken read never stops the report."""
        try:
            return self.wireguard.handshakes()
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def hub_ping(self) -> dict | None:
        """One ping to the hub through the tunnel, the path engineers use. None when the probe cannot
        run, so a broken probe never stops the report."""
        if not self.hub_address:
            return None
        try:
            return self.ping(self.hub_address)
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def converge(self, state: Path, fetch, report) -> dict:
        """Fetch, validate, apply and report current membership. Runs are serialized per host.
        `report(revision, digest)` gets None as the digest when applying failed."""
        self.stage = "state"
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (state / "lock").open("a") as lock:
            self.stage = "lock"
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("Another update is running") from None
            self.stage = "fetch"
            snapshot = fetch()
            self.stage = "validation"
            self.validate(snapshot)
            if snapshot["topology"] == "spoke" and snapshot["peers"]:
                self.hub_address = snapshot["peers"][0]["address"]
            digest = WireGuard.digest(snapshot)
            self.stage = "state"
            self.accept_revision(state / "revision.json", snapshot["revision"], digest)
            self.stage = "apply"
            try:
                self.apply(snapshot)
            except Exception:
                report(snapshot["revision"], None)
                raise
            self.stage = "report"
            report(snapshot["revision"], digest)
            return {"revision": snapshot["revision"], "applied": True}

    def validate(self, snapshot: dict):
        """Reject the whole snapshot before any peer changes."""
        if set(snapshot) != SNAPSHOT_FIELDS:
            raise ValueError("Unexpected configuration fields")
        if type(snapshot["version"]) is not int or snapshot["version"] != 3:
            raise ValueError("Unsupported configuration version")
        if type(snapshot["revision"]) is not int or snapshot["revision"] < 1:
            raise ValueError("Invalid revision")
        for field in ("topology", "name", "subnet", "address", "public_key"):
            if snapshot[field] != self.config[field]:
                raise ValueError("Host identity or network changed; reprovision the host")
        if snapshot["topology"] not in ("hub", "spoke"):
            raise ValueError("Unknown topology")
        peers = snapshot["peers"]
        if not isinstance(peers, list) or len(peers) > MAX_PEERS:
            raise ValueError("Invalid peer list")
        if snapshot["topology"] == "spoke" and len(peers) > 1:
            raise ValueError("A spoke may connect only to the pinned hub")

        keys, addresses = {self.public_key}, {self.address}
        for peer in peers:
            if set(peer) != PEER_FIELDS:
                raise ValueError("Unexpected peer fields")
            key = WireGuard.validate_public_key(peer["public_key"])
            address = WireGuard.parse_address(peer["address"], self.subnet)
            if key in keys or address in addresses:
                raise ValueError("Duplicate key or address")
            keys.add(key)
            addresses.add(address)
            if snapshot["topology"] == "hub":
                if peer["allowed_ips"] != f"{address}/32" or peer["endpoint"] is not None:
                    raise ValueError("Hub peers require individual addresses and learned endpoints")
            else:
                if key != self.config.get("hub_public_key") or peer["allowed_ips"] != str(self.subnet):
                    raise ValueError("Only the pinned hub may route the subnet")
                WireGuard.parse_endpoint(peer["endpoint"])
        self.validate_access(snapshot)

    def validate_access(self, snapshot: dict):
        """The hub always gets rules and spokes none; every address and port list must be well formed."""
        access = snapshot["access"]
        if snapshot["topology"] == "spoke":
            if access is not None:
                raise ValueError("Invalid access rules")
            return
        if (
            not isinstance(access, dict)
            or set(access) != ACCESS_FIELDS
            or type(access["restricted"]) is not bool
            or not isinstance(access["services"], list)
            or not isinstance(access["rules"], list)
            or (access["rules"] and not access["restricted"])
        ):
            raise ValueError("Invalid access rules")
        for address in access["services"]:
            WireGuard.parse_address(address, self.subnet)
        for rule in access["rules"]:
            if not isinstance(rule, dict) or set(rule) != RULE_FIELDS:
                raise ValueError("Invalid access rules")
            WireGuard.parse_address(rule["source"], self.subnet)
            WireGuard.parse_address(rule["destination"], self.subnet)
            if WireGuard.parse_ports(rule["ports"]) != rule["ports"]:
                raise ValueError("Invalid access rules")

    @staticmethod
    def accept_revision(path: Path, revision: int, digest: str):
        """Persist the revision before changing peers, so a partial apply cannot accept an older snapshot."""
        if path.exists():
            previous = json.loads(path.read_text())
            if revision < previous["revision"] or (
                revision == previous["revision"] and digest != previous["digest"]
            ):
                raise ValueError("Stale or conflicting configuration")
            if revision == previous["revision"]:
                return
        descriptor, temporary = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(descriptor, "w") as file:
                json.dump({"revision": revision, "digest": digest}, file)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def apply(self, snapshot: dict):
        """Remove unwanted peers first, then set changed ones. The private key is never touched."""
        if self.wireguard.show("public-key") != self.public_key:
            raise ValueError("Interface public key does not match host identity")
        live = self.wireguard.peers()
        wanted = {peer["public_key"] for peer in snapshot["peers"]}
        changes = [(key, "remove") for key in sorted(set(live) - wanted)]
        for peer in snapshot["peers"]:
            key, endpoint = peer["public_key"], peer["endpoint"]
            current = live.get(key)
            # Hub peers have learned endpoints, so only a pinned endpoint is compared.
            if current and current == (
                peer["allowed_ips"],
                endpoint or current[1],
                "25" if endpoint else "off",
            ):
                continue
            arguments = [
                "allowed-ips",
                peer["allowed_ips"],
                "persistent-keepalive",
                "25" if endpoint else "0",
            ]
            if endpoint:
                arguments += ["endpoint", endpoint]
            changes.append((key, *arguments))
        self.wireguard.set_peers(changes)
        if snapshot["topology"] == "hub":
            self.apply_access(snapshot["access"])

    def apply_access(self, access: dict):
        """Replace the hub's member-to-member rules in one nft transaction. Servers reach each other,
        devices reach servers (only granted ones when restricted), and nothing opens a device.
        When restricted, each grant also has a rule for the server's replies, so removing the grant
        cuts its open connections in both directions."""
        link = f'iifname "{self.wireguard.interface}" oifname "{self.wireguard.interface}"'
        rules = []
        if access["services"]:
            services = f"{{ {', '.join(access['services'])} }}"
            rules.append(f"{link} ip saddr {services} ip daddr {services} accept")
            if not access["restricted"]:
                rules.append(f"{link} ip saddr {services} ct state established,related accept")
                rules.append(f"{link} ip daddr {services} accept")
        for rule in access["rules"]:
            match = f"{link} ip saddr {rule['source']} ip daddr {rule['destination']}"
            reply = f"{link} ip saddr {rule['destination']} ip daddr {rule['source']} ct state"
            if rule["ports"]:
                ports = rule["ports"].replace(",", ", ")
                rules += [
                    f"{match} tcp dport {{ {ports} }} accept",
                    f"{match} udp dport {{ {ports} }} accept",
                    f"{match} icmp type echo-request accept",
                    f"{reply} established tcp sport {{ {ports} }} accept",
                    f"{reply} established udp sport {{ {ports} }} accept",
                    f"{reply} established icmp type echo-reply accept",
                    # ICMP errors, such as port unreachable, for the device's granted flows.
                    f"{reply} related ip protocol icmp accept",
                ]
            else:
                rules += [f"{match} accept", f"{reply} established,related accept"]
        rules.append(f"{link} counter drop")
        body = "".join(f"\t\t{rule}\n" for rule in rules)
        self.wireguard.execute(
            NFT,
            "-f",
            "-",
            input=f"table {ACCESS_TABLE}\ndelete table {ACCESS_TABLE}\n"
            f"table {ACCESS_TABLE} {{\n\tchain forward {{\n"
            f"\t\ttype filter hook forward priority 10; policy accept;\n{body}\t}}\n}}\n",
        )

    def ping(self, address: str) -> dict:
        command = ("ping", "-n", "-c", "1", "-W", "1", "-I", self.wireguard.interface, "--", address)
        result = self.wireguard.execute(*command, timeout=3, check=False)
        # Exit 1 is a measured "no reply"; exit 2 means the probe itself failed.
        if result.returncode not in (0, 1):
            raise ValueError("Probe could not execute")
        match = re.search(r"time[=<]([0-9.]+) ms", result.stdout)
        if result.returncode == 0 and match is None:
            raise ValueError("Missing probe latency")
        return {"reachable": result.returncode == 0, "rtt_ms": float(match[1]) if match else None}


class Installer:
    """Enrollment and upgrade of a host. Keys are made on the host; only the public key is sent."""

    def __init__(self, interface: str = "cor0"):
        self.wireguard = WireGuard(interface)
        self.stage = "preflight"

    def enroll(
        self,
        url: str,
        name: str,
        token: str,
        ca_file: str | None = None,
        wake: str | None = None,
        site: str | None = None,
    ) -> dict:
        """With `wake`, as the network's hub: it listens on HUB_PORT, the app wakes its agent, and the
        agent calls the bench on this machine by `site`."""
        interface = self.wireguard.interface
        tunnel, config = WIREGUARD_DIR / f"{interface}.conf", CONFIG_DIR / "host.json"
        if tunnel.exists() or config.exists():
            raise ValueError("This host is already enrolled")
        if wake is not None:
            self.get_bench(self.validate_wake(wake), site)
        self.install_tools(hub=wake is not None)
        control_plane = ControlPlane(
            {"url": url, "name": name, "token": token, "ca_file": ca_file, "site": site}
        )
        self.stage = "keys"
        private_key = self.wireguard.execute(WG, "genkey").stdout.strip()
        public_key = self.wireguard.execute(WG, "pubkey", input=private_key + "\n").stdout.strip()
        self.stage = "enroll"
        addresses = self.public_addresses() if wake else None
        result = control_plane.enroll(public_key, hub=wake is not None, addresses=addresses)
        subnet = WireGuard.parse_subnet(result["subnet"])
        address = WireGuard.parse_address(result["address"], subnet)
        self.stage = "files"
        CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        listen = f"ListenPort = {HUB_PORT}\n" if wake else ""
        self.write(
            tunnel,
            f"[Interface]\nPrivateKey = {private_key}\nAddress = {address}/{subnet.prefixlen}\n{listen}",
            0o600,
        )
        host = {
            "name": name,
            "subnet": str(subnet),
            "address": str(address),
            "public_key": public_key,
            "interface": interface,
            "topology": "hub" if wake else "spoke",
            "url": url,
            "token": result["token"],
        }
        if wake:
            host["wake"] = wake
        if site:
            host["site"] = site
        if not wake:
            host["hub_public_key"] = WireGuard.validate_public_key(result["hub_public_key"])
        if ca_file:
            host["ca_file"] = ca_file
        self.write(config, json.dumps(host, indent=2) + "\n", 0o600)
        self.write(AGENT_DIR / "host.py", Path(__file__).read_text(), 0o644)
        if wake:
            self.install_hub_system(interface, subnet)
        self.stage = "start"
        self.wireguard.execute(SYSTEMCTL, "enable", "--now", f"wg-quick@{interface}", timeout=60)
        self.install_units(host)
        if wake:
            self.install_entrance(host)
        return {"name": name, "address": str(address), "enrolled": True}

    def install_tools(self, hub: bool):
        """Install missing WireGuard and nftables with apt. nginx comes with the hub's bench."""
        self.stage = "tools"
        if hub and not Path(NGINX).exists():
            raise MissingRequirement(
                "The hub serves the VPN Desk entrance with nginx; run this on the bench's machine"
            )
        packages = {WG: "wireguard-tools", **({NFT: "nftables"} if hub else {})}
        missing = [package for tool, package in packages.items() if not Path(tool).exists()]
        if not missing:
            return
        if not Path(APT_GET).exists():
            raise MissingRequirement(f"Install {' and '.join(missing)}, then run this again")
        apt = ("/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", APT_GET)
        self.wireguard.execute(*apt, "update", "-q", timeout=300)
        self.wireguard.execute(*apt, "install", "-y", "-q", *missing, timeout=600)

    def install_hub_system(self, interface: str, subnet: ipaddress.IPv4Network):
        """Forwarding, and the firewall, which loads before the tunnel so it never runs open."""
        self.stage = "system"
        settings = SYSCTL_DIR / "90-corridor.conf"
        self.write(settings, HUB_SYSCTL, 0o644)
        self.wireguard.execute(SYSCTL, "-p", str(settings), timeout=30)
        self.write(CONFIG_DIR / "hub.nft", HUB_FIREWALL.substitute(interface=interface, subnet=subnet), 0o600)
        unit = HUB_FIREWALL_UNIT.substitute(interface=interface)
        self.write(UNIT_DIR / "corridor-firewall.service", unit, 0o644)
        self.wireguard.execute(SYSTEMCTL, "daemon-reload", timeout=60)
        self.wireguard.execute(SYSTEMCTL, "enable", "--now", "corridor-firewall.service", timeout=60)

    def install_entrance(self, config: dict):
        """Serve Desk at the hub's VPN address, from values this host checks itself: the app never sends
        nginx text to root. If nginx rejects the file, the previous one stays."""
        self.stage = "entrance"
        bench = self.get_bench(self.validate_wake(config["wake"]), config["site"])
        ports = json.loads((bench / "sites" / "common_site_config.json").read_text())
        text = HUB_ENTRANCE.substitute(
            bench=bench,
            site=config["site"],
            address=ipaddress.IPv4Address(config["address"]),
            web_port=self.parse_port(urlsplit(config["url"]).port),
            realtime_port=self.parse_port(ports.get("socketio_port", 9000)),
        )
        previous = ENTRANCE.read_text() if ENTRANCE.exists() else None
        self.write(ENTRANCE, text, 0o644)
        if self.wireguard.execute(NGINX, "-t", check=False, timeout=30).returncode:
            if previous is None:
                ENTRANCE.unlink()
            else:
                self.write(ENTRANCE, previous, 0o644)
            raise ValueError("nginx rejected the VPN Desk entrance")
        self.wireguard.execute(SYSTEMCTL, "reload", "nginx", timeout=60)

    def public_addresses(self) -> list[str]:
        """The public source addresses of this host's default routes, offered as the hub endpoint.
        A manager confirms one: behind NAT or a floating address only they know the right one."""
        found = []
        for target in ("192.0.2.1", "2001:db8::1"):
            result = self.wireguard.execute(IP, "-j", "route", "get", target, check=False, timeout=5)
            try:
                address = ipaddress.ip_address(json.loads(result.stdout)[0]["prefsrc"])
            except (ValueError, KeyError, IndexError, TypeError):
                continue
            if address.is_global:
                found.append(str(address))
        return found

    def install_units(self, config: dict):
        """Write this agent's units for the host and (re)start them. Upgrade runs it from the new agent,
        so a changed unit reaches enrolled hosts."""
        self.stage = "units"
        units = {"corridor-update.service": UPDATE_SERVICE, "corridor-update.timer": UPDATE_TIMER}
        if config.get("wake"):
            wake = self.validate_wake(config["wake"])
            # The bench's home holds the wake file, which the agent reads to see a change made during a run.
            units["corridor-update.service"] = UPDATE_SERVICE.replace(
                "ProtectHome=true\n", f"ProtectHome=tmpfs\nBindReadOnlyPaths=-{wake.parent}\n"
            )
            units["corridor-update.path"] = WAKE_PATH.format(wake=wake)
        for unit, text in units.items():
            self.write(UNIT_DIR / unit, text, 0o644)
        self.wireguard.execute(SYSTEMCTL, "daemon-reload", timeout=60)
        for unit in units:
            if not unit.endswith(".service"):
                self.wireguard.execute(SYSTEMCTL, "enable", unit, timeout=60)
                self.wireguard.execute(SYSTEMCTL, "restart", unit, timeout=60)

    def upgrade(self, config: dict, config_path: Path) -> dict:
        self.stage = "fetch"
        raw = ControlPlane(config).fetch_agent()
        self.stage = "install"
        target = AGENT_DIR / "host.py"
        before = hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None
        self.write(target, raw.decode(), 0o644)
        self.stage = "units"
        self.wireguard.execute(PYTHON, str(target), "units", "--config", str(config_path), timeout=120)
        after = hashlib.sha256(raw).hexdigest()
        return {"agent": after, "changed": before != after}

    @staticmethod
    def validate_wake(value) -> Path:
        """It goes into a unit file, so only a plain absolute path."""
        if (
            not isinstance(value, str)
            or not re.fullmatch(r"/[A-Za-z0-9._/-]+", value)
            or "/../" in value + "/"
        ):
            raise ValueError("Invalid wake file")
        return Path(value)

    @staticmethod
    def get_bench(wake: Path, site) -> Path:
        """The app writes the hub's wake file at <bench>/sites/<site>/corridor/wake."""
        if not (isinstance(site, str) and re.fullmatch(SITE_NAME, site)) or len(wake.parents) < 5:
            raise ValueError("Invalid site")
        bench = wake.parents[3]
        if wake.parent != bench / "sites" / site / "corridor":
            raise ValueError("The wake file is not in the site's folder")
        return bench

    @staticmethod
    def parse_port(value) -> int:
        if type(value) is not int or not 0 < value < 65536:
            raise ValueError("Invalid port")
        return value

    @staticmethod
    def write(path: Path, text: str, mode: int):
        """Replace a file atomically, root-owned with `mode` from the start."""
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=path.parent)
        try:
            os.fchmod(descriptor, mode)
            with os.fdopen(descriptor, "w") as file:
                file.write(text)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(description="Corridor host agent")
    commands = parser.add_subparsers(dest="command", required=True)
    update = commands.add_parser("update", help="apply current membership")
    update.add_argument("--state", type=Path, required=True)
    upgrade = commands.add_parser("upgrade", help="install this app's current agent and its units")
    units = commands.add_parser("units", help="install this agent's units, and on the hub its entrance")
    for command in (update, upgrade, units):
        command.add_argument("--config", type=Path, required=True)
    enroll = commands.add_parser("enroll", help="join the network")
    enroll.add_argument("--url", required=True)
    enroll.add_argument("--server", required=True)
    enroll.add_argument("--ca-file")
    enroll.add_argument("--hub-wake", help="enroll as the hub; the app writes this file after each change")
    enroll.add_argument("--site", help="the site's name, when --url is this host's loopback")
    args = parser.parse_args()

    worker = None
    try:
        if os.geteuid() != 0:
            raise ValueError("Expected root")
        if args.command == "enroll":
            worker = Installer()
            worker.stage = "token"
            token = sys.stdin.readline().strip()
            if not token:
                raise ValueError("Pipe the enrollment token on stdin")
            result = worker.enroll(args.url, args.server, token, args.ca_file, args.hub_wake, args.site)
        else:
            metadata = args.config.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o077:
                raise ValueError("Expected a root-only configuration")
            config = json.loads(args.config.read_text())
            if args.command == "upgrade":
                worker = Installer(config["interface"])
                result = worker.upgrade(config, args.config)
            elif args.command == "units":
                worker = Installer(config["interface"])
                worker.install_units(config)
                if config.get("wake"):
                    worker.install_entrance(config)
                result = {"units": True}
            else:
                worker = Host(config)
                result = worker.update(args.state)
        print(json.dumps(result))
    except Exception as error:  # noqa: BLE001 - never expose credentials from command or HTTP errors
        stage = worker.stage if worker is not None else "configuration"
        failure = {"ok": False, "error": f"{args.command} failed", "stage": stage}
        if isinstance(error, MissingRequirement):
            failure["detail"] = str(error)
        print(json.dumps(failure))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
