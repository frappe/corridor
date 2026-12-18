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
from datetime import datetime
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
HUB_FIELDS = {"desk_hostname", "https_entrance", "egress"}
PEER_FIELDS = {"public_key", "address", "endpoint", "allowed_ips"}
ACCESS_FIELDS = {"restricted", "services", "rules"}
RULE_FIELDS = {"source", "destination", "ports"}
ACCESS_TABLE = "inet corridor_access"
WG, NFT, SYSTEMCTL, PYTHON = "/usr/bin/wg", "/usr/sbin/nft", "/usr/bin/systemctl", "/usr/bin/python3"
IP, SYSCTL, NGINX, APT_GET = "/usr/sbin/ip", "/usr/sbin/sysctl", "/usr/sbin/nginx", "/usr/bin/apt-get"
OPENSSL, PING = "/usr/bin/openssl", "/usr/bin/ping"
HUB_PORT = 51820
# The rule must come before the main table's, at 32766.
ROUTE_TABLE, ROUTE_PRIORITY = "51820", "32700"
MAX_PEERS = 10000
# Each access rule is up to 7 nft rules in one chain. Loading the chain slows with its square, and every
# forwarded packet walks it: 1,000 rules took about 2.5 s to load and added about 2 ms per round trip.
MAX_ACCESS_RULES = 1000
# Peers per `wg set` call, so a full hub fits in a few calls well under the kernel's argument limit.
PEERS_PER_SET = 200
WIREGUARD_DIR = Path("/etc/wireguard")
CONFIG_DIR = Path("/etc/corridor")
AGENT_DIR = Path("/opt/corridor")
UNIT_DIR = Path("/etc/systemd/system")
SYSCTL_DIR = Path("/etc/sysctl.d")
STATE_DIR = Path("/var/lib/corridor")
ENTRANCE = Path("/etc/nginx/conf.d/corridor-desk.conf")
CA_DAYS, CERTIFICATE_DAYS, RENEW_DAYS = 3650, 90, 30
# A minimal config, so openssl adds no default extensions such as CA:TRUE to the entrance certificate.
OPENSSL_CONFIG = "[req]\ndistinguished_name = dn\n[dn]\n"
ENTRANCE_FIELDS = ("https", "name", "expires", "ca_certificate", "ca_fingerprint", "error")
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
WAKE_PATH = """[Unit]
Description=Apply Corridor membership as soon as it changes

[Path]
PathChanged={wake}
Unit=corridor-update.service

[Install]
WantedBy=paths.target
"""
# The update unit cannot write /etc or reload nginx, so it records the wanted entrance in desk.json for this one.
# `nginx -t` opens every log in nginx's config, such as a bench's under /home, so those stay writable.
ENTRANCE_SERVICE = """[Unit]
Description=Serve the Corridor VPN Desk entrance
StartLimitIntervalSec=0
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/corridor/host.py entrance --config /etc/corridor/host.json --state /var/lib/corridor
ExecStartPost=/usr/bin/systemctl start --no-block corridor-update.service
UMask=0022
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/etc/nginx/conf.d /var/lib/corridor -/run/nginx.pid -/var/log/nginx -/var/lib/nginx -/home
PrivateTmp=true
TimeoutStartSec=120
"""
ENTRANCE_PATH = """[Unit]
Description=Serve the Corridor VPN Desk entrance when its settings change

[Path]
PathChanged=/var/lib/corridor/desk.json
Unit=corridor-entrance.service

[Install]
WantedBy=paths.target
"""
ENTRANCE_TIMER = """[Unit]
Description=Renew the Corridor VPN Desk certificate

[Timer]
OnBootSec=2min
OnUnitInactiveSec=1h
Unit=corridor-entrance.service

[Install]
WantedBy=timers.target
"""
# The hub routes between members and sends no redirects. nginx may bind the entrance's VPN address
# before the tunnel is up at boot.
HUB_SYSCTL = (
    "net.ipv4.ip_forward=1\nnet.ipv4.conf.all.send_redirects=0\nnet.ipv4.conf.default.send_redirects=0\n"
    "net.ipv4.ip_nonlocal_bind=1\n"
)
# Loading it again resets both tables; the access table stays closed until the agent's first run.
HUB_FIREWALL = Template("""table inet corridor
delete table inet corridor
table inet corridor {
    set routed {
        type ipv4_addr
    }

    set egress {
        type ipv4_addr
    }

    chain input {
        type filter hook input priority 0; policy accept;
        iifname "$interface" ct state established,related accept
        iifname "$interface" icmp type echo-request accept
        iifname "$interface" tcp dport { 80, 443 } accept
        iifname "$interface" counter drop
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "$interface" oifname "$interface" ip saddr $subnet ip daddr $subnet accept
        iifname "$interface" oifname "$interface" ip saddr $subnet ip daddr @routed accept
        iifname "$interface" oifname "$interface" ip saddr @routed ip daddr $subnet accept
        iifname "$interface" ip saddr $subnet ip daddr @egress accept
        oifname "$interface" ip saddr @egress ip daddr $subnet ct state established,related accept
        iifname "$interface" counter drop
        oifname "$interface" counter drop
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname != "$interface" ip saddr $subnet ip daddr @egress masquerade
    }
}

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
RequiredBy=wg-quick@$interface.service
""")
# Pilot's realtime server listens on the bench's socket, or on its port; Pilot's own upstream lists both.
HUB_ENTRANCE = Template("""upstream corridor-realtime {
    server unix:$bench/config/socketio.sock max_fails=0;
    server 127.0.0.1:$realtime_port backup;
}

server {
$front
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
        proxy_set_header Origin $$scheme://$$http_host;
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
        proxy_set_header X-Forwarded-Proto $$scheme;
    }
}
""")
HTTP_FRONT = Template("""    listen $address:80;
    server_name _;""")
# HTTP redirects to HTTPS. No HSTS, so a device without the hub's CA can still be sent back to HTTP.
# Ubuntu 24.04's nginx 1.24 takes http2 only on the listen line.
HTTPS_FRONT = Template("""    listen $address:80;
    server_name _;
    return 302 https://$host$$request_uri;
}

server {
    listen $address:443 ssl http2;
    server_name _;
    ssl_certificate $certificate;
    ssl_certificate_key $key;""")
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class MissingRequirement(ValueError):
    """Something the host must provide. Its message holds no secrets, so the CLI prints it."""


class WireGuard:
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

    def get_peers(self) -> dict[str, tuple[str, str | None, str]]:
        fields = [
            dict(line.split("\t", 1) for line in self.show(field).splitlines())
            for field in ("allowed-ips", "endpoints", "persistent-keepalive")
        ]
        return {
            key: (allowed, None if fields[1][key] == "(none)" else fields[1][key], fields[2][key])
            for key, allowed in fields[0].items()
        }

    def get_handshakes(self) -> dict[str, int]:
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
    def parse_routed_address(value) -> ipaddress.IPv4Address:
        if not isinstance(value, str):
            raise TypeError("Expected an IPv4 address")
        address = ipaddress.IPv4Address(value)
        # A private address would also match the device's own network.
        if not address.is_global or address.is_multicast:
            raise ValueError(f"Use a public IPv4 address instead of {address}")
        return address

    @staticmethod
    def parse_hostname(value) -> str:
        """A DNS name of two labels or more. The last label has a letter, so an IP address fails."""
        if not isinstance(value, str):
            raise TypeError("Expected a hostname")
        name = value.strip().lower().rstrip(".")
        labels = name.split(".")
        if (
            len(name) > 253
            or len(labels) < 2
            or not re.search("[a-z]", labels[-1])
            or not all(re.fullmatch("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
        ):
            raise ValueError("Enter a hostname such as desk.example.com")
        return name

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
        """`""` for all ports, else merged ports and ranges such as `22,443,8000-8005`. Only an empty
        value means all ports: a stray comma or an open range is an error."""
        if not isinstance(value, str):
            raise TypeError("Expected ports")
        if not value.strip():
            return ""
        ranges = []
        for part in (entry.strip() for entry in value.split(",")):
            if not part:
                raise ValueError("Ports have an empty entry between commas")
            low, separator, high = part.partition("-")
            if not low.isdecimal() or (separator and not high.isdecimal()):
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
    def get_agent_digest() -> str:
        """SHA-256 of this file. The app compares it with its own copy to find outdated agents."""
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    @staticmethod
    def get_digest(snapshot: dict) -> str:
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
        entrance: dict | None = None,
    ):
        args = {"revision": revision, "success": digest is not None, "digest": digest, "hub_ping": hub_ping}
        if handshakes is not None:
            args["handshakes"] = handshakes
        if wake is not None:
            args["wake"] = wake
        if entrance is not None:
            args["entrance"] = entrance
        self._call("report", {**args, "agent": WireGuard.get_agent_digest()})

    def enroll(self, public_key: str, hub: bool, addresses: list[str] | None = None) -> dict:
        args = {"public_key": public_key, "hub": hub}
        if addresses is not None:
            args["addresses"] = addresses
        return self._call("enroll", args)

    def fetch_agent(self) -> bytes:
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
            raise MissingRequirement(
                "The app's response is over 4 MiB. Check routed addresses, members and grants."
            )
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
                handshakes = self.get_latest_handshakes() if digest else None
                control_plane.report(
                    revision,
                    digest,
                    handshakes=handshakes,
                    wake=self.get_wake_time_nanoseconds() is not None,
                    entrance=Entrance.get_served(state),
                )
            else:
                control_plane.report(revision, digest, hub_ping=self.get_hub_ping() if digest else None)

        # systemd drops a wake that comes while the agent runs, so the agent runs again.
        for _ in range(3):
            woken = self.get_wake_time_nanoseconds()
            result = self.converge(state, control_plane.get_configuration, report)
            if self.get_wake_time_nanoseconds() == woken:
                break
        return result

    @staticmethod
    def request_entrance(path: Path, name: str | None, https: bool):
        text = json.dumps({"name": name, "https": https}) + "\n"
        if not path.exists() or path.read_bytes() != text.encode():
            Installer.write(path, text, 0o600)

    def get_wake_time_nanoseconds(self) -> int | None:
        wake = self.config.get("wake")
        try:
            return Path(wake).stat().st_mtime_ns if wake else None
        except OSError:
            return None

    def get_latest_handshakes(self) -> dict[str, int] | None:
        """None when `wg` cannot answer, so a broken read never stops the report."""
        try:
            return self.wireguard.get_handshakes()
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def get_hub_ping(self) -> dict | None:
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
            digest = WireGuard.get_digest(snapshot)
            self.stage = "state"
            self.accept_revision(state / "revision.json", snapshot["revision"], digest)
            if snapshot["topology"] == "hub":
                self.request_entrance(
                    state / "desk.json", snapshot.get("desk_hostname"), bool(snapshot.get("https_entrance"))
                )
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
        if not SNAPSHOT_FIELDS <= set(snapshot) <= SNAPSHOT_FIELDS | HUB_FIELDS:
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
        if HUB_FIELDS & set(snapshot) and snapshot["topology"] != "hub":
            raise ValueError("Only the hub serves Desk")
        if "desk_hostname" in snapshot:
            WireGuard.parse_hostname(snapshot["desk_hostname"])
        if "https_entrance" in snapshot and snapshot["https_entrance"] is not True:
            raise ValueError("Invalid HTTPS entrance setting")
        routed = self.validate_peers(snapshot)
        self.validate_access(snapshot)
        self.validate_egress(snapshot, routed)

    def validate_peers(self, snapshot: dict):
        peers = snapshot["peers"]
        if not isinstance(peers, list) or len(peers) > MAX_PEERS:
            raise ValueError("Invalid peer list")
        if snapshot["topology"] == "spoke" and len(peers) > 1:
            raise ValueError("A spoke may connect only to the pinned hub")
        keys, addresses, routed = {self.public_key}, {self.address}, set()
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
                own, *extra = (
                    peer["allowed_ips"].split(",") if isinstance(peer["allowed_ips"], str) else [None]
                )
                if own != f"{address}/32" or peer["endpoint"] is not None:
                    raise ValueError("Hub peers require individual addresses and learned endpoints")
                for entry in extra:
                    host, _, prefix = entry.partition("/")
                    target = WireGuard.parse_routed_address(host)
                    if prefix != "32" or str(target) != host or target in routed:
                        raise ValueError("Invalid routed address")
                    routed.add(target)
            else:
                if key != self.config.get("hub_public_key") or peer["allowed_ips"] != str(self.subnet):
                    raise ValueError("Only the pinned hub may route the subnet")
                WireGuard.parse_endpoint(peer["endpoint"])
        return routed

    @staticmethod
    def validate_egress(snapshot: dict, routed: set):
        """The hub's own routed addresses, which it sends out of its public address."""
        if "egress" not in snapshot:
            return
        egress = snapshot["egress"]
        if not isinstance(egress, list) or not egress or len(egress) > MAX_PEERS:
            raise ValueError("Invalid egress addresses")
        parsed = [WireGuard.parse_routed_address(address) for address in egress]
        if [str(address) for address in parsed] != egress or len(set(parsed)) != len(parsed):
            raise ValueError("Invalid egress addresses")
        if set(parsed) & routed:
            raise ValueError("An egress address is also routed to a server")

    def validate_access(self, snapshot: dict):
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
            or len(access["rules"]) > MAX_ACCESS_RULES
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
        if self.wireguard.show("public-key") != self.public_key:
            raise ValueError("Interface public key does not match host identity")
        live = self.wireguard.get_peers()
        wanted = {peer["public_key"] for peer in snapshot["peers"]}
        changes = [(key, "remove") for key in sorted(set(live) - wanted)]
        for peer in snapshot["peers"]:
            key, endpoint = peer["public_key"], peer["endpoint"]
            current = live.get(key)
            # Hub peers have learned endpoints, so only a pinned endpoint is compared. wg lists allowed
            # IPs in its own order.
            if current and (set(current[0].split()), *current[1:]) == (
                set(peer["allowed_ips"].split(",")),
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
            routed = {
                peer["address"]: [entry.removesuffix("/32") for entry in peer["allowed_ips"].split(",")[1:]]
                for peer in snapshot["peers"]
            }
            addresses = [address for targets in routed.values() for address in targets]
            self.apply_routes(addresses)
            self.apply_access(snapshot["access"], routed, addresses, snapshot.get("egress", []))

    def apply_routes(self, routed: list[str]):
        """Only packets from the tunnel use this table, so the hub's own traffic, WireGuard's included,
        keeps its usual routes."""
        interface, ip = self.wireguard.interface, (IP, "-4")
        rule = ("iif", interface, "lookup", ROUTE_TABLE)
        expected = [f"{ROUTE_PRIORITY}:", "from", "all", *rule]
        if expected not in map(str.split, self.wireguard.execute(*ip, "rule", "show").stdout.splitlines()):
            self.wireguard.execute(*ip, "rule", "add", *rule, "priority", ROUTE_PRIORITY)
        # Until its first route, the table does not exist and listing it fails.
        shown = self.wireguard.execute(*ip, "route", "show", "table", ROUTE_TABLE, check=False)
        if shown.returncode and "does not exist" not in shown.stderr:
            raise ValueError("Could not list routed addresses")
        live = {parts[0]: parts[1:3] for parts in map(str.split, shown.stdout.splitlines()) if parts}
        for address in sorted(live.keys() - set(routed)):
            self.wireguard.execute(*ip, "route", "del", address, "table", ROUTE_TABLE)
        for address in sorted(set(routed)):
            if live.get(address) != ["dev", interface]:
                self.wireguard.execute(
                    *ip, "route", "replace", address, "dev", interface, "table", ROUTE_TABLE
                )

    def apply_access(
        self, access: dict, routed: dict[str, list[str]], addresses: list[str], egress: list[str]
    ):
        """Replace the hub's member-to-member rules in one nft transaction. Servers reach each other,
        devices reach servers and their routed addresses (only granted ones when restricted), and nothing
        opens a device. When restricted, each grant also has a rule for the server's replies, so removing
        the grant cuts its open connections in both directions."""
        link = f'iifname "{self.wireguard.interface}" oifname "{self.wireguard.interface}"'
        rules = []
        if access["services"]:
            services = f"{{ {', '.join(access['services'])} }}"
            rules.append(f"{link} ip saddr {services} ip daddr {services} accept")
            if not access["restricted"]:
                targets = [
                    target for service in access["services"] for target in (service, *routed.get(service, ()))
                ]
                targets = f"{{ {', '.join(targets)} }}"
                rules.append(f"{link} ip saddr {targets} ct state established,related accept")
                rules.append(f"{link} ip daddr {targets} accept")
        for rule in access["rules"]:
            extra = routed.get(rule["destination"])
            destination = (
                f"{{ {', '.join((rule['destination'], *extra))} }}" if extra else rule["destination"]
            )
            match = f"{link} ip saddr {rule['source']} ip daddr {destination}"
            reply = f"{link} ip saddr {destination} ip daddr {rule['source']} ct state"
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
        elements = f"add element inet corridor routed {{ {', '.join(addresses)} }}\n" if addresses else ""
        if egress:
            elements += f"add element inet corridor egress {{ {', '.join(egress)} }}\n"
        self.wireguard.execute(
            NFT,
            "-f",
            "-",
            input=f"flush set inet corridor routed\nflush set inet corridor egress\n{elements}"
            f"table {ACCESS_TABLE}\ndelete table {ACCESS_TABLE}\n"
            f"table {ACCESS_TABLE} {{\n\tchain forward {{\n"
            f"\t\ttype filter hook forward priority 10; policy accept;\n{body}\t}}\n}}\n",
        )

    def ping(self, address: str) -> dict:
        command = (PING, "-n", "-c", "1", "-W", "1", "-I", self.wireguard.interface, "--", address)
        result = self.wireguard.execute(*command, timeout=3, check=False)
        # Exit 1 is a measured "no reply"; exit 2 means the probe itself failed.
        if result.returncode not in (0, 1):
            raise ValueError("Probe could not execute")
        match = re.search(r"time[=<]([0-9.]+) ms", result.stdout)
        if result.returncode == 0 and match is None:
            raise ValueError("Missing probe latency")
        return {"reachable": result.returncode == 0, "rtt_ms": float(match[1]) if match else None}


class Installer:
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
        addresses = self.get_public_addresses() if wake else None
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
        self.stage = "tools"
        if hub and not Path(NGINX).exists():
            raise MissingRequirement(
                "The hub serves the VPN Desk entrance with nginx; run this on the bench's machine"
            )
        packages = {WG: "wireguard-tools", **({NFT: "nftables"} if hub else {PING: "iputils-ping"})}
        missing = [package for tool, package in packages.items() if not Path(tool).exists()]
        if not missing:
            return
        if not Path(APT_GET).exists():
            raise MissingRequirement(f"Install {' and '.join(missing)}, then run this again")
        apt = ("/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", APT_GET)
        self.wireguard.execute(*apt, "update", "-q", timeout=300)
        self.wireguard.execute(*apt, "install", "-y", "-q", *missing, timeout=600)

    def install_hub_system(self, interface: str, subnet: ipaddress.IPv4Network):
        """Forwarding, and the firewall, which loads before the tunnel so it never runs open. Upgrade runs
        it again: changed rules reload, which closes member access until the update agent's next run."""
        self.stage = "system"
        settings = SYSCTL_DIR / "90-corridor.conf"
        self.write(settings, HUB_SYSCTL, 0o644)
        self.wireguard.execute(SYSCTL, "-p", str(settings), timeout=30)
        rules, text = CONFIG_DIR / "hub.nft", HUB_FIREWALL.substitute(interface=interface, subnet=subnet)
        previous = rules.read_text() if rules.exists() else None
        self.write(rules, text, 0o600)
        unit = HUB_FIREWALL_UNIT.substitute(interface=interface)
        self.write(UNIT_DIR / "corridor-firewall.service", unit, 0o644)
        self.wireguard.execute(SYSTEMCTL, "daemon-reload", timeout=60)
        self.wireguard.execute(SYSTEMCTL, "enable", "--now", "corridor-firewall.service", timeout=60)
        # An upgrade cut short after writing the file leaves the old rules live, without the egress set.
        live = (NFT, "list", "set", "inet", "corridor", "egress")
        if previous is not None and (
            previous != text or self.wireguard.execute(*live, check=False).returncode
        ):
            self.wireguard.execute(SYSTEMCTL, "restart", "corridor-firewall.service", timeout=60)
            self.wireguard.execute(SYSTEMCTL, "start", "--no-block", "corridor-update.service", timeout=60)

    def install_entrance(self, config: dict, https_host: str | None = None, certificates: Path | None = None):
        """Serve Desk at the hub's VPN address over HTTP, or at `https_host` over HTTPS with the
        certificate in `certificates`. Values come from this host's own checks: the app never sends nginx
        text to root. If nginx rejects the file, the previous one stays."""
        self.stage = "entrance"
        bench = self.get_bench(self.validate_wake(config["wake"]), config["site"])
        ports = json.loads((bench / "sites" / "common_site_config.json").read_text())
        address = ipaddress.IPv4Address(config["address"])
        if https_host:
            front = HTTPS_FRONT.substitute(
                address=address,
                host=https_host,
                certificate=certificates / "desk.crt",
                key=certificates / "desk.key",
            )
        else:
            front = HTTP_FRONT.substitute(address=address)
        text = HUB_ENTRANCE.substitute(
            front=front,
            bench=bench,
            site=config["site"],
            web_port=self.parse_port(urlsplit(config["url"]).port),
            realtime_port=self.parse_port(ports.get("socketio_port", 9000)),
        )
        previous = ENTRANCE.read_text() if ENTRANCE.exists() else None
        self.write(ENTRANCE, text, 0o644)
        try:
            test = self.wireguard.execute(NGINX, "-t", check=False, timeout=30)
            if test.returncode:
                lines = [line for line in (test.stderr or "").splitlines() if "[emerg]" in line]
                raise ValueError(
                    f"nginx rejected the VPN Desk entrance: {lines[-1] if lines else 'see nginx -t'}"
                )
            self.wireguard.execute(SYSTEMCTL, "reload", "nginx", timeout=60)
        except (OSError, ValueError, subprocess.SubprocessError):
            # nginx still serves the previous file, so the next reload must not pick up this one.
            if previous is None:
                ENTRANCE.unlink()
            else:
                self.write(ENTRANCE, previous, 0o644)
            raise

    def get_public_addresses(self) -> list[str]:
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
            units["corridor-entrance.service"] = ENTRANCE_SERVICE
            units["corridor-entrance.path"] = ENTRANCE_PATH
            units["corridor-entrance.timer"] = ENTRANCE_TIMER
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


class Entrance:
    def __init__(self, config: dict, state: Path):
        self.config, self.state = config, state
        self.certificates = state / "ca"
        self.installer = Installer(config["interface"])
        self.stage = "entrance"

    def serve(self) -> dict:
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.state / "entrance.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            previous = self.get_served(self.state)
            try:
                wanted, recorded = self.get_settings()
            except MissingRequirement as damaged:
                self.record_error(previous, str(damaged))
                raise
            name = wanted["name"]
            # `name` tells the app which Desk Hostname this serves, so it never links to one still pending.
            served = {**dict.fromkeys(ENTRANCE_FIELDS), "https": False, "name": name}
            try:
                self.stage = "certificate"
                served.update(self.keep_certificates(name, recorded))
            except (OSError, subprocess.SubprocessError) as failed:
                error = f"Could not make the hub's certificate: {self.describe(failed)}"
                if previous and previous["https"] and wanted["https"]:  # its current pair still serves
                    self.record_error(previous, error)
                    raise
                served.update({**(previous or {}), "https": False, "name": name, "error": error})
            https = wanted["https"] and served["expires"] is not None
            try:
                self.stage = "entrance"
                host = name or self.config["address"]
                self.installer.install_entrance(self.config, host if https else None, self.certificates)
            except ValueError as rejected:
                self.record_error(previous or served, str(rejected))
                raise
            except (OSError, subprocess.SubprocessError) as failed:
                self.record_error(previous or served, f"Could not reload nginx: {self.describe(failed)}")
                raise
            served["https"] = https
            Installer.write(self.state / "entrance.json", json.dumps(served) + "\n", 0o600)
            return served

    def get_settings(self) -> tuple[dict, dict | None]:
        """What desk.json asks for, and what ca.json says the CA was made for. Once a CA exists, a damaged
        or missing record stops the run: a new CA would need every device to trust it again."""
        has_ca = any((self.certificates / file).exists() for file in ("ca.json", "ca.crt", "ca.key"))
        desk = self.state / "desk.json"
        try:
            wanted = self.read(desk)
            if wanted is None and not has_ca:  # before the update agent first writes it
                wanted = {"name": None, "https": False}
            if not (wanted and set(wanted) == {"name", "https"} and type(wanted["https"]) is bool):
                raise ValueError("Unexpected settings")
            self.validate_name(wanted["name"])
        except ValueError as damaged:
            raise MissingRequirement(
                f"{desk} is damaged. The update agent writes it again on its next run."
            ) from damaged
        record = self.certificates / "ca.json"
        try:
            recorded = self.read(record)
            if has_ca:
                files = ("ca.crt", "ca.key")
                if not (
                    recorded
                    and set(recorded) == {"name"}
                    and all((self.certificates / file).is_file() for file in files)
                ):
                    raise ValueError("Incomplete CA")
                self.validate_name(recorded["name"])
                ca, key = str(self.certificates / "ca.crt"), str(self.certificates / "ca.key")
                if (
                    self.openssl("x509", "-in", ca, "-noout", "-pubkey").stdout
                    != self.openssl("pkey", "-in", key, "-pubout").stdout
                ):
                    raise ValueError("The CA key does not match its certificate")
        except (OSError, ValueError, subprocess.SubprocessError) as damaged:
            raise MissingRequirement(
                f"{record} is damaged, or the CA beside it is incomplete. Restore {self.certificates} from a backup. "
                "To start over with a new CA instead, remove that folder: every device must then trust the new CA."
            ) from damaged
        return wanted, recorded

    @staticmethod
    def validate_name(name):
        if name is not None and (not isinstance(name, str) or WireGuard.parse_hostname(name) != name):
            raise ValueError("Invalid Desk Hostname")

    def record_error(self, served: dict | None, error: str):
        served = served or {**dict.fromkeys(ENTRANCE_FIELDS), "https": False}
        Installer.write(self.state / "entrance.json", json.dumps({**served, "error": error}) + "\n", 0o600)

    def keep_certificates(self, name: str | None, recorded: dict | None) -> dict:
        """Make the CA once per Desk Hostname, since its name constraint names it."""
        self.certificates.mkdir(mode=0o700, exist_ok=True)
        ca, certificate = self.certificates / "ca.crt", self.certificates / "desk.crt"
        config = self.certificates / "openssl.cnf"
        config.write_text(OPENSSL_CONFIG)
        changed = recorded != {"name": name} or not ca.exists()
        if changed:
            self.make_ca(config, name)
        renew = str(RENEW_DAYS * 86400)
        if (
            changed
            or not certificate.exists()
            or self.openssl(
                "x509", "-noout", "-checkend", renew, "-in", str(certificate), check=False
            ).returncode
        ):
            self.make_certificate(config, name)
        if changed:
            Installer.write(self.certificates / "ca.json", json.dumps({"name": name}) + "\n", 0o600)
        expires = self.openssl("x509", "-noout", "-enddate", "-in", str(certificate)).stdout
        end = datetime.strptime(expires.split("=", 1)[1].strip(), "%b %d %H:%M:%S %Y %Z")
        pem = ca.read_text()
        der = base64.b64decode("".join(pem.strip().splitlines()[1:-1]))
        return {
            "expires": end.date().isoformat(),
            "ca_certificate": pem,
            "ca_fingerprint": hashlib.sha256(der).hexdigest(),
        }

    def make_ca(self, config: Path, name: str | None):
        """A name constraint limits the CA to the VPN subnet and Desk Hostname. Without a DNS subtree a
        device would trust it for every name, so a CA without Desk Hostname permits only `invalid`."""
        subnet = WireGuard.parse_subnet(self.config["subnet"])
        constraint = f"critical,permitted;IP:{subnet.network_address}/{subnet.netmask},permitted;DNS:{name or 'invalid'}"
        self.make_key_pair(
            config,
            "ca",
            CA_DAYS,
            f"/CN=Corridor VPN Desk CA for {self.config['site']}",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "keyUsage=critical,keyCertSign,cRLSign",
            "subjectKeyIdentifier=hash",
            f"nameConstraints={constraint}",
        )

    def make_certificate(self, config: Path, name: str | None):
        address = self.config["address"]
        names = f"IP:{address}" + (f",DNS:{name}" if name else "")
        self.make_key_pair(
            config,
            "desk",
            CERTIFICATE_DAYS,
            # No subject: GnuTLS checks a CN against the DNS constraint. The names are in the SAN alone.
            "/",
            f"subjectAltName=critical,{names}",
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature",
            "extendedKeyUsage=serverAuth",
            signer=("-CA", str(self.certificates / "ca.crt"), "-CAkey", str(self.certificates / "ca.key")),
            new_key=not (self.certificates / "desk.key").exists(),
        )

    def make_key_pair(
        self, config: Path, stem: str, days: int, subject: str, *extensions: str, signer=(), new_key=True
    ):
        """Made beside the current pair and moved in after. Without `new_key` it keeps the current key, so
        only the certificate moves, and a failed run cannot leave a key that does not match it."""
        key, certificate = self.certificates / f"{stem}.key", self.certificates / f"{stem}.crt"
        command = ["req", "-x509", "-new", "-config", str(config)]
        if new_key:
            command += [
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-keyout",
                f"{key}.new",
            ]
        else:
            command += ["-key", str(key)]
        command += ["-out", f"{certificate}.new", "-days", str(days), "-subj", subject, *signer]
        for extension in extensions:
            command += ["-addext", extension]
        self.openssl(*command)
        if new_key:
            Path(f"{key}.new").chmod(0o600)
            Path(f"{key}.new").replace(key)
        Path(f"{certificate}.new").replace(certificate)

    def openssl(self, *arguments: str, check: bool = True) -> subprocess.CompletedProcess:
        return self.installer.wireguard.execute(OPENSSL, *arguments, check=check, timeout=60)

    @staticmethod
    def describe(failed: Exception) -> str:
        output = getattr(failed, "stderr", None) or str(failed)
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        return (lines[-1] if lines else type(failed).__name__)[:300]

    @staticmethod
    def get_served(state: Path) -> dict | None:
        """What the entrance last served, for the hub's report. None before its first run, or when the
        record is damaged: the entrance's next run writes it again."""
        try:
            record = Entrance.read(state / "entrance.json")
        except ValueError:
            return None
        if not record or set(record) != set(ENTRANCE_FIELDS) or type(record["https"]) is not bool:
            return None
        return record

    @staticmethod
    def read(path: Path) -> dict | None:
        """None when the file does not exist. ValueError when it is not a JSON object."""
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            return None
        if not isinstance(data, dict):
            raise ValueError(f"{path} is not a JSON object")  # noqa: TRY004 - damaged, like invalid JSON
        return data


def main():
    parser = argparse.ArgumentParser(description="Corridor host agent")
    commands = parser.add_subparsers(dest="command", required=True)
    update = commands.add_parser("update", help="apply current membership")
    update.add_argument("--state", type=Path, required=True)
    upgrade = commands.add_parser("upgrade", help="install this app's current agent and its units")
    units = commands.add_parser("units", help="install this agent's units, and on the hub its entrance")
    entrance = commands.add_parser("entrance", help="on the hub, serve Desk and keep its certificate")
    entrance.add_argument("--state", type=Path, required=True)
    for command in (update, upgrade, units, entrance):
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
                    worker.install_hub_system(config["interface"], WireGuard.parse_subnet(config["subnet"]))
                    worker = Entrance(config, STATE_DIR)
                    worker.serve()
                result = {"units": True}
            elif args.command == "entrance":
                worker = Entrance(config, args.state)
                result = worker.serve()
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
