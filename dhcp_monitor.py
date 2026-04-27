#!/usr/bin/env python3
"""DHCP Monitor TUI for isc-dhcp-server (Debian 13).

Three tabs (1/2/3): pool/class capacity, active leases, incoming requests.
Sources: /etc/dhcp/dhcpd.conf (+ includes), /var/lib/dhcp/dhcpd.leases,
journalctl -t dhcpd, and a UDP/67-68 scapy sniffer for vendor-class-id.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import select
import signal
import subprocess
import sys
import termios
import threading
import time
import tty
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


DEFAULT_CONFIG = "/etc/dhcp/dhcpd.conf"
DEFAULT_LEASES = "/var/lib/dhcp/dhcpd.leases"
TAB_TITLES = ["Pools/Clases", "Leases activos", "Peticiones"]


# ---------------------------------------------------------------------------
# OS fingerprint via DHCP option 55 (Parameter Request List) + option 60
# ---------------------------------------------------------------------------
# Best-effort. When signals are weak or contradictory we return None and the
# UI renders "SO desconocido" — preferable to a wrong guess (NetworkManager
# on Debian+GNOME used to be misread as Windows by lax heuristics).
#
# The prefix table below mirrors the "unix" class in /etc/dhcp/dhcpd.conf:
# what the server already trusts to authorize the client into the pool is
# what we trust to label the OS.

# Exact PRL → OS family. Families: android, windows, darwin, linux.
_OS_PRL_EXACT: list[tuple[str, tuple[int, ...]]] = [
    ("android", (1, 33, 3, 6, 15, 26, 28, 51, 58, 59, 43)),
    ("android", (1, 3, 6, 15, 26, 28, 51, 58, 59, 43)),
    ("android", (1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 114)),
    ("windows", (1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43)),
    ("windows", (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252)),
    ("windows", (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 121, 249, 252)),
    ("darwin",  (1, 121, 3, 6, 15, 119, 252, 95, 44, 46)),
    ("darwin",  (1, 3, 6, 15, 119, 95, 252, 44, 46, 101)),
    ("darwin",  (1, 121, 3, 6, 15, 119, 252)),
    ("linux",   (1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42)),
    ("linux",   (1, 28, 2, 121, 15, 6, 12, 40, 41, 42, 26, 119, 3, 121, 249, 33, 252, 42)),
    ("linux",   (1, 121, 33, 3, 6, 15, 28, 51, 58, 59)),
    ("linux",   (1, 3, 6, 12, 15, 28, 42, 121)),
]

# First-4-byte PRL prefix → OS family. Mirrors the dhcpd.conf "unix" class.
_OS_PRL_PREFIX: list[tuple[str, tuple[int, int, int, int]]] = [
    ("linux",  (1, 28, 2, 3)),     # dhclient (Debian/Ubuntu sin GUI)
    ("linux",  (1, 3, 15, 6)),     # systemd-networkd
    ("linux",  (1, 3, 6, 12)),     # udhcpc (Alpine, busybox)
    ("darwin", (1, 121, 3, 6)),    # macOS
    ("linux",  (1, 121, 33, 3)),   # NetworkManager principal (Debian+GNOME)
    ("linux",  (1, 28, 2, 121)),   # NetworkManager variante secundaria
]


def fingerprint_os(prl: Optional[tuple[int, ...]], vendor: Optional[str]) -> Optional[str]:
    """Return one of android/windows/darwin/linux, or None when uncertain."""
    if vendor:
        v = vendor.lower()
        if "android" in v:
            return "android"
        if "msft" in v or "microsoft" in v:
            return "windows"
        if "darwin" in v or "apple" in v or "iphone" in v or "ipad" in v:
            return "darwin"
        if ("debian" in v or "ubuntu" in v or "dhcpcd" in v
                or "udhcp" in v or "linux" in v or "networkmanager" in v):
            return "linux"
    if not prl:
        return None
    for name, sig in _OS_PRL_EXACT:
        if prl == sig:
            return name
    if len(prl) >= 4:
        head = tuple(prl[:4])
        for name, sig in _OS_PRL_PREFIX:
            if head == sig:
                return name
    s = set(prl)
    # NetBIOS triple (44,46,47) + MS-classless-routes (249) → Windows.
    # Linux/NM never requests all three NetBIOS options together.
    if {44, 46, 47}.issubset(s) and 249 in s:
        return "windows"
    if 252 in s and 95 in s:
        return "darwin"
    if {33, 58, 59, 43}.issubset(s):
        return "android"
    return None


# ---------------------------------------------------------------------------
# dhcpd.conf parser
# ---------------------------------------------------------------------------


@dataclass
class Pool:
    class_name: Optional[str]
    range_start: Optional[str]
    range_end: Optional[str]

    @property
    def capacity(self) -> int:
        if not self.range_start or not self.range_end:
            return 0
        a = int(ipaddress.IPv4Address(self.range_start))
        b = int(ipaddress.IPv4Address(self.range_end))
        return max(0, b - a + 1)


@dataclass
class StaticHost:
    name: str
    mac: Optional[str]
    fixed_address: Optional[str]


@dataclass
class Subnet:
    network: str
    netmask: str
    pools: list[Pool] = field(default_factory=list)
    static_hosts: list[StaticHost] = field(default_factory=list)
    default_lease: Optional[int] = None
    max_lease: Optional[int] = None

    @property
    def network_obj(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.network}/{self.netmask}", strict=False)

    @property
    def address_class(self) -> str:
        prefix = self.network_obj.prefixlen
        if prefix <= 8:
            return "A"
        if prefix <= 16:
            return "B"
        if prefix <= 24:
            return "C"
        return f"/{prefix}"


@dataclass
class DhcpConfig:
    subnets: list[Subnet] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    default_lease: Optional[int] = None
    max_lease: Optional[int] = None


_TOKEN_RE = re.compile(r'"[^"]*"|[{};]|[^\s{};]+')


def _tokenize(text: str) -> list[str]:
    cleaned: list[str] = []
    for line in text.splitlines():
        line = re.sub(r"#.*$", "", line)
        if not line.strip():
            continue
        cleaned.append(line)
    joined = "\n".join(cleaned)
    return [m.group(0) for m in _TOKEN_RE.finditer(joined)]


class _TokenStream:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.i = 0

    def peek(self) -> Optional[str]:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def next(self) -> Optional[str]:
        if self.i >= len(self.tokens):
            return None
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def skip_statement(self) -> None:
        """Consume one top-level statement: either tokens up to ';' at depth 0,
        or a balanced '{...}' block once we enter one."""
        depth = 0
        started_block = False
        while True:
            tok = self.next()
            if tok is None:
                return
            if tok == "{":
                depth += 1
                started_block = True
            elif tok == "}":
                if depth == 0:
                    # Unbalanced; rewind so caller can see it.
                    self.i -= 1
                    return
                depth -= 1
                if depth == 0 and started_block:
                    return
            elif tok == ";" and depth == 0:
                return

    def collect_until(self, terminator: str) -> list[str]:
        out: list[str] = []
        while True:
            tok = self.next()
            if tok is None or tok == terminator:
                return out
            out.append(tok)


def parse_dhcpd_config(path: str) -> DhcpConfig:
    cfg = DhcpConfig()
    text_parts: list[str] = []
    seen: set[str] = set()
    queue: list[str] = [path]
    while queue:
        p = queue.pop(0)
        rp = os.path.realpath(p)
        if rp in seen or not os.path.isfile(rp):
            continue
        seen.add(rp)
        try:
            with open(rp, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            continue
        for m in re.finditer(r'^\s*include\s+"([^"]+)"\s*;', content, re.MULTILINE):
            inc = m.group(1)
            if not os.path.isabs(inc):
                inc = os.path.join(os.path.dirname(rp), inc)
            queue.append(inc)
        text_parts.append(content)

    tokens = _tokenize("\n".join(text_parts))
    stream = _TokenStream(tokens)
    _parse_block(stream, cfg, current_subnet=None)
    return cfg


def _parse_block(stream: _TokenStream, cfg: DhcpConfig, current_subnet: Optional[Subnet]) -> None:
    while True:
        tok = stream.peek()
        if tok is None or tok == "}":
            stream.next()
            return

        if tok == "subnet":
            stream.next()
            net = stream.next()
            kw = stream.next()  # 'netmask'
            mask = stream.next()
            opener = stream.next()
            if opener != "{" or kw != "netmask" or net is None or mask is None:
                stream.skip_statement()
                continue
            sub = Subnet(network=net, netmask=mask)
            _parse_subnet_body(stream, sub)
            cfg.subnets.append(sub)
            continue

        if tok == "class":
            stream.next()
            name = stream.next()
            if name and name.startswith('"') and name.endswith('"'):
                cfg.classes.append(name.strip('"'))
            stream.skip_statement()
            continue

        if tok == "host":
            stream.next()
            name = stream.next() or "?"
            opener = stream.next()
            if opener != "{":
                stream.skip_statement()
                continue
            mac = None
            fixed = None
            depth = 1
            while depth > 0:
                t = stream.next()
                if t is None:
                    break
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
                    if depth == 0:
                        break
                elif t == "hardware":
                    kind = stream.next()  # 'ethernet'
                    val = stream.next()
                    if val:
                        mac = val.rstrip(";").lower()
                elif t == "fixed-address":
                    val = stream.next()
                    if val:
                        fixed = val.rstrip(";")
            host = StaticHost(name=name, mac=mac, fixed_address=fixed)
            if current_subnet is not None:
                current_subnet.static_hosts.append(host)
            else:
                # Place host into the subnet whose network contains its IP
                if fixed:
                    placed = False
                    try:
                        addr = ipaddress.IPv4Address(fixed)
                        for s in cfg.subnets:
                            if addr in s.network_obj:
                                s.static_hosts.append(host)
                                placed = True
                                break
                    except ValueError:
                        placed = False
                    if not placed:
                        # Orphan host: stash in a synthetic catch-all later if needed
                        pass
            continue

        if tok == "default-lease-time":
            stream.next()
            val = stream.next()
            try:
                cfg.default_lease = int((val or "").rstrip(";"))
            except ValueError:
                pass
            stream.skip_statement()
            continue

        if tok == "max-lease-time":
            stream.next()
            val = stream.next()
            try:
                cfg.max_lease = int((val or "").rstrip(";"))
            except ValueError:
                pass
            stream.skip_statement()
            continue

        # Unknown top-level statement: skip.
        stream.next()
        if tok == "{":
            depth = 1
            while depth > 0:
                t = stream.next()
                if t is None:
                    return
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
        else:
            stream.skip_statement()


def _parse_subnet_body(stream: _TokenStream, sub: Subnet) -> None:
    # When we enter, we're past the opening '{'.
    has_explicit_pool = False
    plain_range: Optional[Pool] = None
    while True:
        tok = stream.peek()
        if tok is None or tok == "}":
            stream.next()
            break

        if tok == "pool":
            stream.next()
            opener = stream.next()
            if opener != "{":
                stream.skip_statement()
                continue
            pool = _parse_pool_body(stream)
            sub.pools.append(pool)
            has_explicit_pool = True
            continue

        if tok == "range":
            stream.next()
            args = stream.collect_until(";")
            if len(args) >= 2:
                start, end = args[0], args[1]
            elif len(args) == 1:
                start = end = args[0]
            else:
                continue
            plain_range = Pool(class_name=None, range_start=start, range_end=end)
            continue

        if tok == "host":
            # delegate to top-level host handling but with this subnet as scope
            stream.next()
            name = stream.next() or "?"
            opener = stream.next()
            if opener != "{":
                stream.skip_statement()
                continue
            mac = None
            fixed = None
            depth = 1
            while depth > 0:
                t = stream.next()
                if t is None:
                    break
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
                    if depth == 0:
                        break
                elif t == "hardware":
                    stream.next()
                    val = stream.next()
                    if val:
                        mac = val.rstrip(";").lower()
                elif t == "fixed-address":
                    val = stream.next()
                    if val:
                        fixed = val.rstrip(";")
            sub.static_hosts.append(StaticHost(name=name, mac=mac, fixed_address=fixed))
            continue

        if tok == "default-lease-time":
            stream.next()
            val = stream.next()
            try:
                sub.default_lease = int((val or "").rstrip(";"))
            except ValueError:
                pass
            stream.skip_statement()
            continue

        if tok == "max-lease-time":
            stream.next()
            val = stream.next()
            try:
                sub.max_lease = int((val or "").rstrip(";"))
            except ValueError:
                pass
            stream.skip_statement()
            continue

        # any other directive in the subnet body: skip
        stream.next()
        if tok == "{":
            depth = 1
            while depth > 0:
                t = stream.next()
                if t is None:
                    return
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
        else:
            stream.skip_statement()

    if not has_explicit_pool and plain_range is not None:
        sub.pools.append(plain_range)


def _parse_pool_body(stream: _TokenStream) -> Pool:
    pool = Pool(class_name=None, range_start=None, range_end=None)
    while True:
        tok = stream.peek()
        if tok is None or tok == "}":
            stream.next()
            return pool
        if tok == "range":
            stream.next()
            args = stream.collect_until(";")
            if len(args) >= 2:
                pool.range_start, pool.range_end = args[0], args[1]
            elif len(args) == 1:
                pool.range_start = pool.range_end = args[0]
            continue
        if tok == "allow":
            stream.next()
            args = stream.collect_until(";")
            # Looking for: "members of \"<class>\""
            for i, a in enumerate(args):
                if a == "of" and i + 1 < len(args):
                    nxt = args[i + 1]
                    if nxt.startswith('"') and nxt.endswith('"'):
                        pool.class_name = nxt.strip('"')
            continue
        # any other directive in the pool body: skip
        stream.next()
        if tok == "{":
            depth = 1
            while depth > 0:
                t = stream.next()
                if t is None:
                    return pool
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
        else:
            stream.skip_statement()


# ---------------------------------------------------------------------------
# dhcpd.leases parser
# ---------------------------------------------------------------------------


@dataclass
class Lease:
    ip: str
    binding_state: Optional[str] = None
    starts: Optional[datetime] = None
    ends: Optional[datetime] = None
    cltt: Optional[datetime] = None
    mac: Optional[str] = None
    hostname: Optional[str] = None
    vendor_class: Optional[str] = None


_LEASE_BLOCK_RE = re.compile(r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{(.*?)\}", re.DOTALL)


def _parse_lease_date(s: str) -> Optional[datetime]:
    s = s.strip().rstrip(";").strip()
    if s.lower() == "never":
        return None
    parts = s.split()
    # Expected: "<wday> YYYY/MM/DD HH:MM:SS"
    if len(parts) >= 3:
        date_str = parts[1]
        time_str = parts[2]
    elif len(parts) == 2:
        date_str, time_str = parts
    else:
        return None
    try:
        dt = datetime.strptime(f"{date_str} {time_str}", "%Y/%m/%d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_leases(path: str) -> list[Lease]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    by_ip: dict[str, Lease] = {}
    for m in _LEASE_BLOCK_RE.finditer(text):
        ip = m.group(1)
        body = m.group(2)
        lease = Lease(ip=ip)
        for raw in body.splitlines():
            line = raw.strip().rstrip(";").strip()
            if not line:
                continue
            if line.startswith("starts "):
                lease.starts = _parse_lease_date(line[len("starts "):])
            elif line.startswith("ends "):
                lease.ends = _parse_lease_date(line[len("ends "):])
            elif line.startswith("cltt "):
                lease.cltt = _parse_lease_date(line[len("cltt "):])
            elif line.startswith("binding state "):
                lease.binding_state = line[len("binding state "):].strip()
            elif line.startswith("hardware ethernet "):
                lease.mac = line[len("hardware ethernet "):].strip().lower()
            elif line.startswith("client-hostname "):
                val = line[len("client-hostname "):].strip()
                if val.startswith('"') and val.endswith('"'):
                    val = val[1:-1]
                lease.hostname = val
            elif line.startswith("set vendor-class-identifier"):
                rhs = line.split("=", 1)
                if len(rhs) == 2:
                    val = rhs[1].strip()
                    if val.startswith('"') and val.endswith('"'):
                        val = val[1:-1]
                    lease.vendor_class = val
        by_ip[ip] = lease
    return list(by_ip.values())


# ---------------------------------------------------------------------------
# State and producers
# ---------------------------------------------------------------------------


@dataclass
class DhcpEvent:
    ts: datetime
    msg_type: str  # DISCOVER / OFFER / REQUEST / ACK / NAK / REJECTED / INFORM / DECLINE / RELEASE
    mac: Optional[str] = None
    ip: Optional[str] = None
    iface: Optional[str] = None
    vendor: Optional[str] = None
    detail: Optional[str] = None
    source: str = "journal"  # or "sniffer"


@dataclass
class AppState:
    config: Optional[DhcpConfig] = None
    leases: list[Lease] = field(default_factory=list)
    events: deque[DhcpEvent] = field(default_factory=lambda: deque(maxlen=500))
    vendor_cache: dict[str, tuple[str, float]] = field(default_factory=dict)  # mac -> (vendor, expires_ts)
    os_cache: dict[str, tuple[str, float]] = field(default_factory=dict)  # mac -> (os_family, expires_ts)
    active_tab: int = 0
    paused: bool = False
    leases_filter: int = 0  # 0=all, 1=active, 2=expired
    config_path: str = DEFAULT_CONFIG
    leases_path: str = DEFAULT_LEASES
    journal_running: bool = False
    sniffer_running: bool = False
    is_root: bool = False
    last_error: Optional[str] = None
    last_message: Optional[str] = None
    last_message_ts: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)
    quit_event: threading.Event = field(default_factory=threading.Event)


class LeasesWatcher(threading.Thread):
    def __init__(self, state: AppState, interval: float = 1.0) -> None:
        super().__init__(daemon=True, name="LeasesWatcher")
        self.state = state
        self.interval = interval
        self._mtime: Optional[float] = None

    def run(self) -> None:
        while not self.state.quit_event.is_set():
            try:
                stat = os.stat(self.state.leases_path)
                if self._mtime != stat.st_mtime:
                    self._mtime = stat.st_mtime
                    leases = parse_leases(self.state.leases_path)
                    with self.state.lock:
                        self.state.leases = leases
            except OSError as exc:
                with self.state.lock:
                    self.state.last_error = f"leases: {exc}"
            self.state.quit_event.wait(self.interval)


_JOURNAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("DISCOVER", re.compile(r"DHCPDISCOVER from (?P<mac>[0-9a-f:]+)(?: \((?P<host>[^)]+)\))?(?: via (?P<iface>\S+))?(?:: (?P<detail>.*))?", re.IGNORECASE)),
    ("OFFER",    re.compile(r"DHCPOFFER on (?P<ip>\S+) to (?P<mac>[0-9a-f:]+)(?: \((?P<host>[^)]+)\))?(?: via (?P<iface>\S+))?", re.IGNORECASE)),
    ("REQUEST",  re.compile(r"DHCPREQUEST for (?P<ip>\S+)(?: \(\S+\))? from (?P<mac>[0-9a-f:]+)(?: \((?P<host>[^)]+)\))?(?: via (?P<iface>\S+))?", re.IGNORECASE)),
    ("ACK",      re.compile(r"DHCPACK on (?P<ip>\S+) to (?P<mac>[0-9a-f:]+)(?: \((?P<host>[^)]+)\))?(?: via (?P<iface>\S+))?", re.IGNORECASE)),
    ("NAK",      re.compile(r"DHCPNAK on (?P<ip>\S+) to (?P<mac>[0-9a-f:]+)(?: via (?P<iface>\S+))?(?:: (?P<detail>.*))?", re.IGNORECASE)),
    ("INFORM",   re.compile(r"DHCPINFORM from (?P<ip>\S+)(?: via (?P<iface>\S+))?", re.IGNORECASE)),
    ("DECLINE",  re.compile(r"DHCPDECLINE of (?P<ip>\S+) from (?P<mac>[0-9a-f:]+)(?: via (?P<iface>\S+))?(?:: (?P<detail>.*))?", re.IGNORECASE)),
    ("RELEASE",  re.compile(r"DHCPRELEASE of (?P<ip>\S+) from (?P<mac>[0-9a-f:]+)(?: \((?P<host>[^)]+)\))?(?: via (?P<iface>\S+))?", re.IGNORECASE)),
]

_REJECT_REASONS = [
    "no free leases",
    "not authoritative",
    "unknown network segment",
    "network .*: no free leases",
    "ignored",
    "unknown lease",
]
_REJECT_RE = re.compile("|".join(_REJECT_REASONS), re.IGNORECASE)


class JournalTailer(threading.Thread):
    def __init__(self, state: AppState) -> None:
        super().__init__(daemon=True, name="JournalTailer")
        self.state = state
        self.proc: Optional[subprocess.Popen[str]] = None

    def run(self) -> None:
        cmd = [
            "journalctl", "-t", "dhcpd",
            "-f", "-n", "200",
            "-o", "short-iso",
            "--no-pager",
        ]
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except FileNotFoundError:
            with self.state.lock:
                self.state.last_error = "journalctl no encontrado"
            return

        with self.state.lock:
            self.state.journal_running = True

        assert self.proc.stdout is not None
        try:
            for line in self.proc.stdout:
                if self.state.quit_event.is_set():
                    break
                if self.state.paused:
                    continue
                event = self._parse_line(line.rstrip())
                if event is None:
                    continue
                with self.state.lock:
                    if event.mac and not event.vendor:
                        cached = self.state.vendor_cache.get(event.mac)
                        if cached and cached[1] >= time.time():
                            event.vendor = cached[0]
                    self.state.events.appendleft(event)
        finally:
            with self.state.lock:
                self.state.journal_running = False
            if self.proc and self.proc.poll() is None:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=2)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass

    def _parse_line(self, line: str) -> Optional[DhcpEvent]:
        # Expected: "2026-04-26T20:30:00+0000 host dhcpd[pid]: <message>"
        ts = datetime.now(tz=timezone.utc)
        # Try to find ISO timestamp at the start.
        m_ts = re.match(r"(\S+)", line)
        if m_ts:
            try:
                ts = datetime.fromisoformat(m_ts.group(1).replace("Z", "+00:00"))
            except ValueError:
                pass
        # Strip up to ": " after process tag
        msg = line
        m_split = re.search(r"dhcpd\[\d+\]: (.*)", line)
        if m_split:
            msg = m_split.group(1)
        elif ": " in line:
            msg = line.split(": ", 1)[1]

        for kind, pat in _JOURNAL_PATTERNS:
            m = pat.search(msg)
            if m:
                gd = m.groupdict()
                detail = gd.get("detail")
                # Detect rejection within DISCOVER/REQUEST detail
                if _REJECT_RE.search(msg) and kind in ("DISCOVER", "REQUEST"):
                    return DhcpEvent(
                        ts=ts, msg_type="REJECTED",
                        mac=gd.get("mac"), ip=gd.get("ip"),
                        iface=gd.get("iface"),
                        detail=_extract_reason(msg),
                        source="journal",
                    )
                return DhcpEvent(
                    ts=ts, msg_type=kind,
                    mac=(gd.get("mac") or "").lower() or None,
                    ip=gd.get("ip"),
                    iface=gd.get("iface"),
                    detail=detail,
                    source="journal",
                )
        # Generic rejection without DHCPDISCOVER/etc keyword
        if _REJECT_RE.search(msg):
            mac_m = re.search(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", msg, re.IGNORECASE)
            return DhcpEvent(
                ts=ts, msg_type="REJECTED",
                mac=(mac_m.group(1).lower() if mac_m else None),
                detail=_extract_reason(msg),
                source="journal",
            )
        return None


def _extract_reason(msg: str) -> str:
    m = _REJECT_RE.search(msg)
    if not m:
        return msg
    # Return the matched substring up to end of line / sentence.
    start = m.start()
    return msg[start:].strip().strip(".")


class DhcpSniffer(threading.Thread):
    def __init__(self, state: AppState, iface: Optional[str]) -> None:
        super().__init__(daemon=True, name="DhcpSniffer")
        self.state = state
        self.iface = iface
        self._sniffer = None  # scapy.AsyncSniffer

    def run(self) -> None:
        try:
            from scapy.all import AsyncSniffer  # type: ignore
        except Exception as exc:
            with self.state.lock:
                self.state.last_error = f"scapy no disponible: {exc}"
            return

        kwargs = dict(filter="udp and (port 67 or port 68)", prn=self._on_packet, store=False)
        if self.iface:
            kwargs["iface"] = self.iface
        try:
            self._sniffer = AsyncSniffer(**kwargs)
            self._sniffer.start()
        except Exception as exc:
            with self.state.lock:
                self.state.last_error = f"sniffer: {exc}"
            return
        with self.state.lock:
            self.state.sniffer_running = True
        # Idle until quit
        while not self.state.quit_event.is_set():
            self.state.quit_event.wait(0.5)
        try:
            self._sniffer.stop()
        except Exception:
            pass
        with self.state.lock:
            self.state.sniffer_running = False

    def _on_packet(self, pkt) -> None:  # type: ignore[no-untyped-def]
        try:
            from scapy.layers.dhcp import DHCP, BOOTP  # type: ignore
        except Exception:
            return
        if DHCP not in pkt or BOOTP not in pkt:
            return
        mac = None
        chaddr = bytes(pkt[BOOTP].chaddr or b"")[:6]
        if chaddr:
            mac = ":".join(f"{b:02x}" for b in chaddr)
        msg_type_map = {
            1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
            5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM",
        }
        msg_type = None
        vendor = None
        requested_ip = None
        param_list: Optional[tuple[int, ...]] = None
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple):
                if opt[0] == "message-type":
                    msg_type = msg_type_map.get(opt[1], None)
                elif opt[0] == "vendor_class_id":
                    val = opt[1]
                    if isinstance(val, bytes):
                        try:
                            vendor = val.decode("utf-8", errors="replace")
                        except Exception:
                            vendor = repr(val)
                    else:
                        vendor = str(val)
                elif opt[0] == "requested_addr":
                    requested_ip = str(opt[1])
                elif opt[0] in ("param_req_list", "parameter_request_list", "param_req_lst"):
                    raw = opt[1]
                    try:
                        if isinstance(raw, (bytes, bytearray)):
                            param_list = tuple(int(b) for b in raw)
                        elif isinstance(raw, (list, tuple)):
                            param_list = tuple(int(b) for b in raw)
                        elif isinstance(raw, int):
                            param_list = (int(raw),)
                    except Exception:
                        param_list = None
        os_family = fingerprint_os(param_list, vendor)
        if mac:
            with self.state.lock:
                if vendor:
                    self.state.vendor_cache[mac] = (vendor, time.time() + 600.0)
                if os_family:
                    self.state.os_cache[mac] = (os_family, time.time() + 600.0)
        if msg_type is None:
            return
        # Sniffer does not see ACKs the dhcpd sends? It does — they're on the wire.
        # Add to events if we have something interesting (DISCOVER/REQUEST especially).
        ip = requested_ip
        if BOOTP in pkt and pkt[BOOTP].yiaddr and pkt[BOOTP].yiaddr != "0.0.0.0":
            ip = pkt[BOOTP].yiaddr
        event = DhcpEvent(
            ts=datetime.now(tz=timezone.utc),
            msg_type=msg_type,
            mac=mac,
            ip=ip,
            vendor=vendor,
            source="sniffer",
        )
        if self.state.paused:
            return
        with self.state.lock:
            # Avoid double-recording when journal already produced an entry within 2s
            recent = list(self.state.events)[:5]
            for e in recent:
                if (e.msg_type == msg_type and e.mac == mac
                        and abs((e.ts - event.ts).total_seconds()) < 2.0
                        and e.source == "journal"):
                    if vendor and not e.vendor:
                        e.vendor = vendor
                    return
            self.state.events.appendleft(event)


# ---------------------------------------------------------------------------
# Keyboard
# ---------------------------------------------------------------------------


def _handle_key(state: AppState, ch: str) -> None:
    dump_now = False
    with state.lock:
        if ch in ("q", "Q", "\x03", "\x04"):
            state.quit_event.set()
        elif ch == "1":
            state.active_tab = 0
        elif ch == "2":
            state.active_tab = 1
        elif ch == "3":
            state.active_tab = 2
        elif ch in ("r", "R"):
            # Force a re-parse of leases on next cycle by zeroing mtime
            pass  # the watcher polls anyway; this is a no-op nudge
        elif ch in ("p", "P"):
            state.paused = not state.paused
        elif ch in ("c", "C"):
            state.events.clear()
        elif ch in ("f", "F"):
            state.leases_filter = (state.leases_filter + 1) % 3
        elif ch in ("d", "D"):
            dump_now = True
    if dump_now:
        try:
            path = dump_current_tab(state)
            with state.lock:
                state.last_message = f"Volcado a {path}"
                state.last_message_ts = time.time()
        except Exception as exc:
            with state.lock:
                state.last_error = f"dump: {exc}"


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _color_for_state(s: Optional[str]) -> str:
    if not s:
        return "white"
    s = s.lower()
    if s == "active":
        return "green"
    if s == "free":
        return "grey50"
    if s == "expired":
        return "red"
    if s == "abandoned":
        return "magenta"
    return "white"


def _color_for_event(t: str) -> str:
    return {
        "DISCOVER": "yellow",
        "REQUEST": "yellow",
        "OFFER": "blue",
        "ACK": "green",
        "NAK": "red",
        "REJECTED": "red",
        "DECLINE": "red",
        "INFORM": "cyan",
        "RELEASE": "grey50",
    }.get(t, "white")


def _bar(used: int, capacity: int, width: int = 20) -> Text:
    if capacity <= 0:
        return Text("n/a", style="grey50")
    pct = used / capacity
    filled = int(round(pct * width))
    if pct < 0.7:
        color = "green"
    elif pct < 0.9:
        color = "yellow"
    else:
        color = "red"
    bar = Text()
    bar.append("█" * filled, style=color)
    bar.append("░" * (width - filled), style="grey37")
    bar.append(f" {pct*100:5.1f}%", style=color)
    return bar


def _fmt_ttl(ends: Optional[datetime]) -> Text:
    if ends is None:
        return Text("never", style="cyan")
    now = datetime.now(tz=timezone.utc)
    delta = ends - now
    if delta.total_seconds() <= 0:
        return Text("expirado", style="red")
    secs = int(delta.total_seconds())
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    if h >= 24:
        d, h = divmod(h, 24)
        text = f"{d}d {h:02d}h {m:02d}m"
    elif h:
        text = f"{h}h {m:02d}m {s:02d}s"
    else:
        text = f"{m:02d}m {s:02d}s"
    style = "green" if secs > 600 else "yellow" if secs > 60 else "red"
    return Text(text, style=style)


def _fmt_dt(dt: Optional[datetime]) -> str:
    if dt is None:
        return "-"
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


_OS_STYLES = {
    "android": "green",
    "windows": "blue",
    "darwin": "magenta",
    "linux": "yellow",
}


def _os_for_mac(state: AppState, mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    cached = state.os_cache.get(mac.lower())
    if cached and cached[1] >= time.time():
        return cached[0]
    return None


def _vendor_cell(vendor: Optional[str], os_family: Optional[str]) -> Text:
    """Render the combined vendor/OS column. Unknown OS shows explicitly."""
    if not vendor and not os_family:
        return Text("? / SO desconocido", style="grey50")
    txt = Text()
    txt.append(vendor if vendor else "?", style="white" if vendor else "grey50")
    txt.append(" / ", style="grey50")
    if os_family:
        style = _OS_STYLES.get(os_family, "cyan")
        txt.append(os_family, style=f"bold {style}")
    else:
        txt.append("SO desconocido", style="bold grey50")
    return txt


def _detect_extra_subnets(
    leases: list[Lease], configured: list[ipaddress.IPv4Network]
) -> dict[str, dict[str, int]]:
    """Group leases whose IP is not inside any configured subnet by /24.

    Returns: {network_str: {"active": n, "total": n}}.
    """
    out: dict[str, dict[str, int]] = {}
    for lease in leases:
        try:
            addr = ipaddress.IPv4Address(lease.ip)
        except ValueError:
            continue
        if any(addr in n for n in configured):
            continue
        net = ipaddress.IPv4Network(f"{lease.ip}/24", strict=False)
        key = str(net)
        bucket = out.setdefault(key, {"active": 0, "total": 0})
        bucket["total"] += 1
        if (lease.binding_state or "").lower() == "active":
            bucket["active"] += 1
    return out


def render_tab1(state: AppState) -> Group:
    cfg = state.config or DhcpConfig()

    # Count active leases per pool/subnet
    used_by_subnet: dict[str, int] = {}
    for lease in state.leases:
        if (lease.binding_state or "").lower() != "active":
            continue
        try:
            addr = ipaddress.IPv4Address(lease.ip)
        except ValueError:
            continue
        for sub in cfg.subnets:
            if addr in sub.network_obj:
                used_by_subnet[sub.network] = used_by_subnet.get(sub.network, 0) + 1
                break

    table = Table(title="Subredes y Pools", expand=True, header_style="bold cyan")
    table.add_column("Subred", style="bold")
    table.add_column("Clase", justify="center")
    table.add_column("Clase DHCP")
    table.add_column("Rango")
    table.add_column("Cap.", justify="right")
    table.add_column("Usadas", justify="right")
    table.add_column("Disp.", justify="right")
    table.add_column("Uso", min_width=22)
    table.add_column("Lease def.", justify="right")
    table.add_column("Lease máx.", justify="right")

    for sub in cfg.subnets:
        used_total = used_by_subnet.get(sub.network, 0)
        if not sub.pools:
            table.add_row(
                f"{sub.network}/{sub.network_obj.prefixlen}",
                sub.address_class,
                "fixed-only",
                "-",
                "0",
                str(used_total),
                "-",
                Text("solo IP fija por MAC", style="cyan"),
                str(sub.default_lease or cfg.default_lease or "-"),
                str(sub.max_lease or cfg.max_lease or "-"),
            )
            continue

        # Distribute used count across pools by IP membership
        pool_used: list[int] = [0] * len(sub.pools)
        for lease in state.leases:
            if (lease.binding_state or "").lower() != "active":
                continue
            try:
                addr = ipaddress.IPv4Address(lease.ip)
            except ValueError:
                continue
            for idx, pool in enumerate(sub.pools):
                if not pool.range_start or not pool.range_end:
                    continue
                a = ipaddress.IPv4Address(pool.range_start)
                b = ipaddress.IPv4Address(pool.range_end)
                if a <= addr <= b:
                    pool_used[idx] += 1
                    break

        for idx, pool in enumerate(sub.pools):
            cap = pool.capacity
            used = pool_used[idx]
            avail = max(0, cap - used)
            rng = f"{pool.range_start} – {pool.range_end}" if pool.range_start else "-"
            table.add_row(
                f"{sub.network}/{sub.network_obj.prefixlen}",
                sub.address_class,
                pool.class_name or "(default)",
                rng,
                str(cap),
                str(used),
                str(avail),
                _bar(used, cap),
                str(sub.default_lease or cfg.default_lease or "-"),
                str(sub.max_lease or cfg.max_lease or "-"),
            )

    # Static hosts table (if any)
    static_rows: list[StaticHost] = []
    sub_for_host: list[Subnet] = []
    for sub in cfg.subnets:
        for h in sub.static_hosts:
            static_rows.append(h)
            sub_for_host.append(sub)
    parts: list = []
    if cfg.subnets:
        parts.append(table)
    if static_rows:
        st = Table(title="Hosts estáticos (fixed-address)", expand=True, header_style="bold cyan")
        st.add_column("Nombre", style="bold")
        st.add_column("Subred")
        st.add_column("MAC")
        st.add_column("IP fija")
        st.add_column("Estado lease")
        active_macs = {(l.mac or "").lower(): l for l in state.leases}
        for h, sub in zip(static_rows, sub_for_host):
            lease_state = "-"
            l = active_macs.get((h.mac or "").lower())
            if l:
                lease_state = l.binding_state or "-"
                style = _color_for_state(lease_state)
                lease_state_txt = Text(lease_state, style=style)
            else:
                lease_state_txt = Text(lease_state, style="grey50")
            st.add_row(
                h.name,
                f"{sub.network}/{sub.network_obj.prefixlen}",
                h.mac or "-",
                h.fixed_address or "-",
                lease_state_txt,
            )
        parts.append(st)

    # Subnets seen in leases that are NOT declared in dhcpd.conf — so the
    # tool works with arbitrary topologies, not only the configured ones.
    configured_nets = [s.network_obj for s in cfg.subnets]
    extra = _detect_extra_subnets(state.leases, configured_nets)
    if extra:
        et = Table(
            title="Subredes detectadas en leases (no declaradas en dhcpd.conf)",
            expand=True, header_style="bold magenta",
        )
        et.add_column("Red /24", style="bold")
        et.add_column("Activos", justify="right")
        et.add_column("Total leases", justify="right")
        for key in sorted(extra, key=lambda k: ipaddress.IPv4Network(k).network_address):
            et.add_row(key, str(extra[key]["active"]), str(extra[key]["total"]))
        parts.append(et)

    if not parts:
        parts.append(Panel(
            "Sin subredes en dhcpd.conf y sin leases observadas todavía.\n"
            "Las pestañas 2 (Leases) y 3 (Peticiones) siguen funcionando con cualquier IP.",
            style="yellow",
            title="Sin datos",
        ))

    return Group(*parts)


def render_tab2(state: AppState) -> Group:
    leases = list(state.leases)
    if state.leases_filter == 1:
        leases = [l for l in leases if (l.binding_state or "").lower() == "active"]
    elif state.leases_filter == 2:
        leases = [l for l in leases if (l.binding_state or "").lower() == "expired" or
                  (l.ends and l.ends < datetime.now(tz=timezone.utc))]
    leases.sort(key=lambda l: (l.ends or datetime.max.replace(tzinfo=timezone.utc)))

    title = "Leases (todos)"
    if state.leases_filter == 1:
        title = "Leases (solo activos)"
    elif state.leases_filter == 2:
        title = "Leases (solo expirados)"

    table = Table(title=title, expand=True, header_style="bold cyan")
    table.add_column("IP", style="bold")
    table.add_column("MAC")
    table.add_column("Hostname")
    table.add_column("Vendor / OS (opt 60+55)")
    table.add_column("Estado")
    table.add_column("Inicio")
    table.add_column("Fin")
    table.add_column("TTL restante", justify="right")

    if not leases:
        table.add_row("—", "—", "—", "—", "sin leases", "—", "—", "—")
        return Group(table)

    for l in leases:
        state_txt = Text(l.binding_state or "?", style=_color_for_state(l.binding_state))
        os_family = _os_for_mac(state, l.mac)
        table.add_row(
            l.ip,
            l.mac or "-",
            l.hostname or "-",
            _vendor_cell(l.vendor_class, os_family),
            state_txt,
            _fmt_dt(l.starts),
            _fmt_dt(l.ends),
            _fmt_ttl(l.ends),
        )
    return Group(table)


def render_tab3(state: AppState) -> Group:
    parts: list = []
    if not state.is_root:
        parts.append(Panel(
            Text(
                "Sin privilegios: journalctl y sniffer deshabilitados.\n"
                "Lanza con  sudo ./run.sh  o  sudo python3 dhcp_monitor.py",
                style="black on yellow",
            ),
            title="Advertencia",
            style="yellow",
        ))
    else:
        status_bits = []
        status_bits.append(f"journal={'on' if state.journal_running else 'off'}")
        status_bits.append(f"sniffer={'on' if state.sniffer_running else 'off'}")
        status_bits.append(f"paused={'sí' if state.paused else 'no'}")
        parts.append(Text("  ".join(status_bits), style="dim"))

    table = Table(
        title=f"Peticiones recientes (últimas {min(len(state.events), 200)})",
        expand=True, header_style="bold cyan",
    )
    table.add_column("Hora", style="bold")
    table.add_column("Tipo")
    table.add_column("MAC")
    table.add_column("Vendor / OS (opt 60+55)")
    table.add_column("IP")
    table.add_column("Iface")
    table.add_column("Resultado / Motivo")
    table.add_column("Origen")

    if not state.events:
        table.add_row("—", "—", "—", "—", "—", "—", "esperando eventos…", "—")
        return Group(*parts, table)

    for ev in list(state.events)[:200]:
        type_txt = Text(ev.msg_type, style=_color_for_event(ev.msg_type))
        if ev.msg_type == "ACK":
            result = Text("asignada", style="green")
        elif ev.msg_type in ("NAK", "REJECTED"):
            result = Text(ev.detail or "rechazada", style="red")
        elif ev.msg_type == "OFFER":
            result = Text("oferta", style="blue")
        elif ev.msg_type in ("DISCOVER", "REQUEST"):
            result = Text(ev.detail or "pendiente", style="yellow")
        else:
            result = Text(ev.detail or "-", style="white")
        os_family = _os_for_mac(state, ev.mac)
        table.add_row(
            ev.ts.astimezone().strftime("%H:%M:%S"),
            type_txt,
            ev.mac or "-",
            _vendor_cell(ev.vendor, os_family),
            ev.ip or "-",
            ev.iface or "-",
            result,
            ev.source,
        )
    return Group(*parts, table)


def dump_current_tab(state: AppState) -> str:
    """Render the active tab as plain text and write to a file. Returns path."""
    import io

    with state.lock:
        tab = state.active_tab
    if tab == 0:
        group = render_tab1(state)
        tab_label = "tab1-pools"
    elif tab == 1:
        group = render_tab2(state)
        tab_label = "tab2-leases"
    else:
        group = render_tab3(state)
        tab_label = "tab3-peticiones"

    buf = io.StringIO()
    tmp_console = Console(
        file=buf, width=200, force_terminal=False, no_color=True,
        record=False, soft_wrap=False, color_system=None,
    )
    tmp_console.print(f"# DHCP Monitor — {TAB_TITLES[tab]}")
    tmp_console.print(f"# {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %z')}")
    tmp_console.print("")
    tmp_console.print(group)

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    fname = f"dhcp-monitor-{tab_label}-{ts}.txt"
    path = os.path.abspath(fname)
    with open(path, "w", encoding="utf-8") as f:
        f.write(buf.getvalue())
    return path


def render_header(state: AppState) -> Panel:
    parts: list[Text] = []
    for i, title in enumerate(TAB_TITLES):
        label = f" [{i+1}] {title} "
        if i == state.active_tab:
            parts.append(Text(label, style="bold black on cyan"))
        else:
            parts.append(Text(label, style="cyan"))
        parts.append(Text("  "))
    line = Text()
    for p in parts:
        line.append_text(p)
    return Panel(Align.left(line), title="DHCP Monitor", style="bold")


def render_footer(state: AppState) -> Panel:
    keys = [
        ("1/2/3", "pestaña"),
        ("r", "refrescar"),
        ("p", "pausar" + (" *" if state.paused else "")),
        ("f", "filtro leases"),
        ("c", "limpiar eventos"),
        ("d", "volcar pestaña"),
        ("q", "salir"),
    ]
    line = Text()
    for k, desc in keys:
        line.append(f"  {k} ", style="bold cyan")
        line.append(desc, style="white")
    if state.last_message and (time.time() - state.last_message_ts) < 6.0:
        line.append(f"   ✔ {state.last_message}", style="green")
    if state.last_error:
        line.append(f"   ⚠ {state.last_error}", style="red")
    return Panel(Align.left(line), style="dim")


def build_layout(state: AppState) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )
    layout["header"].update(render_header(state))
    layout["footer"].update(render_footer(state))
    if state.active_tab == 0:
        layout["body"].update(render_tab1(state))
    elif state.active_tab == 1:
        layout["body"].update(render_tab2(state))
    else:
        layout["body"].update(render_tab3(state))
    return layout


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="TUI de monitoreo isc-dhcp-server")
    ap.add_argument("--config-path", default=DEFAULT_CONFIG)
    ap.add_argument("--leases-path", default=DEFAULT_LEASES)
    ap.add_argument("--iface", default=None, help="interfaz para sniffer scapy (default: todas)")
    ap.add_argument("--no-sniffer", action="store_true")
    ap.add_argument("--no-journal", action="store_true")
    ap.add_argument("--refresh", type=float, default=2.0)
    args = ap.parse_args(argv)

    state = AppState(
        config_path=args.config_path,
        leases_path=args.leases_path,
        is_root=(os.geteuid() == 0),
    )

    # Initial config parse
    try:
        state.config = parse_dhcpd_config(args.config_path)
    except Exception as exc:
        state.last_error = f"config: {exc}"
        state.config = DhcpConfig()

    threads: list[threading.Thread] = []

    leases_thread = LeasesWatcher(state)
    leases_thread.start()
    threads.append(leases_thread)

    if not args.no_journal and state.is_root:
        jt = JournalTailer(state)
        jt.start()
        threads.append(jt)

    if not args.no_sniffer and state.is_root:
        sn = DhcpSniffer(state, args.iface)
        sn.start()
        threads.append(sn)

    def _signal_handler(_signum, _frame):
        state.quit_event.set()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    # Put stdin into cbreak from the main thread so keystrokes are readable
    # one at a time without waiting for newline. Done here (not in a worker
    # thread) to avoid races with rich.live's screen mode.
    fd = -1
    old_termios = None
    if sys.stdin.isatty():
        try:
            fd = sys.stdin.fileno()
            old_termios = termios.tcgetattr(fd)
            tty.setcbreak(fd)
        except (termios.error, OSError, ValueError):
            old_termios = None
            fd = -1

    console = Console()
    refresh_per_second = max(1.0, min(10.0, args.refresh))
    refresh_interval = 1.0 / refresh_per_second
    try:
        with Live(build_layout(state), console=console, refresh_per_second=refresh_per_second,
                  screen=True, redirect_stdout=False, redirect_stderr=False) as live:
            while not state.quit_event.is_set():
                live.update(build_layout(state))
                # Wait up to one refresh period for a keystroke; redraw on timeout
                if fd >= 0:
                    try:
                        r, _, _ = select.select([fd], [], [], refresh_interval)
                    except (OSError, ValueError):
                        r = []
                    if r:
                        try:
                            data = os.read(fd, 64)
                        except OSError:
                            data = b""
                        for b in data:
                            if 0 < b < 128:
                                _handle_key(state, chr(b))
                else:
                    state.quit_event.wait(refresh_interval)
    finally:
        state.quit_event.set()
        if old_termios is not None and fd >= 0:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_termios)
            except termios.error:
                pass
        for t in threads:
            t.join(timeout=2.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
