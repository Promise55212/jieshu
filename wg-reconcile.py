#!/usr/bin/env python3
"""Maintain one jieshu WireGuard interface and its independently managed peers."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote


WIREGUARD = Path("/etc/wireguard")
SYSTEMD = Path("/etc/systemd/system")
HELPER = Path("/usr/local/sbin/jieshu-wg")
RUN = Path("/run/jieshu-wg")
TIMER = "jieshu-wg-reconcile@{}.timer"
HANDSHAKE_MAX = 180
CACHE_MAX = 86400
PEER_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


class ConfigError(Exception):
    pass


def run(*args, check=True, timeout=5, data=None):
    result = subprocess.run(args, text=True, input=data, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # wg errors can quote configuration containing keys. Log the stage only.
        raise ConfigError(f"{args[0]} {args[1]} failed ({result.returncode})")
    return result


def output(*args):
    return run(*args).stdout.strip()


def read_secure(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ConfigError(f"unsafe file {path.name}")
        return handle.read()


def ensure_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ConfigError(f"unsafe directory {path}")


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file(path, data, mode=0o600, durable=True):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            if durable:
                os.fsync(handle.fileno())
        os.replace(name, path)
        if durable:
            sync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def write_json(path, data, durable=True):
    write_file(path, json.dumps(data, sort_keys=True) + "\n", durable=durable)


def read_json(path, default=None):
    try:
        return json.loads(read_secure(path))
    except FileNotFoundError:
        if default is None:
            raise
        return default


def validate_name(name):
    if not PEER_NAME.fullmatch(name) or name in (".", ".."):
        raise ConfigError("invalid peer name")
    return name


def validate_key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ConfigError("invalid WireGuard key") from None
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode() != value:
        raise ConfigError("invalid WireGuard key")
    return value


def valid_ip(value, *, resolved=False):
    addr = ipaddress.IPv4Address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local:
        raise ValueError("invalid IPv4 endpoint")
    if addr == ipaddress.IPv4Address("255.255.255.255") or (resolved and not addr.is_global):
        raise ValueError("invalid IPv4 endpoint")
    return str(addr)


def parse_endpoint(endpoint):
    if not endpoint:
        return "", 0
    host, sep, port = endpoint.rpartition(":")
    if not sep or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError("invalid endpoint port")
    host = (host[:-1] if host.endswith(".") else host).lower()
    try:
        return valid_ip(host), int(port)
    except ValueError:
        if (len(host) > 253 or "." not in host or host.replace(".", "").isdigit()
                or not all(HOST_LABEL.fullmatch(label) for label in host.split("."))):
            raise ConfigError("invalid IPv4 endpoint or domain") from None
    return host, int(port)


def config_sections(data):
    """Return the original interface text and parsed peer sections."""
    interface = []
    peers = []
    block = None
    for raw in data.splitlines(keepends=True):
        line = raw.partition("#")[0].strip()
        if line.lower() == "[peer]":
            block = {}
            peers.append(block)
            continue
        if block is None:
            interface.append(raw)
            continue
        if line:
            key, sep, value = line.partition("=")
            key = key.strip().lower()
            if not sep or key not in {"publickey", "presharedkey", "allowedips",
                                      "endpoint", "persistentkeepalive"} or key in block:
                raise ConfigError("unknown or repeated field in legacy peer")
            block[key] = value.strip()
    return "".join(interface).rstrip() + "\n", peers


def fields(text):
    return dict((key.strip().lower(), value.strip())
                for line in text.splitlines()
                for key, sep, value in [line.partition("#")[0].partition("=")] if sep)


def peer_from_fields(config, role, address):
    pub = validate_key(config.get("publickey", ""))
    psk = config.get("presharedkey", "")
    if psk:
        validate_key(psk)
    allowed = ipaddress.IPv4Network(config.get("allowedips", ""))
    if role == "exit":
        net = address.network
        if (allowed.prefixlen != 32 or not allowed.subnet_of(net)
                or allowed.network_address in (address.ip, net.network_address, net.broadcast_address)):
            raise ConfigError("peer address must be an unused host /32 in the exit subnet")
    elif allowed != ipaddress.IPv4Network("0.0.0.0/0"):
        raise ConfigError("VPS gateway requires AllowedIPs = 0.0.0.0/0")
    host, port = parse_endpoint(config.get("endpoint", ""))
    keepalive = config.get("persistentkeepalive", "off").lower()
    keepalive = 0 if keepalive == "off" else int(keepalive)
    if not 0 <= keepalive <= 65535:
        raise ConfigError("invalid persistent keepalive")
    return dict(key=pub, psk=psk, allowed=str(allowed), host=host, port=port, keepalive=keepalive)


def validate_peers(peers, role):
    keys, addresses = set(), set()
    if role == "vps" and len(peers) > 1:
        raise ConfigError("VPS interface supports one default gateway")
    for peer in peers.values():
        if peer["key"] in keys or peer["allowed"] in addresses:
            raise ConfigError("duplicate public key or AllowedIPs")
        keys.add(peer["key"])
        addresses.add(peer["allowed"])


class Interface:
    def __init__(self, name):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name) or name in (".", ".."):
            raise ConfigError("invalid interface name")
        self.name = name
        self.conf = WIREGUARD / f"{name}.conf"
        self.env = WIREGUARD / f"{name}.env"
        self.legacy = WIREGUARD / f"{name}-peers.d"
        self.directory = WIREGUARD / f"{name}.jieshu"
        self.state_path = self.directory / "state.json"
        self.cache_path = self.directory / "confirmed.json"
        self.local_path = RUN / f"{name}.json"
        self.unit = f"wg-quick@{name}.service"
        self.timer = TIMER.format(name)
        self.dropin = SYSTEMD / f"{self.unit}.d" / "30-jieshu-peers.conf"

    @contextmanager
    def lock(self, role, *, wait=0):
        prefix = "vr-wg-exit" if role == "exit" else "vr-vpswg"
        fd = os.open(f"/run/lock/{prefix}-{self.name}.lock",
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        deadline = time.monotonic() + wait
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            yield
        finally:
            os.close(fd)

    def state(self):
        ensure_dir(self.directory)
        state = read_json(self.state_path)
        if state.get("version") != 1 or state.get("role") not in {"exit", "vps"}:
            raise ConfigError("unsupported state format")
        return state

    def wg(self, kind):
        return output("wg", "show", self.name, kind)

    def wg_set(self, *args, data=None):
        run("wg", "set", self.name, *args, data=data)

    def device(self):
        return Path(f"/sys/class/net/{self.name}").exists()

    def verify_owner(self, state):
        if self.wg("public-key") != state["identity"]:
            raise ConfigError("live WireGuard identity differs from the managed interface")


def install():
    service = """[Unit]
Description=Reconcile WireGuard peers and interface %i
After=local-fs.target network.target
ConditionPathExists=/etc/wireguard/%i.jieshu/state.json

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/jieshu-wg reconcile %i
TimeoutStartSec=75
"""
    timer = """[Unit]
Description=Check WireGuard interface and peers %i

[Timer]
OnBootSec=10s
OnUnitInactiveSec=15s
AccuracySec=1s
RandomizedDelaySec=2s

[Install]
WantedBy=timers.target
"""
    write_file(HELPER, Path(__file__).read_text(encoding="utf-8"), 0o755)
    for suffix, data in (("service", service), ("timer", timer)):
        write_file(SYSTEMD / f"jieshu-wg-reconcile@.{suffix}", data, 0o644)
    run("systemctl", "daemon-reload", timeout=15)


def legacy_names(interface):
    if not interface.legacy.exists():
        return {}
    ensure_dir(interface.legacy)
    return {fields(read_secure(file)).get("publickey"): validate_name(file.stem)
            for file in sorted(interface.legacy.glob("*.peer"))}


def retire_legacy_timers(interface):
    # Older installers placed the per-peer instances here using systemd-escape.
    for timer in (SYSTEMD / "timers.target.wants").glob(f"vr-wg-{interface.name}-peer-probe@*.timer"):
        run("systemctl", "disable", "--now", timer.name, timeout=15)


def migrate(interface, role, drop, observe):
    with interface.lock(role, wait=15):
        if interface.state_path.exists():
            state = interface.state()
            if state["role"] != role or drop:
                raise ConfigError("interface already managed; use peer commands to change its configuration")
            print(f"{interface.name} already managed as {role}")
            return
        original = read_secure(interface.conf)
        base, blocks = config_sections(original)
        config = fields(base)
        address = ipaddress.IPv4Interface(config.get("address", ""))
        if role == "exit" and (address.network.prefixlen != 24 or config.get("table", "auto") != "auto"):
            raise ConfigError("exit migration requires a directly connected /24 and Table=auto")
        if role == "vps" and config.get("table") != "off":
            raise ConfigError("VPS migration requires Table=off")
        if config.get("saveconfig", "false").lower() != "false":
            raise ConfigError("turn off SaveConfig before migration")
        identity = run("wg", "pubkey", data=validate_key(config.get("privatekey", "")) + "\n").stdout.strip()
        names = legacy_names(interface) if role == "exit" else {}
        peers = {}
        for index, block in enumerate(blocks, start=1):
            peer = peer_from_fields(block, role, address)
            name = names.get(peer["key"], f"legacy-{index}") if role == "exit" else "gateway"
            if name in peers:
                raise ConfigError("duplicate legacy peer name")
            peers[name] = peer
        validate_peers(peers, role)
        retired = []
        for name in drop:
            name = validate_name(name)
            if name not in peers:
                raise ConfigError(f"unknown retirement peer {name}")
            retired.append(peers.pop(name)["key"])
        state = dict(version=1, role=role, identity=identity, address=str(address),
                     peers=peers, retired=retired, maintenance=False)
        if interface.device():
            interface.verify_owner(state)
            live = set(interface.wg("peers").splitlines())
            expected = {p["key"] for p in peers.values()} | set(retired)
            if not live <= expected:
                raise ConfigError("unrecorded live peers; reconcile legacy config before migration")
            if "mtu" not in config:
                mtu = Path(f"/sys/class/net/{interface.name}/mtu").read_text().strip()
                base = re.sub(r"(?im)^\[Interface\][ \t]*$", f"[Interface]\nMTU = {int(mtu)}", base, count=1)
        print(f"{interface.name} {role} peers={len(peers)} retire={len(retired)}")
        if observe:
            return
        if not HELPER.is_file():
            raise ConfigError("run wg-reconcile.py install first")
        ensure_dir(interface.directory)
        backup = interface.directory / "legacy.conf"
        if not backup.exists():
            write_file(backup, original)
        # Enable the runner before publishing state. A pending migration after
        # power loss is completed by the runner, including the base config.
        write_file(interface.directory / "base.conf", base)
        ensure_dir(interface.dropin.parent)
        write_file(interface.dropin, f"""[Service]
ExecReload=
ExecReload={HELPER} reconcile %i --no-repair
TimeoutStartSec=20
Environment=WG_ENDPOINT_RESOLUTION_RETRIES=0
""", 0o644)
        run("systemctl", "daemon-reload", timeout=15)
        run("systemctl", "enable", "--now", interface.timer, timeout=25)
        write_json(interface.state_path, state)
        write_file(interface.conf, base)
    reconcile(interface)
    if role == "exit":
        retire_legacy_timers(interface)


def read_wg_map(interface, kind):
    return {key: value.strip() for line in interface.wg(kind).splitlines()
            for key, sep, value in [line.partition("\t")] if sep}


def is_fresh(stamp, now, maximum=HANDSHAKE_MAX):
    return 0 < int(stamp) <= now and now - int(stamp) <= maximum


def resolve(peer, local_addr):
    host = peer["host"]
    if not host:
        return []
    try:
        addresses = [valid_ip(host)]
    except ValueError:
        try:
            result = run("getent", "ahostsv4", host, check=False, timeout=2)
        except subprocess.TimeoutExpired:
            return []
        addresses = []
        for line in result.stdout.splitlines():
            try:
                addresses.append(valid_ip(line.split()[0], resolved=True))
            except (ValueError, IndexError):
                continue
    return [f"{ip}:{peer['port']}" for ip in dict.fromkeys(addresses) if ip != local_addr][:4]


def start_missing(interface, state, transient):
    if interface.device():
        interface.verify_owner(state)
        return True
    if output("systemctl", "show", "--property=UnitFileState", "--value", interface.unit) != "enabled":
        return False
    now = time.monotonic()
    if now < transient.get("start_after", 0):
        return False
    attempts = min(5, transient.get("start_attempts", 0) + 1)
    transient.update(start_after=now + 15 * 2 ** (attempts - 1), start_attempts=attempts)
    active = run("systemctl", "is-active", "--quiet", interface.unit, check=False).returncode == 0
    if active:
        # wg-quick down may fail if an external operation removed the device.
        run("systemctl", "stop", interface.unit, check=False, timeout=25)
    run("systemctl", "reset-failed", interface.unit, check=False)
    run("systemctl", "start", interface.unit, check=False, timeout=25)
    if interface.device():
        interface.verify_owner(state)
        transient.pop("start_after", None)
        transient.pop("start_attempts", None)
        return True
    return False


def apply_identity(interface, peer, allowed, keepalive, applied):
    key = peer["key"]
    args = []
    if allowed.get(key) != peer["allowed"]:
        args.extend(("allowed-ips", peer["allowed"]))
    if keepalive.get(key, "off").replace(" seconds", "") != str(peer["keepalive"] or "off"):
        args.extend(("persistent-keepalive", str(peer["keepalive"])))
    psk = None
    fingerprint = hashlib.sha256(peer["psk"].encode()).hexdigest() if peer["psk"] else ""
    if key not in allowed or applied.get(key) not in (None, fingerprint):
        if peer["psk"]:
            args.extend(("preshared-key", "/dev/stdin"))
            psk = peer["psk"] + "\n"
        elif key in applied and applied[key]:
            args.extend(("preshared-key", "/dev/null"))
    if args:
        interface.wg_set("peer", key, *args, data=psk)
    applied[key] = fingerprint


def follow_endpoint(interface, peer, status, confirmed, candidates, endpoint, stamp, now):
    clock = time.monotonic()
    fresh = is_fresh(stamp, now)
    pending = status.get("pending")
    if pending and (stamp > pending["before"] or endpoint != pending["endpoint"]):
        status.pop("pending")
        pending = None
    if fresh and not pending and endpoint != "(none)":
        if (confirmed.get("endpoint") != endpoint or now - confirmed.get("time", 0) > 1800):
            confirmed.update(endpoint=endpoint, time=now, host=peer["host"], port=peer["port"])
        status.update(state="healthy", attempts=0, next=0)
        return
    if not peer["host"]:
        status["state"] = "waiting_for_peer"
        return
    if clock < status.get("next", 0):
        return
    cache_age = now - confirmed.get("time", 0)
    if (confirmed.get("host") == peer["host"] and confirmed.get("port") == peer["port"]
            and 0 <= cache_age <= CACHE_MAX and confirmed.get("endpoint")):
        candidates = list(dict.fromkeys([*candidates, confirmed["endpoint"]]))
    if candidates:
        target = candidates[status.get("attempts", 0) % len(candidates)]
        if endpoint != target:
            interface.wg_set("peer", peer["key"], "endpoint", target)
            status["pending"] = dict(endpoint=target, before=stamp)
        status["state"] = "awaiting_handshake"
    else:
        status["state"] = "endpoint_unresolved"
    attempts = min(6, status.get("attempts", 0) + 1)
    status.update(attempts=attempts, next=clock + min(300, 15 * 2 ** (attempts - 1)))


def probe(interface, target):
    try:
        code = run("ping", "-n", "-q", "-c", "1", "-w", "1", "-I", interface.name, target,
                   check=False, timeout=2).returncode
        return {0: True, 1: False}.get(code)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def probe_peers(interface, state, transient, endpoints):
    if state["role"] != "exit":
        return
    # One short data probe per reachable peer. A send can trigger a handshake,
    # even if ICMP is filtered. Use a batch so unreachable peers don't serialize.
    disabled = state.get("probe_disabled", [])
    targets = [p["allowed"].split("/")[0] for name, p in state["peers"].items()
               if p["host"] and name not in disabled and endpoints.get(p["key"], "(none)") != "(none)"]
    schedule = transient["probe"]
    for target in schedule.keys() - set(targets):
        del schedule[target]
    now = time.monotonic()
    due = sorted((target for target in targets if schedule.get(target, 0) <= now),
                 key=lambda target: schedule.get(target, 0))[:20]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for target, _ in zip(due, pool.map(lambda target: probe(interface, target), due)):
            schedule[target] = time.monotonic() + 22


def reconcile(interface, no_repair=False):
    initial = interface.state()
    ensure_dir(RUN)
    try:
        with interface.lock(initial["role"], wait=4 if no_repair else 0):
            reconcile_locked(interface, no_repair)
    except BlockingIOError:
        if no_repair:
            raise ConfigError("WireGuard manager busy") from None


def reconcile_locked(interface, no_repair):
    state = interface.state()
    finish_initial_address(interface, state)
    base = read_secure(interface.directory / "base.conf")
    current = read_secure(interface.conf)
    if current != base:
        if current != read_secure(interface.directory / "legacy.conf"):
            raise ConfigError("managed base config changed outside jieshu-wg")
        write_file(interface.conf, base)
    if state["maintenance"]:
        return
    previous = read_json(interface.local_path, {})
    previous.setdefault("probe", {})
    previous.setdefault("peers", {})
    previous.setdefault("applied", {})
    try:
        if interface.device():
            interface.verify_owner(state)
        elif no_repair or not start_missing(interface, state, previous):
            return
        apply_peers(interface, state, previous)
    finally:
        write_json(interface.local_path, previous, durable=False)


def apply_peers(interface, state, transient):
    allowed = read_wg_map(interface, "allowed-ips")
    keepalive = read_wg_map(interface, "persistent-keepalive")
    endpoints = read_wg_map(interface, "endpoints")
    stamps = read_wg_map(interface, "latest-handshakes")
    for key in state["retired"]:
        if key in allowed:
            interface.wg_set("peer", key, "remove")
        transient["applied"].pop(key, None)
        transient["peers"].pop(key, None)
    old_confirmed = read_json(interface.cache_path, {})
    confirmed = {key: value.copy() for key, value in old_confirmed.items() if key not in state["retired"]}
    config_errors = []
    work = []
    now = int(time.time())
    for name, peer in state["peers"].items():
        key = peer["key"]
        status = transient["peers"].setdefault(key, {})
        spec = [peer["host"], peer["port"]]
        if status.get("spec") != spec:
            status.clear()
            status["spec"] = spec
        previous = status.get("state")
        try:
            apply_identity(interface, peer, allowed, keepalive, transient["applied"])
        except (ConfigError, subprocess.TimeoutExpired):
            status["state"] = "apply_failed"
            config_errors.append(name)
            if previous != status["state"]:
                print(f"{interface.name} peer={name} state=apply_failed", flush=True)
            continue
        endpoint = endpoints.get(key, "(none)")
        stamp = int(stamps.get(key, 0))
        work.append((name, peer, status, previous, endpoint, stamp))
    local_addr = str(ipaddress.IPv4Interface(state["address"]).ip)
    due = [(name, peer) for name, peer, status, _, endpoint, stamp in work
           if peer["host"] and not is_fresh(stamp, now) and time.monotonic() >= status.get("next", 0)]
    # Bound resolver time per sweep. Due peers left in this queue get the next sweep.
    due.sort(key=lambda pair: transient["peers"][pair[1]["key"]].get("next", 0))
    due = due[:12]
    with ThreadPoolExecutor(max_workers=4) as pool:
        answers = dict(zip((name for name, _ in due),
                           pool.map(lambda pair: resolve(pair[1], local_addr), due)))
    for name, peer, status, previous, endpoint, stamp in work:
        if peer["host"] and not is_fresh(stamp, now) and name not in answers:
            continue
        try:
            cache = confirmed.setdefault(peer["key"], {})
            follow_endpoint(interface, peer, status, cache, answers.get(name, []), endpoint, stamp, now)
        except (ConfigError, subprocess.TimeoutExpired):
            status["state"] = "apply_failed"
            config_errors.append(name)
        if previous != status.get("state"):
            print(f"{interface.name} peer={name} state={status.get('state')}", flush=True)
    confirmed = {key: entry for key, entry in confirmed.items() if entry}
    if confirmed != old_confirmed:
        write_json(interface.cache_path, confirmed)
    probe_peers(interface, state, transient, endpoints)
    if config_errors:
        raise ConfigError("peer apply failed: " + ", ".join(config_errors))


def settings(interface):
    return {key.upper(): value for key, value in fields(read_secure(interface.env)).items()}


def backfill_command(key, address, endpoint="-"):
    validate_key(key)
    address = str(ipaddress.IPv4Interface(address))
    if endpoint and endpoint != "-":
        parse_endpoint(endpoint)
    ref = quote(os.environ.get("JIESHU_WG_REF", "main"), safe="/")
    archive = shlex.quote(f"https://codeload.github.com/Promise55212/jieshu/tar.gz/{ref}")
    args = " ".join(f"'{value}'" for value in (key, address, endpoint) if value)
    # Old receivers can still be used by older NAT managers. The new line
    # refreshes the receiver only when it lacks automatic enrollment support.
    return (
        "( set -e; if ! grep -Fqx '# jieshu-wg-auto-backfill-v1' /usr/local/sbin/wg_nat_set_peer.sh 2>/dev/null "
        "|| ! test -x /usr/local/sbin/jieshu-wg; then "
        "umask 077; d=$(mktemp -d); trap 'rm -rf -- \"$d\"' EXIT; "
        "if ! command -v curl >/dev/null || ! command -v python3 >/dev/null; then "
        "apt-get update; apt-get install -y ca-certificates curl python3; fi; "
        f"curl -fsSL {archive} -o \"$d/release.tgz\"; "
        "tar -xzf \"$d/release.tgz\" -C \"$d\" --strip-components=1 --wildcards -- '*/vpswg.sh' '*/wg-reconcile.py'; "
        "bash \"$d/vpswg.sh\"; install -m 700 \"$d/vpswg.sh\" \"$d/wg-reconcile.py\" /root/; fi; "
        f"/usr/local/sbin/wg_nat_set_peer.sh {args} )"
    )


def active_nat_endpoint(interface):
    listen_port = fields(read_secure(interface.directory / "base.conf")).get("listenport")
    if not listen_port or not listen_port.isdigit() or not 1 <= int(listen_port) <= 65535:
        raise ConfigError("VPS-initiated mode needs a fixed NAT ListenPort")
    endpoint = os.environ.get("WG_NAT_ENDPOINT")
    if endpoint:
        host, port = parse_endpoint(endpoint)
        return f"{host}:{port}"
    routes = json.loads(output("ip", "-j", "-4", "route", "get", "1.1.1.1"))
    try:
        host = valid_ip(routes[0].get("prefsrc", ""), resolved=True)
    except (ValueError, IndexError):
        host = valid_ip(output("curl", "-4fsS", "--max-time", "4", "https://api.ipify.org"), resolved=True)
    return f"{host}:{listen_port}"


@contextmanager
def vless_temp_lock():
    directory = Path("/run/vless-reality")
    ensure_dir(directory)
    fd = os.open(directory / "temp.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        deadline = time.monotonic() + 120
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ConfigError("VLESS node manager is busy") from None
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


def assign_initial_address(interface, state, desired):
    """Repair only the peer-less VPS placeholders produced by older installers."""
    if state["peers"] or state["maintenance"] or (interface.device() and interface.wg("peers")):
        raise ConfigError("address change requires a coordinated interface reconfiguration")
    if desired.network.prefixlen != 24 or desired.ip in (desired.network.network_address, desired.network.broadcast_address):
        raise ConfigError("NAT must assign a host address in a /24")
    for path in Path("/var/lib/vless-reality/temp").glob("*.env"):
        meta = fields(read_secure(path))
        if meta.get("landing") == "nat" and meta.get("wg_if") == interface.name:
            raise ConfigError("VLESS nodes already reference this interface")
    for link in json.loads(output("ip", "-j", "-4", "addr", "show")):
        if any(addr.get("local") == str(desired.ip) for addr in link.get("addr_info", [])):
            raise ConfigError("assigned WireGuard address is already in use locally")
    state["initial_address_from"] = state["address"]
    state["address"] = str(desired)


def finish_initial_address(interface, state):
    previous = state.get("initial_address_from")
    if not previous:
        return
    desired = state["address"]
    base_path = interface.directory / "base.conf"
    base = read_secure(base_path)
    if fields(base).get("address") not in (previous, desired):
        raise ConfigError("unexpected VPS base address during enrollment")
    old_base = re.sub(r"(?im)^([ \t]*Address[ \t]*=[ \t]*)[^\r\n]+$",
                      lambda m: m[1] + previous, base, count=1)
    new_base = re.sub(r"(?im)^([ \t]*Address[ \t]*=[ \t]*)[^\r\n]+$",
                      lambda m: m[1] + desired, base, count=1)
    if read_secure(interface.conf) not in (base, old_base, new_base):
        raise ConfigError("managed interface changed during enrollment")
    env = read_secure(interface.env)
    if fields(env).get("wg_addr") not in (previous, desired):
        raise ConfigError("unexpected VPS environment address during enrollment")
    if interface.device():
        interface.verify_owner(state)
        current = output("ip", "-4", "-o", "address", "show", "dev", interface.name).split()
        if previous in current:
            run("ip", "-4", "address", "del", previous, "dev", interface.name)
        run("ip", "-4", "address", "replace", desired, "dev", interface.name)
    write_file(interface.env, re.sub(r"(?m)^WG_ADDR=.*$", f"WG_ADDR={desired}", env, count=1))
    write_file(base_path, new_base)
    write_file(interface.conf, new_base)
    del state["initial_address_from"]
    write_json(interface.state_path, state)


def check_selected_peer(peer, args):
    expected = getattr(args, "expect_key", None)
    if expected is not None and (peer is None or peer["key"] != expected):
        raise ConfigError("Peer 已被替换或删除，请重新选择。")


def change_peer(interface, args):
    current = interface.state()
    node_lock = vless_temp_lock() if args.action == "gateway" else nullcontext()
    with node_lock, interface.lock(current["role"], wait=15):
        state = interface.state()
        peers = state["peers"]
        role = state["role"]
        name = "gateway" if args.action == "gateway" else validate_name(args.name)
        old = peers.get(name)
        check_selected_peer(old, args)
        finish_initial_address(interface, state)
        previous = deepcopy(state)
        address = ipaddress.IPv4Interface(state["address"])
        cfg = settings(interface)
        enrollment_request = getattr(args, "enroll", False)
        backfill_endpoint = "-"
        if interface.device():
            interface.verify_owner(state)
        if args.action == "delete":
            if role != "exit" or not old:
                raise ConfigError("unknown exit peer")
            del peers[name]
        elif args.action == "add":
            if role != "exit":
                raise ConfigError("add is only for exit interfaces")
            if enrollment_request:
                validate_key(args.key)
                if old and old["key"] != args.key:
                    raise ConfigError("peer name belongs to a different public key")
                existing = next((peer for peer in peers.values() if peer["key"] == args.key), None)
                if existing:
                    endpoint = active_nat_endpoint(interface) if not existing["host"] else "-"
                    enrollment_receipt(state, existing, endpoint)
                    return
            used = {peer["allowed"] for peer in peers.values()}
            allowed = args.address or (old["allowed"] if old else "")
            if not allowed:
                allowed = next((f"{ip}/32" for ip in address.network.hosts()
                                if ip != address.ip and f"{ip}/32" not in used), "")
            if not args.endpoint:
                raise ConfigError("missing endpoint; use '-' for a roaming-only peer")
            if args.endpoint == "-":
                backfill_endpoint = active_nat_endpoint(interface)
            endpoint = "" if args.endpoint == "-" else f"{args.endpoint}:{args.port or cfg.get('WG_PORT', '51820')}"
            if enrollment_request and endpoint:
                host, port = parse_endpoint(endpoint)
                if any((peer["host"], peer["port"]) == (host, port) for peer in peers.values()):
                    raise ConfigError("endpoint belongs to a different public key")
            peers[name] = peer_from_fields(dict(publickey=args.key, endpoint=endpoint, allowedips=allowed,
                                                  persistentkeepalive=cfg.get("PERSISTENT_KEEPALIVE", "25"),
                                                  presharedkey=old["psk"] if old else ""), role, address)
        elif args.action == "gateway":
            if role != "vps":
                raise ConfigError("gateway is only for VPS interfaces")
            if args.address and ipaddress.IPv4Interface(args.address) != address:
                assign_initial_address(interface, state, ipaddress.IPv4Interface(args.address))
            endpoint = args.endpoint
            if endpoint is None:
                endpoint = f"{old['host']}:{old['port']}" if old and old["host"] else ""
            elif endpoint == "-":
                endpoint = ""
            peers[name] = peer_from_fields(dict(publickey=args.key, endpoint=endpoint, allowedips="0.0.0.0/0",
                                                  persistentkeepalive="25" if endpoint else "off",
                                                  presharedkey=old["psk"] if old else ""), role, address)
        validate_peers(peers, role)
        keys = {peer["key"] for peer in peers.values()}
        retired = set(state["retired"])
        if old and old["key"] not in keys:
            retired.add(old["key"])
        state["retired"] = sorted(retired - keys)
        state["probe_disabled"] = [name for name in state.get("probe_disabled", []) if name in peers]
        write_json(interface.state_path, state)
        enrollment = bool(state.get("initial_address_from"))
        finish_initial_address(interface, state)
        if interface.device() and not state["maintenance"]:
            ensure_dir(RUN)
            try:
                apply_change(interface, old, peers.get(name))
            except (ConfigError, OSError, subprocess.TimeoutExpired):
                if not enrollment:
                    write_json(interface.state_path, previous)
                    apply_change(interface, peers.get(name), old)
                raise
        if args.action == "add":
            if enrollment_request:
                enrollment_receipt(state, peers[name], backfill_endpoint)
            else:
                assigned = ipaddress.IPv4Network(peers[name]["allowed"]).network_address
                print(f"{name} {peers[name]['allowed']}")
                print("在对应 VPS 原样执行以下整行：")
                print(backfill_command(state["identity"], f"{assigned}/24", backfill_endpoint))
    run("systemctl", "start", "--no-block", f"jieshu-wg-reconcile@{interface.name}.service", check=False)


def enrollment_receipt(state, peer, endpoint):
    address = ipaddress.IPv4Network(peer["allowed"]).network_address
    print(json.dumps({"key": state["identity"], "address": f"{address}/24",
                      "endpoint": endpoint}))


def apply_change(interface, old, new):
    if old == new:
        return
    allowed = read_wg_map(interface, "allowed-ips")
    if old and (not new or old["key"] != new["key"]) and old["key"] in allowed:
        interface.wg_set("peer", old["key"], "remove")
    if new:
        apply_identity(interface, new, allowed, read_wg_map(interface, "persistent-keepalive"), {})


def peer_probe_command(interface, args):
    name = validate_name(args.name)
    with interface.lock("exit", wait=15):
        state = interface.state()
        if state["role"] != "exit" or name not in state["peers"]:
            raise ConfigError("unknown exit peer")
        peer = state["peers"][name]
        check_selected_peer(peer, args)
        disabled = set(state.get("probe_disabled", []))
        received = None
        if args.mode == "once":
            interface.verify_owner(state)
            received = probe(interface, peer["allowed"].split("/")[0])
        elif args.mode in ("enable", "disable"):
            if args.mode == "enable":
                disabled.discard(name)
            else:
                disabled.add(name)
            state["probe_disabled"] = sorted(disabled)
            write_json(interface.state_path, state)
        if args.json:
            print(json.dumps({"enabled": name not in disabled, "received": received}))
        else:
            print(f"{name} probe={'disabled' if name in disabled else 'enabled'}")


def legacy_config(interface):
    """Export a DNS-independent fallback using the current desired peers."""
    state = interface.state()
    with interface.lock(state["role"], wait=15):
        state = interface.state()
        base = read_secure(interface.directory / "base.conf")
        cached = read_json(interface.cache_path, {})
        parts = [base.rstrip()]
        now = int(time.time())
        for name, peer in state["peers"].items():
            lines = ["[Peer]", f"# name: {name}", f"PublicKey = {peer['key']}",
                     f"AllowedIPs = {peer['allowed']}", f"PersistentKeepalive = {peer['keepalive']}"]
            if peer["psk"]:
                lines.append(f"PresharedKey = {peer['psk']}")
            saved = cached.get(peer["key"], {})
            if (peer["host"] and saved.get("host") == peer["host"] and saved.get("port") == peer["port"]
                    and 0 <= now - saved["time"] <= CACHE_MAX):
                host, port = parse_endpoint(saved["endpoint"])
                lines.append(f"Endpoint = {valid_ip(host)}:{port}")
            elif peer["host"]:
                try:
                    address = valid_ip(peer["host"])
                except ValueError:
                    print(f"{name}: no authenticated endpoint; omitted from fallback endpoint list")
                else:
                    lines.append(f"Endpoint = {address}:{peer['port']}")
            parts.append("\n".join(lines))
        target = interface.directory / "rollback.conf"
        write_file(target, "\n\n".join(parts) + "\n")
        print(target)


def ready(interface, args):
    state = interface.state()
    if state["role"] != "vps" or state["maintenance"]:
        raise ConfigError("VPS WireGuard interface is not ready")
    gateway = state["peers"].get("gateway")
    if not gateway or not interface.device():
        raise ConfigError("VPS WireGuard gateway or device missing")
    run("systemctl", "is-active", "--quiet", interface.unit)
    interface.verify_owner(state)
    cfg = settings(interface)
    if any(int(cfg[field]) != value for field, value in (
            ("MARK", args.mark), ("TABLE_ID", args.table), ("RULE_PRIORITY", args.priority))):
        raise ConfigError("policy tuple differs from the guard configuration")
    stamp = read_wg_map(interface, "latest-handshakes").get(gateway["key"], 0)
    if not is_fresh(stamp, int(time.time()), args.max_age):
        raise ConfigError("expected gateway handshake missing or stale")
    if read_wg_map(interface, "allowed-ips").get(gateway["key"]) != gateway["allowed"]:
        raise ConfigError("expected gateway AllowedIPs missing")
    route = output("ip", "-4", "route", "get", "1.1.1.1", "mark", str(args.mark)).split()
    if "dev" not in route or route[route.index("dev") + 1] != interface.name:
        raise ConfigError("marked IPv4 route does not use WireGuard")
    run("/usr/local/sbin/wg_nat_guard.sh", "--check", interface.name, timeout=15)


def nat_proxy_config(source, target, mark):
    """Build a private runtime config; keep node identity and accounting files intact."""
    if not 1 <= mark <= 0xffffffff:
        raise ConfigError("invalid NAT proxy mark")
    config = json.loads(read_secure(source))
    outbounds = config["outbounds"]
    nat = next((item for item in outbounds if item.get("tag") == "nat"), {})
    if (nat.get("protocol") != "freedom"
            or nat.get("streamSettings", {}).get("sockopt", {}).get("mark") != mark):
        raise ConfigError("NAT proxy outbound is not marked as expected")
    if config.get("dns") or any(item.get("tag") == "jieshu-nat-dns-egress" for item in outbounds):
        raise ConfigError("custom NAT DNS config requires explicit migration")
    # Remote DoH goes through the router. Use IP literals so bootstrapping the
    # resolver never needs the VPS system resolver. ForceIPv4 prevents fallback
    # to system DNS when the tunnel or DoH fails.
    nat.setdefault("settings", {})["domainStrategy"] = "ForceIPv4"
    config["dns"] = {
        "tag": "jieshu-nat-dns",
        "queryStrategy": "UseIPv4",
        "servers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    }
    outbounds.append({
        "tag": "jieshu-nat-dns-egress", "protocol": "freedom",
        "settings": {"domainStrategy": "AsIs"},
        "streamSettings": {"sockopt": {"mark": mark}},
    })
    config.setdefault("routing", {}).setdefault("rules", []).insert(
        0, {"type": "field", "inboundTag": ["jieshu-nat-dns"], "outboundTag": "jieshu-nat-dns-egress"})
    write_json(target, config, durable=False)


def status(interface, *, as_json=False):
    state = interface.state()
    peer_states = read_json(interface.local_path, {}).get("peers", {}) if RUN.exists() else {}
    live = interface.device()
    if live and as_json:
        interface.verify_owner(state)
    endpoint = read_wg_map(interface, "endpoints") if live else {}
    stamp = read_wg_map(interface, "latest-handshakes") if live else {}
    if as_json:
        now = int(time.time())
        disabled = set(state.get("probe_disabled", []))
        peers = []
        for name, peer in sorted(state["peers"].items()):
            key = peer["key"]
            last = int(stamp.get(key, 0))
            repair = peer_states.get(key, {}).get("state")
            peers.append(dict(name=name, key=key, host=peer["host"], port=peer["port"],
                              allowed=peer["allowed"], actual=endpoint.get(key, "(none)"),
                              handshake=last, age=now - last if 0 < last <= now else None,
                              fresh=is_fresh(last, now), loaded=key in stamp,
                              repair=repair, probe=name not in disabled))
        print(json.dumps(dict(interface=interface.name, role=state["role"], address=state["address"],
                              maintenance=state["maintenance"], live=live, peers=peers)))
        return
    print(f"{interface.name} {state['role']} address={state['address']} maintained={state['maintenance']}")
    for name, peer in sorted(state["peers"].items()):
        key = peer["key"]
        desired = f"{peer['host']}:{peer['port']}" if peer["host"] else "roaming"
        print(f"{name} {peer['allowed']} desired={desired} endpoint={endpoint.get(key, '(none)')} "
              f"handshake={stamp.get(key, 0)} state={peer_states.get(key, {}).get('state', 'pending')}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("install")
    backfill = actions.add_parser("backfill-command")
    backfill.add_argument("key")
    backfill.add_argument("address")
    proxy = actions.add_parser("proxy-config")
    proxy.add_argument("source", type=Path)
    proxy.add_argument("target", type=Path)
    proxy.add_argument("mark", type=int)
    for action in ("migrate", "reconcile", "add", "delete", "gateway", "ready",
                   "status", "maintenance", "probe", "legacy-config"):
        command = actions.add_parser(action)
        command.add_argument("interface")
        if action == "migrate":
            command.add_argument("role", choices=("exit", "vps"))
            command.add_argument("--observe", action="store_true")
            command.add_argument("--drop", action="append", default=[])
        if action == "reconcile":
            command.add_argument("--no-repair", action="store_true")
        if action in ("add", "delete"):
            command.add_argument("name")
        if action in ("add", "delete", "probe"):
            command.add_argument("--expect-key", help=argparse.SUPPRESS)
        if action in ("status", "probe"):
            command.add_argument("--json", action="store_true")
        if action in ("add", "gateway"):
            command.add_argument("key")
            command.add_argument("--endpoint")
            command.add_argument("--address")
        if action == "add":
            command.add_argument("--port", type=int)
            command.add_argument("--enroll", action="store_true", help=argparse.SUPPRESS)
        if action == "ready":
            for key in ("mark", "table", "priority", "max_age"):
                command.add_argument(key, type=int)
        if action == "maintenance":
            command.add_argument("enabled", choices=("on", "off"))
        if action == "probe":
            command.add_argument("mode", choices=("once", "enable", "disable", "status"))
            command.add_argument("name")
    args = parser.parse_args()
    os.umask(0o077)
    if os.geteuid() != 0:
        raise ConfigError("run as root")
    if args.action == "install":
        install()
        return
    if args.action == "backfill-command":
        print(backfill_command(args.key, args.address))
        return
    if args.action == "proxy-config":
        nat_proxy_config(args.source, args.target, args.mark)
        return
    interface = Interface(args.interface)
    if args.action == "migrate":
        migrate(interface, args.role, args.drop, args.observe)
    elif args.action == "reconcile":
        reconcile(interface, args.no_repair)
    elif args.action in ("add", "delete", "gateway"):
        change_peer(interface, args)
    elif args.action == "status":
        status(interface, as_json=args.json)
    elif args.action == "ready":
        ready(interface, args)
    elif args.action == "probe":
        peer_probe_command(interface, args)
    elif args.action == "legacy-config":
        legacy_config(interface)
    elif args.action == "maintenance":
        with interface.lock(interface.state()["role"], wait=15):
            state = interface.state()
            state["maintenance"] = args.enabled == "on"
            write_json(interface.state_path, state)


if __name__ == "__main__":
    try:
        main()
    except (ConfigError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        # Do not include exception repr or process input where keys can appear.
        if isinstance(error, ConfigError):
            print(f"jieshu-wg: {error}", file=sys.stderr)
        else:
            print(f"jieshu-wg: {type(error).__name__}; check configuration and units", file=sys.stderr)
        sys.exit(1)
