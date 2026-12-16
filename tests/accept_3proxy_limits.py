"""Opt-in root acceptance on a disposable VPS with this socks5.py installed.

Run python3 -IB tests/accept_3proxy_limits.py --lab PORT1 PORT2.
Both ports must be unused. Creates two short-lived lab nodes and retains them
for inspection. The 512-session check uses only a private network namespace.
"""
import argparse
import contextlib
import os
from pathlib import Path
import resource
import runpy
import secrets
import socket
import subprocess
import ssl
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CORE = Path("/usr/local/lib/socks5-manager/socks5.py")


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def method(port):
    client = socket.create_connection(("127.0.0.1", port), timeout=3)
    client.sendall(b"\x05\x01\x02")
    return client


def read(sock, size):
    return sock.recv(size, socket.MSG_WAITALL)


def connect(client, node):
    user, password = (node[k].encode() for k in ("username", "password"))
    check(read(client, 2) == b"\x05\x02", "method")
    client.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
    check(read(client, 2) == b"\x01\x00", "login")
    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("1.1.1.1") + b"\x01\xbb")
    check(read(client, 10)[:2] == b"\x05\x00", "CONNECT")


def boundary(core, port):
    check(not os.path.samefile("/proc/1/ns/net", "/proc/self/ns/net"), "requires unshare -n")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "1.1.1.1/32", "dev", "lo"], check=True)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 4096), hard))
    node = core["resolve_node"](str(port))
    core["verify_proxycfg"](node)
    # Use the generated configuration with only the outbound device changed.
    config = core["proxy_config"](node, {"wan_if": "lo"})
    check("maxconn 512\n" in config and "connlim " not in config, "unexpected defaults")
    with tempfile.TemporaryDirectory() as tmp, socket.create_server(("1.1.1.1", 443)) as endpoint:
        endpoint.settimeout(3)
        cfg = Path(tmp) / "local.cfg"
        cfg.write_text(config)
        with subprocess.Popen([core["BIN"], str(cfg)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proxy:
            try:
                time.sleep(.3)
                with contextlib.ExitStack() as stack:
                    for i in range(512):
                        client = stack.enter_context(method(port))
                        connect(client, node)
                        server = stack.enter_context(endpoint.accept()[0])
                        server.settimeout(2)
                        client.sendall(b"test")
                        check(read(server, 4) == b"test", "forwarding")
                    queued = stack.enter_context(method(port))
                    queued.settimeout(.3)
                    try:
                        queued.recv(2)
                    except TimeoutError:
                        pass
                    else:
                        raise RuntimeError("513th session was not queued")
                    client.close()
                    server.close()
                    queued.settimeout(3)
                    connect(queued, node)
                    with endpoint.accept()[0] as peer:
                        peer.sendall(b"ok")
                        check(read(queued, 2) == b"ok", "queue did not drain")
                    print("PASS 512 live CONNECT sessions, 513 queued then served after one close")
            finally:
                proxy.terminate()


def service_state(core, node):
    unit = core["service"](node)
    props = subprocess.check_output(["systemctl", "show", unit, "-p", "MainPID", "-p", "InvocationID"])
    check(b"MainPID=0\n" not in props, "inactive unit")
    return props, core["proxycfg"](node["id"]).read_bytes()


def lab(core, ports):
    check(len(set(ports)) == 2 and all(40000 <= p <= 50050 for p in ports), "two different test ports required")
    check(not any(n["port"] in ports for n in core["nodes"]()), "port already assigned")
    nodes = []
    for port in ports:
        tag = "accept-" + secrets.token_hex(8)
        subprocess.run(["socks5", "add", "--seconds", "3600", "--port", str(port), "--id", tag],
                       check=True, stdout=subprocess.DEVNULL)
        node = core["node"](tag)
        check(node["port"] == port and core["limits"](node) ==
              dict(connections=0, connection_rate=0, maxconn=512), "new node")
        core["socks_handshake"](node)
        nodes.append(node)
    target, other = nodes
    subprocess.run(["unshare", "-n", sys.executable, "-IB", __file__, "--boundary", str(ports[0])], check=True)
    a, b = (service_state(core, n) for n in nodes)
    cmd = ["limits-set", target["id"], "--connections", "8", "--rate", "300", "--maxconn", "32", "--confirm"]
    with method(other["port"]) as held:
        connect(held, other)
        with ssl.create_default_context().wrap_socket(held, server_hostname="one.one.one.one") as stream:
            subprocess.run(["socks5", *cmd], check=True)
            stream.sendall(b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n")
            check(b"200" in stream.recv(120), "control socket interrupted")
    changed = core["node"](target["id"])
    c = service_state(core, changed)
    check(c[0] != a[0] and c[1] != a[1] and b == service_state(core, other), "restart scope")
    check(core["limits"](changed) == dict(connections=8, connection_rate=300, maxconn=32), "custom limits")
    core["socks_handshake"](changed)
    print("PASS target changed, control PID, invocation, config and socket unchanged")

    class Injected(Exception):
        pass

    def fail_after_connect(node):
        core["socks_handshake"](node)
        check(service_state(core, node)[1] == a[1], "default config not installed")
        raise Injected()

    # Inject only after a real restart and a successful public CONNECT.
    globals_ = core["set_limits"].__globals__
    original = globals_["socks_handshake"]
    globals_["socks_handshake"] = fail_after_connect
    try:
        core["operate"](core["parser"]().parse_args(["limits-set", target["id"], "--defaults", "--confirm"]))
    except Injected:
        pass
    else:
        raise RuntimeError("injection missed")
    finally:
        globals_["socks_handshake"] = original
    check(core["node"](target["id"]) == changed and service_state(core, changed)[1] == c[1], "rollback")
    check(b == service_state(core, other), "control service changed")
    for n in (changed, other):
        core["verify_proxycfg"](n)
        core["socks_handshake"](n)
    print("PASS rollback: metadata, config, other service and both authenticated CONNECTs")

    def quota(action, value):
        subprocess.run(["socks5", action, target["id"], value, "--confirm-reset"], check=True)

    quota("pq-set", "1")
    quota("pq-remaining", "0")
    try:
        frozen = service_state(core, target)
        result = subprocess.run(["socks5", "limits-set", target["id"], "--defaults", "--confirm"],
                                capture_output=True, text=True, timeout=15)
        check(result.returncode and "耗尽" in result.stderr, "wrong refusal reason")
        check(frozen == service_state(core, target), "zero quota edit restarted the service")
        check("limit_pending" not in core["node"](target["id"]), "stranded limit transaction")
    finally:
        quota("pq-remaining", "0.0078125")
    check(core["node"](target["id"])["quota"]["saved"] == 1024**3 - 8 * 1024**2, "8 MiB balance")
    core["socks_handshake"](changed)
    check(b == service_state(core, other), "control service changed")
    print("PASS zero quota refused before restart, 8 MiB restored and authenticated CONNECT succeeded")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--lab", nargs=2, type=int)
    group.add_argument("--boundary", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    check(os.geteuid() == 0 and CORE.read_bytes() == (ROOT / "socks5.py").read_bytes(), "installed version")
    manager = runpy.run_path(str(CORE))
    if args.lab:
        lab(manager, args.lab)
    else:
        boundary(manager, args.boundary)
