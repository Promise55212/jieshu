#!/usr/bin/python3 -I
"""Local release selection and component orchestration for jieshu."""
import argparse
import ast
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path("/usr/local/lib/jieshu")
STATE = Path("/var/lib/jieshu")
BIN = Path("/usr/local/sbin")
WGS = Path("/etc/wireguard")
VLESS_STATE = Path("/var/lib/vless-reality")
MAIN = VLESS_STATE / "main/main.env"
SYSTEMD = Path("/etc/systemd/system")
LEGACY_VLESS_AUDIT = "8a4cfa521b24e68dfb0d7cf4bda8f808d16326ba8785312a65fe3fcd3a3cd4b4"
REPO = "https://raw.githubusercontent.com/Promise55212/jieshu"
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
       "HOME": "/root", "LANG": "C.UTF-8", "TERM": os.getenv("TERM", "dumb")}
COMPONENTS = {
    "vless": ("VLESS 主节点及临时节点", ("vless.sh",), MAIN),
    "wg-vps": ("VPS WireGuard", ("vpswg.sh", "wg-reconcile.py"), WGS / "wg-nat.conf"),
    "wg-tools": ("WG-NAT 临时节点", ("natjichang.sh",), BIN / "vless_mktemp_nat.sh"),
    "nat": ("WireGuard NAT 出口", ("nat.sh", "wg-reconcile.py"), WGS / "wg-exit.jieshu/state.json"),
    "socks5": ("SOCKS5 与访问审计", ("socks5-install.sh", "socks5.py", "socks5-audit.py", "socks5-traffic.py"),
               BIN / "socks5"),
    "vless-traffic": ("VLESS 每日流量", ("traffic.py",), Path("/etc/systemd/system/vless-traffic.timer")),
    "socks5-traffic": ("SOCKS5 每日流量", ("socks5-traffic.py",), Path("/etc/systemd/system/socks5-traffic.timer")),
    "vless-abuse": ("VLESS 滥用审计", ("vless-abuse.py",), BIN / "vless-abuse"),
    "portbw": ("portbw 端口限速", ("portbw-install.sh", "portbw.py", "portbw-tbf.service"), BIN / "portbw"),
}
DEPENDENCIES = {"wg-vps": ("vless",), "wg-tools": ("wg-vps",), "vless-abuse": ("vless",),
                "vless-traffic": ("vless",), "socks5-traffic": ("socks5",)}
XRAY_RELEASE = re.compile(r"v[0-9][A-Za-z0-9._-]*")


class Failure(Exception):
    pass


def run(*args, env=None, capture=False, check=True, timeout=None):
    result = subprocess.run([str(arg) for arg in args], env={**ENV, **(env or {})},
                            capture_output=capture, text=True, encoding="utf-8",
                            errors="replace", timeout=timeout)
    if check and result.returncode:
        if capture and result.stderr:
            print(result.stderr.strip(), file=sys.stderr)
        raise Failure(f"{Path(args[0]).name} 执行失败（退出码 {result.returncode}）")
    return result.stdout.strip() if capture and check else result


def read(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {} if default is None else default


def atomic(path, data, mode=0o600):
    fd, name = tempfile.mkstemp(prefix=".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def save(path, value):
    atomic(path, (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode())


def fields(path):
    try:
        with path.open(encoding="utf-8") as handle:
            return dict(line.rstrip("\n").split("=", 1) for line in handle
                        if re.match(r"^[A-Z][A-Z0-9_]*=", line))
    except FileNotFoundError:
        return {}


def host(value, domain=False):
    value = value.lower().rstrip(".")
    if not domain:
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            pass
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (len(value) > 253 or "." not in value or value.rsplit(".", 1)[1].isdigit()
            or not all(re.fullmatch(label, item) for item in value.split("."))):
        raise Failure("请输入有效公网域名" if domain else "端点需要有效域名或 IPv4")
    return value


def port(value):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise Failure("端口需为 1～65535")
    return int(value)


def key(value):
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", value):
        raise Failure("WireGuard 公钥格式无效")
    return value


def confirm(description):
    return input(f"{description} [y/N] ").strip().lower() in ("y", "yes")


def installed(which):
    return any(os.path.lexists(path) for path in (COMPONENTS[which][2], *{
        "nat": (WGS / "wg-exit.conf",), "wg-vps": (WGS / "wg-nat.conf",),
        "portbw": (Path("/etc/portbw/config.json"), Path("/usr/local/lib/portbw/portbw.py"),
                   Path("/etc/systemd/system/portbw-watch.service")),
    }.get(which, ())))


def unit_active(unit):
    return run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def ensure_iproute2():
    missing = [command for command in ("ip", "tc") if not shutil.which(command, path=ENV["PATH"])]
    if missing:
        run("apt-get", "update", "-o", "Acquire::Retries=3")
        run("apt-get", "install", "-y", "iproute2", env={"DEBIAN_FRONTEND": "noninteractive"})


def check_wg_network(interface, default_address):
    ensure_iproute2()
    address = fields(WGS / f"{interface}.env").get("WG_ADDR", default_address)
    wanted = ipaddress.IPv4Interface(address).network
    for device in json.loads(run("ip", "-j", "-4", "address", "show", capture=True)):
        if device["ifname"] == interface:
            continue
        for local in device.get("addr_info", []):
            connected = ipaddress.IPv4Interface(f"{local['local']}/{local['prefixlen']}").network
            if wanted.overlaps(connected):
                raise Failure(f"{interface} 网段 {wanted} 与其他接口 {device['ifname']} 的 {connected} 重叠。")


@contextmanager
def deployment_lock():
    with (STATE / "deploy.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Failure("已有安装、更新或回填任务运行中，请稍后重试。") from exc
        yield


def bootstrap_line(ref, *args):
    url = shlex.quote(f"{REPO}/{ref}/jieshu.sh")
    pinned = [] if ref == "main" else ["--ref", ref]
    arguments = " ".join(shlex.quote(str(item)) for item in (*pinned, *args))
    return ('( set -e; umask 077; f=$(mktemp); trap \'rm -f -- "$f"\' EXIT; '
            'if ! command -v curl >/dev/null || ! test -s /etc/ssl/certs/ca-certificates.crt; then '
            'apt-get update && apt-get install -y ca-certificates curl; fi; '
            f'curl --proto \'=https\' -fsSL --retry 3 {url} -o "$f"; bash "$f" {arguments} )')


def shell_payload(text, delimiter):
    # Use the same literal payloads as the component installers, without
    # executing their host provisioning or rebuilding live rules.
    matches = re.findall(rf"(?ms)^cat [^\n]+<<'{re.escape(delimiter)}'\n(.*?)^{re.escape(delimiter)}$", text)
    if len(matches) != 1:
        raise Failure(f"找不到唯一的发布内容：{delimiter}")
    return matches[0].encode()


def legacy_payloads(source):
    vless = (source / "vless.sh").read_text(encoding="utf-8")
    audit = shell_payload(vless, "__FINAL_AUDIT__")
    vless_files = {
        Path("/root/onekey_reality_ipv4.sh"): shell_payload(vless, "__FINAL_MAIN__"),
        Path("/root/vless_temp_audit_ipv4_all.sh"): audit,
        Path("/usr/local/lib/jieshu-portstate.py"): (source / "jieshu-portstate.py").read_bytes(),
    }
    paths = (BIN, SYSTEMD, Path("/usr/local/lib/vless-reality"), Path("/etc/tmpfiles.d"))
    audit_text = audit.decode()
    for path, delimiter in re.findall(r"(?m)^cat >'(/[^']+)' <<'([^']+)'$", audit_text):
        target = Path(path)
        if target.parent not in paths:
            raise Failure(f"VLESS 发布内容包含未知目标：{target}")
        vless_files[target] = shell_payload(audit_text, delimiter)
    required = ("vless_run_temp.sh", "vless_cleanup_one.sh", "vless_restore_all.sh", "vless_managed_watchdog.sh",
                "pq_save_state.sh", "iplimit_restore_all.sh")
    if not all(BIN / name in vless_files for name in required):
        raise Failure("发布内容缺少现有节点需要的生命周期脚本。")
    wg = (source / "vpswg.sh").read_text(encoding="utf-8")
    nat = (source / "natjichang.sh").read_text(encoding="utf-8")
    reconciler = (source / "wg-reconcile.py").read_bytes()
    installer = next((node for node in ast.parse(reconciler).body
                      if isinstance(node, ast.FunctionDef) and node.name == "install"), None)
    if installer is None:
        raise Failure("发布内容缺少 WireGuard 组件安装入口。")
    units = {node.targets[0].id: ast.literal_eval(node.value).encode()
             for node in installer.body if isinstance(node, ast.Assign)
             and isinstance(node.targets[0], ast.Name) and node.targets[0].id in {"service", "timer"}}
    if units.keys() != {"service", "timer"}:
        raise Failure("发布内容缺少 WireGuard 恢复单元。")
    return {
        "vless": vless_files,
        "wg-vps": {
            BIN / "wg_nat_guard.sh": shell_payload(wg, "WG_NAT_GUARD"),
            BIN / "wg_nat_set_peer.sh": shell_payload(wg, "SH_SET_PEER"),
            BIN / "wg_nat_healthcheck.sh": shell_payload(wg, "SH_HEALTH"),
            SYSTEMD / "wg-nat-guard@.service": shell_payload(wg, "WG_GUARD_SERVICE"),
            SYSTEMD / "wg-nat-guard@.timer": shell_payload(wg, "WG_GUARD_TIMER"),
            **{SYSTEMD / f"jieshu-wg-reconcile@.{name}": data for name, data in units.items()},
            BIN / "jieshu-wg": reconciler,
        },
        "wg-tools": {
            BIN / "vless_nat_preflight.sh": shell_payload(nat, "NAT_PREFLIGHT"),
            BIN / "vless_mktemp_nat.sh": shell_payload(nat, "__NAT_MKTEMP_FINAL__"),
        },
    }


def legacy_mode(path):
    executable = path.parent in (BIN, Path("/root")) or path.name in ("render_table.py", "jieshu-portstate.py")
    return 0o755 if executable else 0o644


@contextmanager
def legacy_vless_locks():
    # Follow the existing installer order for node data, quota, and IP slots.
    runtime = Path("/run/vless-reality")
    with (runtime / "temp.lock").open("a") as temp, (runtime / "portquota.lock").open("a") as quota, \
         (runtime / "iplimit.lock").open("a") as iplimit:
        for lock in (temp, quota, iplimit):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Deployment:
    def __init__(self):
        self.source = Path(__file__).resolve().parent
        self.ref = self.source.name
        self.pending = STATE / "pending.json"
        self.versions = STATE / "components.json"
        self.receipt = STATE / "wg-receipt.json"

    def script(self, name, *args, **kwargs):
        return run("bash", self.source / name, *args, **kwargs)

    def fingerprint(self, name):
        digest = hashlib.sha256()
        for path in COMPONENTS[name][1]:
            digest.update(path.encode() + b"\0")
            digest.update((self.source / path).read_bytes())
        return digest.hexdigest()

    def record(self, name, options=None):
        versions = read(self.versions)
        versions[name] = {"sha": self.ref, "fingerprint": self.fingerprint(name),
                          "options": options or versions.get(name, {}).get("options", {})}
        save(self.versions, versions)

    def publish(self, replace=False):
        entry = BIN / "jieshu"
        if os.path.lexists(entry):
            if not entry.is_symlink() or entry.resolve().parent.parent != ROOT / "releases":
                raise Failure("已有外部 jieshu 入口，请先核实归属。")
            if not replace:
                return
        BIN.mkdir(parents=True, exist_ok=True)
        candidate = BIN / (".jieshu-" + secrets.token_hex(8))
        program = self.source / "jieshu.py"
        program.chmod(0o755)
        try:
            candidate.symlink_to(program)
            os.replace(candidate, entry)
        finally:
            candidate.unlink(missing_ok=True)

    def plan(self, requested):
        needed = set()
        def include(name):
            for requirement in DEPENDENCIES.get(name, ()):
                include(requirement)
            needed.add(name)
        for name in requested:
            include(name)
        return [name for name in COMPONENTS if name in needed]

    def component(self, name, options, update=False):
        label, _, marker = COMPONENTS[name]
        old = read(self.versions).get(name, {})
        if installed(name) and old.get("fingerprint") == self.fingerprint(name):
            print(f"已是目标版本，跳过 {label}")
            return
        if installed(name) and not old and options.get("retry_component") != name:
            print(f"保留已有 {label}，此安装由独立入口管理。")
            return
        if options.get("plan_file"):
            options["retry_component"] = name
            save(self.pending, options)
        print(f"\n—— 安装或更新 {label} ——", flush=True)
        settings = old.get("options", {}).copy()
        if name == "vless":
            setup_main = not MAIN.is_file()
            version = options.get("xray_version") or ""
            if setup_main and (update or not XRAY_RELEASE.fullmatch(version)):
                raise Failure("首次 VLESS 安装缺少已固定的 Xray 版本，请核对主节点状态及安装计划。")
            common = read(self.versions).get("_vless-tools", {})
            if common.get("fingerprint") != self.fingerprint("vless") or not (BIN / "vless_mktemp.sh").exists():
                self.script("vless.sh", env={"JIESHU_MENU_INSTALL": "1"})
                versions = read(self.versions)
                versions["_vless-tools"] = {"fingerprint": self.fingerprint("vless")}
                save(self.versions, versions)
            if setup_main and not MAIN.is_file():
                run("bash", "/root/onekey_reality_ipv4.sh", "--setup-domain", options["domain"],
                    "--xray-version", version)
            if not unit_active("xray.service"):
                raise Failure("VLESS 主服务未运行，请检查 xray.service 后续办。")
            print("主节点链接见 /root/vless_reality_vision_url.txt，可通过菜单查看。")
        elif name == "wg-vps":
            if not (WGS / "wg-nat.conf").is_file():
                check_wg_network("wg-nat", "10.66.66.1/24")
            if options.get("wg_port"):
                settings["WG_PORT"] = str(options["wg_port"])
            self.script("vpswg.sh", env={**settings, "JIESHU_WG_REF": self.ref, "JIESHU_MENU_WG": "1"})
        elif name == "nat":
            if not (WGS / "wg-exit.jieshu/state.json").is_file():
                check_wg_network("wg-exit", "10.66.66.2/24")
            if options.get("wan"):
                settings["WAN_IF"] = options["wan"]
            if options.get("listen"):
                settings["WG_LISTEN_PORT"] = str(options["listen"])
            self.script("nat.sh", "init", env={**settings, "JIESHU_WG_REF": self.ref, "JIESHU_MENU_WG": "1"})
        elif name == "wg-tools":
            self.script("natjichang.sh")
        elif name == "socks5":
            flags = ["--wan-if", options["wan"]] if options.get("wan") else []
            self.script("socks5-install.sh", "update" if update else "install", *flags,
                        env={"AUTO_DEPS": "1", "JIESHU_MANAGED_SOCKS5": "1"})
        elif name == "vless-traffic":
            run("python3", "-I", self.source / "traffic.py", "--install")
        elif name == "socks5-traffic":
            run(BIN / "socks5-traffic", "--install")
        elif name == "vless-abuse":
            run("python3", "-I", "-c", "from zoneinfo import ZoneInfo; ZoneInfo('Asia/Shanghai')")
            data = (self.source / "vless-abuse.py").read_bytes()
            compile(data, "vless-abuse.py", "exec")
            atomic(BIN / "vless-abuse", data, 0o755)
        elif name == "portbw":
            ensure_iproute2()
            if installed(name):
                result = self.script("portbw-install.sh", "upgrade", check=False)
                if result.returncode:
                    raise Failure("portbw 更新未通过，请根据校验结果修复后续办，或取消此次更新。")
                self.record(name, settings)
                return
            flags = ["--iface", options["wan"]] if options.get("wan") else []
            self.script("portbw-install.sh", "check", *flags)
            self.script("portbw-install.sh", "install", *flags)
            self.script("portbw-install.sh", "verify")
        if not marker.exists():
            raise Failure(f"{label} 安装后缺少预期文件。")
        verify_unit = {"nat": "wg-quick@wg-exit.service", "wg-vps": "wg-nat-guard@wg-nat.timer",
                       "socks5": "socks5-watch.timer", "vless-traffic": "vless-traffic.timer",
                       "socks5-traffic": "socks5-traffic.timer"}.get(name)
        if verify_unit and not unit_active(verify_unit):
            raise Failure(f"{label} 安装后 {verify_unit} 未运行。")
        self.record(name, settings)

    def start(self, requested, domain="", options=None, update=False):
        with deployment_lock():
            if self.pending.exists():
                raise Failure("已有待完成计划。请选择续办，或明确取消计划。")
            steps = self.plan(requested)
            if not steps:
                raise Failure("没有选择组件。")
            options = dict(options or {})
            if "vless" in steps and not installed("vless") and not update:
                if not domain:
                    domain = fields(Path("/etc/default/vless-reality")).get("PUBLIC_DOMAIN", "").strip("'\"")
                domain = host(domain or input("VLESS 公网域名（请先手工设置 A 记录）: ").strip(), domain=True)
                requested_version = options.get("xray_version")
                if requested_version is None:
                    requested_version = input("Xray 核心版本（留空安装官方最新版）: ").strip()
                version = self.script("vless.sh", "--resolve-xray-version", capture=True,
                                      env={"XRAY_VERSION": requested_version.strip() or "latest"})
                if not XRAY_RELEASE.fullmatch(version):
                    raise Failure("Xray 版本解析未返回具体发布版本。")
                options["xray_version"] = version
            else:
                options.pop("xray_version", None)
            if options.get("endpoint"):
                host(options["endpoint"])
            if options.get("nat_endpoint"):
                validate_endpoint(options["nat_endpoint"])
            existing_gateway = read(WGS / "wg-nat.jieshu/state.json").get("peers", {}).get("gateway")
            plan = {**options, "ref": self.ref, "id": secrets.token_hex(12),
                    "steps": steps, "domain": domain, "update": update, "plan_file": True,
                    "wait_wg": "wg-vps" in steps and not existing_gateway and not update}
            save(self.pending, plan)
            self.continue_plan(plan)

    def continue_plan(self, plan):
        for name in plan["steps"]:
            if name == "wg-tools" and plan["wait_wg"]:
                continue
            self.component(name, plan, update=plan["update"])
            plan.pop("retry_component", None)
            save(self.pending, plan)
            if name == "wg-vps" and plan["wait_wg"]:
                self.print_nat_line(plan)
                return
        self.publish(replace=plan["update"])
        self.pending.unlink(missing_ok=True)
        print("\n本轮执行结束。用 jieshu 查看组件状态或继续管理。")

    def resume(self):
        plan = read(self.pending)
        if not plan:
            print("当前没有待续办计划。")
            return
        if plan["ref"] != self.ref:
            raise Failure("请选择菜单中的续办，使用计划原提交。")
        with deployment_lock():
            if not self.pending.exists():
                print("当前没有待续办计划。")
                return
            self.continue_plan(read(self.pending))

    def print_nat_line(self, plan):
        cfg = fields(WGS / "wg-nat.env")
        pub = key((WGS / "wg-nat.pub").read_text(encoding="ascii").strip())
        endpoint = plan.get("endpoint") or fields(MAIN).get("PUBLIC_DOMAIN", "")
        endpoint = "-" if plan.get("active") else host(endpoint)
        args = ["enroll", plan["id"], pub, endpoint, port(cfg["WG_PORT"])]
        if plan.get("nat_endpoint"):
            args.extend(("--nat-endpoint", plan["nat_endpoint"]))
        if plan.get("nat_listen"):
            args.extend(("--nat-listen", plan["nat_listen"]))
        print(f"\n【第 1 次复制】请在 NAT 出口机以 root 完整执行下行。提交 {self.ref}")
        print(bootstrap_line(self.ref, *args), flush=True)
        print("可现在离开本机。NAT 输出的下一行将完成回填，并续装所选组件。")

    def enroll(self, args):
        pub = key(args.vps_key)
        endpoint = "-" if args.endpoint == "-" else host(args.endpoint)
        if not re.fullmatch(r"[0-9a-f]{24}", args.plan_id):
            raise Failure("安装计划编号无效。")
        if args.nat_endpoint:
            validate_endpoint(args.nat_endpoint)
        with deployment_lock():
            self.prepare_exit(args.nat_listen)
            name = ("vps-" + hashlib.sha256(pub.encode()).hexdigest()[:16]
                    if endpoint == "-" else endpoint[:80])
            receipt = json.loads(run("python3", "-I", self.source / "wg-reconcile.py", "add", "wg-exit", name,
                                     pub, f"--endpoint={endpoint}", f"--port={port(args.port)}", "--enroll",
                                     env={"WG_NAT_ENDPOINT": args.nat_endpoint or ""}, capture=True))
            print(f"\nPeer 已登记，WG 地址 {receipt['address']}。")
            print("【第 2 次复制】请在原 VPS 上以 root 完整执行下行。")
            print(bootstrap_line(self.ref, "finish", args.plan_id, pub,
                                 receipt["key"], receipt["address"], receipt["endpoint"]), flush=True)

    def prepare_exit(self, listen):
        # Keep the initial install intent separate from a local component selection.
        # Once managed, NAT enrollment adds a peer online without an interface restart.
        intent_path = STATE / "nat-init.json"
        intent = read(intent_path)
        if not intent and (WGS / "wg-exit.jieshu/state.json").is_file():
            return
        if intent:
            if intent["ref"] != self.ref or intent["listen"] != listen:
                raise Failure("NAT 首次初始化尚未完成，请原样重试最初的第 1 条命令。")
        elif installed("nat"):
            raise Failure("发现未由 jieshu-wg 管理的出口，请使用现有独立流程接管。")
        else:
            save(intent_path, {"ref": self.ref, "listen": listen})
        self.component("nat", {"listen": listen, "retry_component": "nat"})
        intent_path.unlink(missing_ok=True)

    def finish(self, args):
        pub = key(args.vps_key)
        nat = key(args.nat_key)
        address = str(ipaddress.IPv4Interface(args.address))
        endpoint = validate_endpoint(args.endpoint)
        receipt = {"ref": self.ref, "id": args.plan_id, "vps": pub, "nat": nat,
                   "address": address, "endpoint": endpoint}
        if pub != (WGS / "wg-nat.pub").read_text(encoding="ascii").strip():
            raise Failure("回填命令属于另一台 VPS。")
        with deployment_lock():
            plan = read(self.pending)
            if not plan:
                if read(self.receipt) != receipt:
                    raise Failure("本机没有与该命令匹配的安装计划。")
                print("此回填已完成，复查健康状态。")
                self.health()
                return
            if plan["ref"] != self.ref or plan["id"] != args.plan_id:
                raise Failure("回填命令与本机待办计划不匹配。")
            self.apply_receipt(receipt)
            plan["wait_wg"] = False
            save(self.pending, plan)
            self.continue_plan(plan)

    def apply_receipt(self, receipt):
        state = read(WGS / "wg-nat.jieshu/state.json")
        gateway = state.get("peers", {}).get("gateway")
        if gateway:
            current = f"{gateway['host']}:{gateway['port']}" if gateway["host"] else "-"
            if (gateway["key"], state["address"], current) != (
                    receipt["nat"], receipt["address"], receipt["endpoint"]):
                raise Failure("现有网关与回填内容不同，保留现有网关。")
            run(BIN / "jieshu-wg", "reconcile", "wg-nat")
        else:
            run(BIN / "wg_nat_set_peer.sh", receipt["nat"], receipt["address"], receipt["endpoint"])
        self.health(attempts=4)
        save(self.receipt, receipt)

    def health(self, attempts=1):
        for attempt in range(attempts):
            result = run(BIN / "wg_nat_healthcheck.sh", check=False, timeout=45)
            if result.returncode == 0:
                return
            if attempt + 1 < attempts:
                print("等待 WireGuard 握手或出口恢复，稍后复查。", flush=True)
                time.sleep(4)
        raise Failure("仍在等待 WG-NAT 握手或出网通过。修复后原样重复第 2 条命令。")

    def status(self, render=None):
        versions = read(self.versions)
        pending = read(self.pending)
        rows = []
        print(f"\njieshu 提交 {self.ref}")
        for name, (label, _, _) in COMPONENTS.items():
            if installed(name):
                revision = versions.get(name, {}).get("sha", "")[:12]
                unit = {"vless": "xray.service", "nat": "wg-quick@wg-exit.service",
                        "wg-vps": "wg-quick@wg-nat.service", "vless-traffic": "vless-traffic.timer",
                        "socks5-traffic": "socks5-traffic.timer", "portbw": "portbw-tbf.service"}.get(name)
                if name == "portbw" and (BIN / "portbw").resolve() == Path("/usr/local/lib/portbw/portbw.py"):
                    unit = "portbw-watch.service"
                status = ("运行中" if unit_active(unit) else "未运行或待配置") if unit else "已安装"
                rows.append((label, status, revision or "独立安装"))
        if render:
            if rows:
                render(("组件", "状态", "安装版本"), rows)
            else:
                print("尚未安装组件。")
        else:
            for row in rows:
                print("  " + "  ".join(row))
        if pending:
            print(f"  有待续办计划  {pending['ref'][:12]}  "
                  + ("等待 WG 回填" if pending["wait_wg"] else "可继续安装"))

    def legacy_backup(self, artifacts):
        parent = STATE / "legacy-backups"
        parent.mkdir(mode=0o700, exist_ok=True)
        backup = parent / self.ref
        if not backup.exists():
            staging = Path(tempfile.mkdtemp(prefix=".backup.", dir=parent))
            paths = {
                WGS, SYSTEMD, VLESS_STATE, Path("/etc/default/vless-reality"), Path("/usr/local/etc/xray"),
                Path("/root/vless_reality_vision_url.txt"), *artifacts,
            }
            stored = sorted(str(path).lstrip("/") for path in paths if path.exists() and path.parent != SYSTEMD)
            run("tar", "--acls", "--xattrs", "-cpf", staging / "before.tar", "-C", "/", *stored,
                capture=True, timeout=120)
            run("tar", "-tf", staging / "before.tar", capture=True, timeout=30)
            with (staging / "before.tar").open("rb") as archive:
                digest = hashlib.sha256()
                for chunk in iter(lambda: archive.read(1024 * 1024), b""):
                    digest.update(chunk)
            atomic(staging / "before.tar.sha256", f"{digest.hexdigest()}  before.tar\n".encode())
            save(staging / "components.json", read(self.versions))
            save(staging / "new-paths.json", [str(path) for path in artifacts if not path.exists()])
            os.rename(staging, backup)
        print(f"升级前备份：{backup}", flush=True)

    def legacy_upgrade(self, *, check=False, publish=True):
        try:
            with deployment_lock():
                return self.legacy_upgrade_locked(check=check, publish=publish)
        except BlockingIOError:
            raise Failure("节点或配额正在修改，请重试原命令。") from None

    def legacy_upgrade_locked(self, *, check, publish):
        txn = STATE / "legacy-pending.json"
        old = read(self.versions)
        adopted = old.get("_legacy") == {"profile": "vless-wg-vps"}
        if self.pending.exists() or (old and not adopted):
            raise Failure("已有其他组合部署或待办计划，无法接管。")
        if txn.exists() and read(txn).get("ref") != self.ref:
            raise Failure("上一次旧版升级未完成，请用相同提交续办。")
        if not all(installed(name) for name in ("vless", "wg-vps", "wg-tools")) or not unit_active("xray.service"):
            raise Failure("接管需要正在运行的独立 VLESS 和默认 wg-nat VPS 模块。")
        if not adopted and any(installed(name) for name in ("nat", "socks5")):
            raise Failure("本入口未验证独立 NAT 出口或 SOCKS5 混合环境。")
        if not all((WGS / f"wg-nat.{ext}").is_file() for ext in ("env", "conf", "key")):
            raise Failure("缺少旧版 wg-nat VPS 配置。")
        groups = legacy_payloads(self.source)
        artifacts = {path: data for group in groups.values() for path, data in group.items()}
        audit = Path("/root/vless_temp_audit_ipv4_all.sh")
        if not adopted and not txn.exists() and (not audit.is_file() or
                hashlib.sha256(audit.read_bytes()).hexdigest() not in
                (LEGACY_VLESS_AUDIT, hashlib.sha256(artifacts[audit]).hexdigest())):
            raise Failure("现有 VLESS 模块不属于已验证的旧版发布。")
        for path in artifacts:
            if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid != 0)):
                raise Failure(f"升级目标归属不明确：{path}")
        nodes = [fields(path) for path in (MAIN, *(VLESS_STATE / "temp").glob("*.env"))]
        ports = [port(node.get("PORT", "")) for node in nodes]
        if len(set(ports)) != len(ports) or any(node.get("DELETE_PENDING") == "1" for node in nodes):
            raise Failure("存在端口冲突或未完成的节点删除，请先处理。")
        run("python3", "-I", self.source / "wg-reconcile.py", "migrate", "wg-nat", "vps", "--observe", timeout=30)
        changed = [path for path, data in artifacts.items()
                   if not path.is_file() or path.read_bytes() != data
                   or (legacy_mode(path) == 0o755 and not os.access(path, os.X_OK))]
        print(f"已核对 {len(nodes)} 个节点；需要同步 {len(changed)} 个代码或单元文件。", flush=True)
        if check:
            return
        if changed or not adopted or txn.exists():
            with legacy_vless_locks():
                self.legacy_backup(artifacts)
                save(txn, {"ref": self.ref})
                for path in changed:
                    atomic(path, artifacts[path], legacy_mode(path))
            run("systemctl", "daemon-reload", timeout=30)
            if not (WGS / "wg-nat.jieshu/state.json").is_file():
                run(BIN / "jieshu-wg", "migrate", "wg-nat", "vps", timeout=75)
            elif not unit_active("jieshu-wg-reconcile@wg-nat.timer"):
                run("systemctl", "enable", "--now", "jieshu-wg-reconcile@wg-nat.timer", timeout=30)
        if not unit_active("jieshu-wg-reconcile@wg-nat.timer"):
            raise Failure("WireGuard 开机恢复定时器未运行，请使用原提交续办。")
        for name, group in groups.items():
            if any(path.read_bytes() != data for path, data in group.items()):
                raise Failure(f"同步后的组件与固定版本不一致：{name}")
            old[name] = {
                "sha": self.ref, "fingerprint": self.fingerprint(name),
                "files": {str(path): hashlib.sha256(data).hexdigest() for path, data in group.items()},
            }
        old["_legacy"] = {"profile": "vless-wg-vps"}
        save(self.versions, old)
        if publish:
            self.publish(replace=True)
        txn.unlink(missing_ok=True)
        print(f"旧版节点管理代码已逐项校验：{self.ref}", flush=True)
        return set(groups)

    def update(self):
        owned = read(self.versions)
        migrated = self.legacy_upgrade(publish=False) if owned.get("_legacy") else set()
        selected = [name for name in COMPONENTS if installed(name) and name in owned and name not in migrated]
        changed = [name for name in selected if owned[name]["fingerprint"] != self.fingerprint(name)]
        if self.pending.exists():
            raise Failure("请先完成或取消待办计划。")
        if changed:
            print("将检查更新的组件：" + "、".join(COMPONENTS[name][0] for name in changed))
            print("组件原有安装器可能重载相应服务；VLESS 主节点与 Xray 核心不在常规更新中重启。")
            if confirm("继续更新？"):
                self.start(selected, update=True)
        else:
            with deployment_lock():
                if self.pending.exists():
                    raise Failure("请先完成或取消待办计划。")
                self.publish(replace=True)
            print("没有需要更新的组件，管理菜单已切换到目标提交。")


def validate_endpoint(value):
    if value == "-":
        return value
    name, sep, number = value.rpartition(":")
    if not sep:
        raise Failure("NAT Endpoint 需要公网域名或 IPv4 加 UDP 端口。")
    return f"{host(name)}:{port(number)}"


def main():
    parser = argparse.ArgumentParser(description="jieshu 中文安装与管理")
    sub = parser.add_subparsers(dest="action")
    sub.add_parser("status")
    sub.add_parser("resume")
    sub.add_parser("update")
    sub.add_parser("update-plan", help=argparse.SUPPRESS)
    legacy = sub.add_parser("legacy-upgrade", help="核验并接管受支持的旧版独立 VLESS VPS")
    legacy.add_argument("--check", action="store_true")
    setup = sub.add_parser("setup")
    setup.add_argument("components", nargs="+", choices=list(COMPONENTS))
    setup.add_argument("--domain", default="")
    setup.add_argument("--xray-version", help="首次安装 VLESS 所用版本，默认官方 latest")
    setup.add_argument("--wan", default="")
    setup.add_argument("--wg-port", type=port)
    setup.add_argument("--endpoint")
    setup.add_argument("--active", action="store_true")
    setup.add_argument("--nat-endpoint")
    setup.add_argument("--nat-listen", type=port)
    setup.add_argument("--listen", type=port)
    enroll = sub.add_parser("enroll", help=argparse.SUPPRESS)
    enroll.add_argument("plan_id")
    enroll.add_argument("vps_key")
    enroll.add_argument("endpoint")
    enroll.add_argument("port", type=port)
    enroll.add_argument("--nat-endpoint")
    enroll.add_argument("--nat-listen", type=port)
    finish = sub.add_parser("finish", help=argparse.SUPPRESS)
    for name in ("plan_id", "vps_key", "nat_key", "address", "endpoint"):
        finish.add_argument(name)
    args = parser.parse_args()

    if os.geteuid():
        raise Failure("请使用 root 运行。")
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    app = Deployment()
    if app.source.parent != ROOT / "releases" or not re.fullmatch(r"[0-9a-f]{40}", app.ref):
        raise Failure("请从 jieshu.sh 启动已固定版本的发布包。")
    if args.action == "legacy-upgrade":
        app.legacy_upgrade(check=args.check)
        return
    app.publish()
    if args.action == "status":
        app.status()
    elif args.action == "resume":
        pending = read(app.pending)
        ref = pending.get("ref", app.ref)
        if ref != app.ref and re.fullmatch(r"[0-9a-f]{40}", ref):
            os.execve("/usr/bin/python3", ["python3", "-I", str(ROOT / "releases" / ref / "jieshu.py"), "resume"], ENV)
        app.resume()
    elif args.action == "update-plan":
        app.update()
    elif args.action == "update":
        app.script("jieshu.sh", "update-plan")
    elif args.action == "setup":
        options = {name: getattr(args, name) for name in
                   ("wan", "wg_port", "endpoint", "active", "nat_endpoint", "nat_listen", "listen", "xray_version")}
        if args.xray_version is None and (args.domain or not sys.stdin.isatty()):
            options["xray_version"] = ""
        app.start(args.components, args.domain, options)
    elif args.action == "enroll":
        app.enroll(args)
    elif args.action == "finish":
        app.finish(args)
    else:
        runpy.run_path(str(app.source / "jieshu-menu.py"))["menu"](app, sys.modules[__name__])


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"jieshu: {error}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\n已退出；如有未完成的安装，可运行 jieshu resume。")
