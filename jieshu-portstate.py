#!/usr/bin/env python3
"""Read-only port inventory and instance-owned policy cleanup for jieshu."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

LOCK = Path("/run/lock/jieshu-ports.lock")
VLESS = Path("/var/lib/vless-reality")
SOCKS = Path("/var/lib/socks5-manager")
WHITE = Path("/etc/jsh-whitelist")
PAUSES = Path("/var/lib/jieshu/node-pauses")
TBF = Path("/var/lib/portbw-tbf/policies.json")
UNMANAGED = "-"
OWNED_TABLES = {"vr_pq", "vr_iplimit", "s5m_quota", "s5m_ip",
                "jsh_cidrban", "jsh_ipban"}
PORT_TABLE = re.compile(r"(?:pause_vless_|s5wl_)([0-9]{1,5})$")
RULE_PORT = re.compile(r"(?:^jshcidr:([0-9]{1,5}):|[-_:]([0-9]{1,5})(?:-local|-family|-refresh|-claim|-drop|-failsafe|$))")
OBJECT_PORT = re.compile(r"^(?:vr_pq_(?:q|in|out)|vr_il(?:[46]|_v[46])?|s5m_(?:q|ci|co|ip|i4))_([0-9]{1,5})$")
OWNER_TAG = re.compile(r"(?:^| )jieshu-node:([0-9a-f]{32})$")


class PortError(RuntimeError):
    pass


def run(*args, check=True, input=None, env=None):
    out = subprocess.run(args, text=True, input=input, capture_output=True, timeout=20, env=env)
    if check and out.returncode:
        raise PortError(f"{args[0]} 检查或操作失败: {out.stderr.strip()[:180]}")
    return out


@contextmanager
def locked():
    with LOCK.open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise PortError("端口管理锁繁忙，请重试") from exc
        yield


def vless_owner(tag, created, uuid):
    if not tag or not created or not uuid:
        raise PortError("VLESS 节点缺少可验证的实例身份")
    return hashlib.sha256(f"{tag}\0{created}\0{uuid}".encode()).hexdigest()[:32]


def env_record(path):
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines()
                if "=" in line and not line.lstrip().startswith("#"))


def identity_at(port, *, allow_unmanaged=False):
    targets = []
    main = VLESS / "main/main.env"
    if main.is_file():
        n = env_record(main)
        if n["PORT"] == str(port):
            # The permanent node keeps its UUID on regular installs and restarts.
            targets.append(vless_owner("main", "main", n["UUID"]))
    for path in (VLESS / "temp").glob("*.env"):
        n = env_record(path)
        if n.get("PORT") == str(port):
            targets.append(vless_owner(n["TAG"], n["CREATE_EPOCH"], n["UUID"]))
            if n.get("DELETE_PENDING") == "1" or int(n["EXPIRE_EPOCH"]) <= int(time.time()):
                raise PortError("目标节点已到期或正在删除")
    for path in (SOCKS / "nodes").glob("*.json"):
        n = json.loads(path.read_text(encoding="utf-8"))
        if n["port"] == port:
            if n["phase"] != "active" or n["expires"] <= int(time.time()):
                raise PortError("目标节点已到期、正在创建或删除")
            targets.append(n["instance"])
    if not targets and allow_unmanaged:
        return UNMANAGED
    if len(targets) != 1:
        raise PortError("不能唯一确认端口对应的节点实例")
    return targets[0]


def ruleset():
    return json.loads(run("nft", "-j", "list", "ruleset").stdout)["nftables"]


def read_policies():
    if not TBF.exists():
        return {}
    return json.loads(TBF.read_text(encoding="utf-8"))["ports"]


def inspect_ports():
    reasons = {}

    def add(port, reason):
        number = int(port)
        if 1 <= number <= 65535:
            reasons.setdefault(number, set()).add(reason)

    for path in [VLESS / "main/main.env", *(VLESS / "temp").glob("*.env")]:
        if path.exists():
            add(env_record(path)["PORT"], "VLESS 节点")
    for path in (SOCKS / "nodes").glob("*.json"):
        add(json.loads(path.read_text(encoding="utf-8"))["port"], "SOCKS5 节点")
    for sub in ("quota", "iplimit"):
        for file in (VLESS / sub).glob("[0-9]*.env"):
            add(file.stem, sub)
    for line in run("ss", "-H", "-lntu").stdout.splitlines():
        fields = line.split()
        if len(fields) > 4:
            endpoint = fields[4]
            port = endpoint.rsplit(":", 1)[-1]
            if port.isdecimal():
                add(port, "系统监听")
            elif not endpoint.endswith(":*"):
                raise PortError("无法识别监听端口")
    for path in WHITE.glob("[0-9]*.nft"):
        add(path.stem, "白名单持久化配置")
    for path in Path("/etc/systemd/system/sysinit.target.wants").glob("jsh-whitelist@*.service"):
        add(path.name.split("@", 1)[1].split(".", 1)[0], "白名单开机恢复")
    for path in PAUSES.glob("[0-9]*"):
        add(path.name, "节点封禁的开机恢复")
    for port in read_policies():
        add(port, "TBF 策略")
    for device in json.loads(run("ip", "-j", "link", "show", "type", "ifb").stdout):
        match = re.fullmatch(r"portbw-tbf:1:([0-9]{1,5}):(up|down)", device.get("ifalias", ""))
        if not match:
            match = re.fullmatch(r"pbwt[ud]([0-9]{1,5})", device.get("ifname", ""))
        if match:
            add(match[1], "TBF 内核 IFB")
    if TBF.is_file():
        iface = json.loads(TBF.read_text(encoding="utf-8"))["iface"]
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface):
            raise PortError("限速接口配置无效")
        for direction in ("ingress","egress"):
            filters = run("tc", "-j", "filter", "show", "dev", iface, direction).stdout
            for item in re.findall(r'"cookie"\s*:\s*"70627774([0-9a-fA-F]{4})[0-9a-fA-F]{4}"', filters):
                add(int(item,16), "TBF 内核过滤规则")
    for item in ruleset():
        name, obj = next(iter(item.items()))
        if not isinstance(obj, dict):
            continue
        if name == "table":
            match = PORT_TABLE.fullmatch(obj.get("name", ""))
            if match:
                add(match.group(1), obj["name"])
        if obj.get("table") not in OWNED_TABLES:
            continue
        match = OBJECT_PORT.fullmatch(obj.get("name", ""))
        if match:
            add(match.group(1), obj["table"])
        match = RULE_PORT.search(obj.get("comment", ""))
        if match:
            add(next(group for group in match.groups() if group), obj["table"])
        if obj.get("table") == "jsh_ipban" and obj.get("name") == "banned":
            for el in obj.get("elem", []):
                entry = el.get("elem", el) if isinstance(el, dict) else {}
                if isinstance(entry, dict):
                    entry = entry.get("val", entry)
                if isinstance(entry, dict) and isinstance(entry.get("concat"), list):
                    add(entry["concat"][-1], "jsh_ipban")
        if name == "rule":
            for expr in obj.get("expr", []):
                match = expr.get("match", {})
                left = match.get("left", {})
                payload = left.get("payload", {}) if isinstance(left, dict) else {}
                if payload.get("field") in ("dport", "sport"):
                    right = match.get("right")
                    if isinstance(right, int):
                        add(right, obj["table"])
    # The last persisted CIDR table can exist even after the runtime rules were flushed.
    for name in ("/etc/jsh-cidrban.nft", "/etc/jsh-ipban.nft"):
        path = Path(name)
        if path.exists():
            contents = path.read_text(encoding="utf-8")
            for value in re.findall(r"jshcidr:(\d+):|\bdport\s+([0-9]+)\b", contents):
                add(next(part for part in value if part), path.name)
    return reasons


def eligible_to_keep(port, reasons):
    if not reasons:
        return True
    allowed = {"TBF 策略", "白名单持久化配置", "白名单开机恢复",
               "jsh_cidrban", "jsh_ipban", "jsh-cidrban.nft", "jsh-ipban.nft",
               f"s5wl_{port}", f"pause_vless_{port}"}
    if "TBF 策略" in reasons:
        allowed.update(("TBF 内核 IFB","TBF 内核过滤规则"))
    if not set(reasons) <= allowed:
        return False
    if any(marker(row) for rows in policy_owners(port).values() for row in rows):
        return False
    saved = WHITE / f"{port}.nft"
    if saved.is_file() and "jieshu-node:" in saved.read_text(encoding="utf-8"):
        return False
    black = Path("/etc/jsh-cidrban.nft")
    if black.is_file() and any(f"jshcidr:{port}:" in row and "jieshu-node:" in row
                               for row in black.read_text(encoding="utf-8").splitlines()):
        return False
    return not (PAUSES / str(port)).exists() and not read_policies().get(str(port), {}).get("owner")


def marker(obj):
    found = OWNER_TAG.search(obj.get("comment", ""))
    return found.group(1) if found else None


def policy_owners(port):
    tables = {}
    for item in ruleset():
        row = item.get("rule", {})
        table = row.get("table", "")
        if table in (f"s5wl_{port}", f"pause_vless_{port}"):
            tables.setdefault(table, []).append(row)
        elif table == "jsh_cidrban" and row.get("comment", "").startswith(f"jshcidr:{port}:"):
            tables.setdefault(table, []).append(row)
    return tables


def pause(port, owner, restore=False):
    table = f"pause_vless_{port}"
    path = PAUSES / str(port)
    mark = f"jieshu-node:{owner}"
    rows = policy_owners(port).get(table, [])
    if rows and not all(marker(row) == owner for row in rows):
        raise PortError("端口已有其他归属的暂停规则，请先解除")
    if restore:
        if not path.is_file():
            return
        if path.read_text(encoding="ascii").strip() != owner:
            raise PortError("封禁归属不匹配")
    else:
        PAUSES.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = path.with_suffix(".new")
        with temp.open("w", encoding="ascii") as handle:
            handle.write(mark.split(":")[1]+"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    if rows:
        return
    lines = [f"add table inet {table}",
             f"add chain inet {table} input {{ type filter hook input priority -20; policy accept; }}",
             f'add rule inet {table} input iifname != "lo" tcp dport {port} reject with tcp reset comment "{mark}"',
             f'add rule inet {table} input iifname != "lo" udp dport {port} drop comment "{mark}"']
    run("nft", "-f", "-", input="\n".join(lines)+"\n")


def cleanup(port, owner):
    # Caller has stopped the matching proxy first. Any later port claimant uses
    # this same lock before publishing its node metadata.
    with locked():
        current = policy_owners(port)
        white = f"s5wl_{port}"
        white_file = WHITE / f"{port}.nft"
        tag = f"jieshu-node:{owner}"
        white_rows = current.get(white, [])
        white_saved = white_file.exists() and tag in white_file.read_text(encoding="utf-8")
        if white_saved or any(marker(row) == owner for row in white_rows):
            if white_rows and not all(marker(row) == owner for row in white_rows):
                raise PortError("白名单同时存在其他归属，保留并等待核查")
            if white_file.exists() and not white_saved:
                raise PortError("白名单持久化归属已变更，保留并等待核查")
            unit = f"jsh-whitelist@{port}.service"
            if (Path("/etc/systemd/system/jsh-whitelist@.service").exists()
                    or (Path("/etc/systemd/system/sysinit.target.wants") / unit).is_symlink()):
                run("systemctl", "disable", "--now", unit)
            if white in policy_owners(port):
                run("nft", "delete", "table", "inet", white)
            white_file.unlink(missing_ok=True)
        pause = f"pause_vless_{port}"
        paused = current.get(pause, [])
        if any(marker(row) == owner for row in paused):
            if not all(marker(row) == owner for row in paused):
                raise PortError("端口封禁含有其他实例的规则")
            run("nft", "delete", "table", "inet", pause)
        frozen = Path("/var/lib/jieshu/node-pauses") / str(port)
        if frozen.is_file() and frozen.read_text(encoding="ascii").strip() == owner:
            frozen.unlink()
        owned_bans = [row for row in current.get("jsh_cidrban", []) if marker(row) == owner]
        saved = Path("/etc/jsh-cidrban.nft")
        if owned_bans or (saved.is_file() and tag in saved.read_text(encoding="utf-8")):
            with Path("/run/jsh-cidrban.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                rows = policy_owners(port).get("jsh_cidrban", [])
                delete = [f"delete rule inet jsh_cidrban pre handle {row['handle']}"
                          for row in rows if marker(row) == owner]
                if delete:
                    run("nft", "-f", "-", input="\n".join(delete)+"\n")
                if saved.is_file():
                    data = saved.read_text(encoding="utf-8").splitlines(keepends=True)
                    affected = [line for line in data if tag in line and f"jshcidr:{port}:" in line]
                    if affected:
                        temp = saved.with_suffix(".cleanup.tmp")
                        with temp.open("w", encoding="utf-8") as handle:
                            handle.writelines(line for line in data if line not in affected)
                            handle.flush()
                            os.fsync(handle.fileno())
                        os.replace(temp, saved)
        policy = read_policies().get(str(port))
        if policy and policy.get("owner") == owner:
            run("portbw", "delete-owned", str(port), owner)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cmds=cli.add_subparsers(dest="action", required=True)
    cmds.add_parser("blocked")
    one=cmds.add_parser("check")
    one.add_argument("port", type=int)
    inspect = cmds.add_parser("inspect")
    inspect.add_argument("port", type=int)
    who=cmds.add_parser("identity")
    who.add_argument("port", type=int)
    who.add_argument("--allow-unmanaged", action="store_true")
    for action in ("pause", "restore-pause"):
        part = cmds.add_parser(action)
        part.add_argument("port", type=int)
        part.add_argument("owner")
    manage = cmds.add_parser("manage")
    manage.add_argument("port", type=int)
    manage.add_argument("owner")
    manage.add_argument("command", nargs=argparse.REMAINDER)
    end=cmds.add_parser("cleanup")
    end.add_argument("port", type=int)
    end.add_argument("owner")
    args=cli.parse_args()
    os.umask(0o077)
    if args.action == "blocked":
        for port in sorted(inspect_ports()):
            print(port)
    elif args.action in ("check", "inspect"):
        reasons=inspect_ports().get(args.port, ())
        keep = eligible_to_keep(args.port, reasons)
        if args.action == "inspect":
            print(json.dumps(dict(reasons=sorted(reasons), keep=keep), ensure_ascii=False))
        elif reasons and not (keep and os.environ.get("JIESHU_KEEP_PORT_RULES") == "1"):
            raise PortError(f"端口 {args.port} 有占用或独立规则：{'、'.join(sorted(reasons))}")
    elif args.action == "identity":
        print(identity_at(args.port, allow_unmanaged=args.allow_unmanaged))
    else:
        unmanaged = args.action == "manage" and args.owner == UNMANAGED
        if not unmanaged and not re.fullmatch(r"[0-9a-f]{32}", args.owner):
            raise PortError("实例标识无效")
        if not 1 <= args.port <= 65535:
            raise PortError("端口范围无效")
        if args.action == "cleanup":
            cleanup(args.port, args.owner)
        else:
            with locked():
                if identity_at(args.port, allow_unmanaged=unmanaged) != args.owner:
                    raise PortError("端口对应的节点实例已变更")
                if args.action == "manage":
                    if not args.command:
                        raise PortError("缺少管理命令")
                    if os.environ.get("JIESHU_WHITE_NEW") == "1":
                        lines = run("ss", "-Hltnp", f"sport = :{args.port}").stdout.splitlines()
                        if not lines or any('"3proxy"' not in line or '"sshd"' in line for line in lines):
                            raise PortError("无法确认此端口仅由 SOCKS5 监听，跳过")
                    env = dict(os.environ)
                    if unmanaged:
                        env.pop("JIESHU_RULE_OWNER", None)
                    else:
                        env["JIESHU_RULE_OWNER"] = args.owner
                    result = subprocess.run(args.command, env=env, timeout=35)
                    return result.returncode
                pause(args.port, args.owner, restore=args.action == "restore-pause")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (PortError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"端口管理: {error}")
