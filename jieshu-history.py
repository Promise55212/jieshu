"""On-demand preview for instance-scoped SOCKS5 source whitelists."""
import ipaddress
import json
from pathlib import Path
import re
import runpy
import subprocess
import runpy
import time

NODES = Path("/var/lib/socks5-manager/nodes")
WHITE = Path("/etc/jsh-whitelist")
INSTANCE = re.compile(r"[0-9a-f]{32}$")
NODE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")


def public_v4(raw):
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped
    if address and address.is_global and not address.is_multicast and not address.is_reserved:
        return str(address)
    return None


def collect(records, parser, nodes, start, through, invocations):
    for record in records:
        unit = record.get("_SYSTEMD_UNIT")
        row = nodes.get(unit)
        message = record.get("MESSAGE")
        if row is None or not isinstance(message, str):
            continue
        fields = message.split()
        tagged = fields[-1].removeprefix("I=") if len(fields) == 11 and fields[-1].startswith("I=") else None
        if tagged is not None:
            if tagged != row["instance"]:
                continue
        elif not invocations.get(unit) or record.get("_SYSTEMD_INVOCATION_ID") != invocations[unit]:
            row["unattributed"] += 1
            continue
        since = max(start, row["created"])
        value = parser(message, since, through)
        if value is None:
            continue
        stamp, error, source, _, _, _ = value
        if row["first"] is None or row["first"] > stamp:
            row["first"] = stamp
        if row["last"] is None or row["last"] < stamp:
            row["last"] = stamp
        if error:
            row["fail"] += 1
        else:
            row["ok"] += 1
            accepted = public_v4(source)
            if accepted:
                row["ips"].add(accepted)


def invocation_ids(api, units):
    result = api.run("systemctl", "show", "--property=Id", "--property=InvocationID",
                     "--property=ActiveState", *units, capture=True, check=False, timeout=15)
    result_ids = {}
    for chunk in result.stdout.split("\n\n"):
        fields = dict(line.split("=", 1) for line in chunk.splitlines() if "=" in line)
        identity = fields.get("InvocationID", "")
        if fields.get("ActiveState") == "active" and INSTANCE.fullmatch(identity) and int(identity, 16):
            result_ids[fields.get("Id")] = identity
    return result_ids


def scan(api, days):
    package = runpy.run_path("/usr/local/lib/socks5-manager/audit.py")
    state = runpy.run_path("/usr/local/lib/jieshu-portstate.py")
    tables = {item["table"]["name"] for item in state["ruleset"]() if "table" in item}
    end = int(time.time())
    start = end - days*86400
    nodes = {}
    for path in sorted(NODES.glob("*.json")):
        item = api.read(path)
        tag = item.get("id", "")
        token = item.get("instance", "")
        if (not NODE_ID.fullmatch(tag) or tag != path.stem or not INSTANCE.fullmatch(token)
                or item.get("phase") != "active" or item.get("expires", 0) <= end):
            continue
        port = int(item["port"])
        exists = (f"s5wl_{port}" in tables or (WHITE / f"{port}.nft").exists() or
                  (Path("/etc/systemd/system/sysinit.target.wants") /
                   f"jsh-whitelist@{port}.service").is_symlink())
        nodes[f"socks5-@{tag}.service"] = dict(port=port, instance=token, created=item["created"],
                                             ips=set(), ok=0, fail=0, unattributed=0,
                                             first=None, last=None, error=None, exists=exists)
    candidates = [unit for unit,row in nodes.items() if not row["exists"]]
    for offset in range(0, len(candidates), 64):
        group = candidates[offset:offset+64]
        invocations = invocation_ids(api, group)
        args = ["timeout", "90", "journalctl", f"--since=@{start}", f"--until=@{end}", "--grep=S5AUDIT",
                "--no-pager", "--quiet", "-o", "json",
                "--output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID"]
        for unit in group:
            args.extend(("-u", unit))
        try:
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, encoding="utf-8") as child:
                try:
                    collect((json.loads(line) for line in child.stdout), package["parse_record"],
                            nodes, start, end, invocations)
                except Exception:
                    child.kill()
                    child.wait()
                    raise
                if child.wait() != 0:
                    raise OSError("无法完整读取访问日志")
        except (OSError, ValueError, UnicodeError) as exc:
            for unit in group:
                nodes[unit]["error"] = str(exc)
    return start, end, sorted(nodes.values(), key=lambda row: row["port"])


def apply_row(app, api, row):
    addresses = sorted(row["ips"], key=ipaddress.IPv4Address)
    p = str(row["port"])
    # Revalidation takes place under the shared port lock, and the original
    # whitelist writer independently enforces the no-existing-rule condition.
    api.run("/usr/local/lib/jieshu-portstate.py", "manage", p, row["instance"],
            "bash", app.source / "jieshu-admin.sh", "white-set",
            env={"P": p, "IPS4": " ".join(addresses), "IPS6": "", "PROTO": "tcp", "JIESHU_WHITE_NEW": "1"})
    markers = f"jieshu-node:{row['instance']}"
    raw = api.run("nft", "-j", "list", "table", "inet", f"s5wl_{p}", capture=True)
    rules = [row["rule"] for row in json.loads(raw)["nftables"] if "rule" in row]
    if len(rules) != 2 or any(rule.get("comment") != markers for rule in rules):
        raise api.Failure("内核白名单和已确认的节点实例不一致")
    saved = WHITE / f"{p}.nft"
    if not saved.is_file() or markers not in saved.read_text(encoding="utf-8"):
        raise api.Failure("白名单持久化状态未验证")
    selectors = [part["match"]["right"] for rule in rules for part in rule.get("expr", [])
                 if "match" in part and part["match"].get("left") ==
                 {"payload": {"protocol": "ip", "field": "saddr"}} and part["match"].get("op") == "!="]
    if len(selectors) != 1:
        raise api.Failure("运行白名单缺少唯一的 IPv4 来源条件")
    allowed = selectors[0].get("set", []) if isinstance(selectors[0], dict) else [selectors[0]]
    if set(allowed) != set(addresses):
        raise api.Failure("运行白名单与确认名单不一致")
    if api.run("systemctl", "is-enabled", f"jsh-whitelist@{p}.service", capture=True) != "enabled":
        raise api.Failure("白名单开机恢复状态未验证")



def menu(app, api, day_prompt):
    days = int(day_prompt(api, "查询最近多少天", 1, 90, default="90"))
    _, _, rows = scan(api, days)
    views = runpy.run_path(str(app.source / "jieshu-views.py"))
    when = views["timestamp"]
    print(f"请求窗口 {days} 天 · 只采用可确认归属的留存记录。")
    print("显示的首末时间是观察到的访问记录，journald 轮替或限流可能留下未覆盖的时段。")
    eligible = {}
    preview = []
    for row in rows:
        port = str(row["port"])
        if row["exists"]:
            preview.append((port, "—", "—", "已有白名单配置"))
            continue
        counts = f"成功 {row['ok']}\n失败 {row['fail']}\n未确认 {row['unattributed']}"
        window = f"首 {when(row['first'])}\n末 {when(row['last'])}"
        if row["error"] or not row["ips"]:
            result = row["error"] or "无确认的成功公网 IPv4"
        else:
            result = "\n".join(sorted(row["ips"], key=ipaddress.IPv4Address))
            eligible[port] = row
        preview.append((port, counts, window, result))
    views["render_table"](("端口", "访问记录", "首末记录\n北京时间", "待加入 IPv4 / 跳过原因"), preview, right=(0,))
    if not eligible:
        print("没有可创建的白名单。")
        return
    choice = input("输入全部应用用 A，或输入指定本机端口，0 返回: ").strip().lower()
    if choice in ("", "0"):
        return
    selected = list(eligible.values()) if choice == "a" else [eligible[choice]] if choice in eligible else []
    if not selected:
        raise api.Failure("选择的端口不在本次预览名单内")
    if not api.confirm("为 " + "、".join(str(row["port"]) for row in selected) +
                      " 创建白名单？未出现在预览中的非回环来源会被拦截。"):
        return
    passed, failed = [], []
    for row in selected:
        try:
            apply_row(app, api, row)
            passed.append(row["port"])
        except (api.Failure, OSError, subprocess.SubprocessError) as error:
            failed.append(row["port"])
            print(f"{row['port']} 未应用或需复查：{error}")
    print(f"成功 {len(passed)}，未应用或待复查 {len(failed)}，其余跳过 {len(rows)-len(selected)}")
