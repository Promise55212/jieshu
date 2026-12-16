"""Chinese interactive frontend. All business mutations use the original component operations."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time


def choose(title, rows, *, port_entry=False):
    print(f"\n—— {title} ——")
    for number, (label, _) in enumerate(rows, 1):
        print(f"  {number}. {label}")
    print("  0. 返回")
    return choose_number([value for _, value in rows], port_entry=port_entry)


def choose_number(values, *, port_entry=False, prompt="请选择: "):
    while True:
        value = input(prompt).strip()
        if value in ("", "0"):
            return None
        if value.isascii() and value.isdecimal() and 1 <= int(value) <= len(values):
            return values[int(value) - 1]
        if port_entry and re.fullmatch(r"[1-9][0-9]{0,4}", value) and int(value) <= 65535:
            return ("port", value)
        print("请选择列表里的编号。")


def submenu(api, title, rows, handle):
    while (action := choose(title, rows)) is not None:
        try:
            if handle(action) is False:
                return
        except (api.Failure, ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"未完成：{error}")


def field(prompt, default=""):
    return input(f"{prompt}{' [' + default + ']' if default else ''}: ").strip() or default


def integer(api, label, minimum=0, maximum=2**31 - 1, default="", optional=False):
    text = field(label, default)
    if not text and optional:
        return ""
    if not re.fullmatch(r"[0-9]{1,12}", text) or not minimum <= int(text) <= maximum:
        raise api.Failure(f"{label}需要 {minimum}～{maximum} 之间的整数。")
    return str(int(text))


def decimal(api, label, optional=False):
    value = field(label)
    if value or not optional:
        if not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,6})?", value):
            raise api.Failure(f"{label}需要非负数字。")
    return value


def select_modules(api, current, extra):
    selected = set(current)
    while True:
        rows = [(f"{'●' if name in selected else '○'} {api.COMPONENTS[name][0]}", name)
                for name in extra]
        choice = choose("选择组件", [("完成选择", "done"), *rows])
        if choice is None:
            return None
        if choice == "done":
            return selected
        selected.symmetric_difference_update({choice})


def installation(app, api):
    rows = [("普通 VLESS", "vless"), ("VLESS + WG-NAT", "wg"),
            ("WireGuard NAT 出口", "nat"), ("独立 SOCKS5", "socks"),
            ("自选组件", "custom"), ("高级 WG-NAT 部署", "advanced")]
    submenu(api, "安装或补装", rows, lambda role: install_role(app, api, role))


def install_role(app, api, role):
    presets = {
        "vless": (["vless"], ["vless-traffic", "vless-abuse", "portbw"]),
        "wg": (["wg-tools"], ["vless-traffic", "vless-abuse", "portbw"]),
        "advanced": (["wg-tools"], ["vless-traffic", "vless-abuse", "portbw"]),
        "nat": (["nat"], ["socks5", "socks5-traffic", "portbw"]),
        "socks": (["socks5"], ["socks5-traffic", "portbw"]),
        "custom": ([], ["vless", "wg-tools", "nat", "socks5", "vless-traffic",
                         "socks5-traffic", "vless-abuse", "portbw"]),
    }
    required, extras = presets[role]
    selected = select_modules(api, (), extras)
    if selected is None or not (selected or required):
        return
    options = {}
    if role == "advanced":
        if api.installed("wg-vps"):
            raise api.Failure("高级部署只用于首次接入。现有接口可从 WG-NAT 管理查看与维护。")
        options["wg_port"] = integer(api, "VPS WG 端口（默认 51820）", 1, 65535, optional=True)
        options["active"] = api.confirm("启用 VPS 主动连接？")
        if options["active"]:
            options["nat_listen"] = integer(api, "新 NAT 固定监听端口", 1, 65535, default="51820")
            endpoint = field("NAT 公网域名或 IPv4:UDP 端口（留空由 NAT 自动检测）")
            if endpoint:
                options["nat_endpoint"] = api.validate_endpoint(endpoint)
        else:
            endpoint = field("VPS WG 域名或 IPv4（留空沿用 VLESS 域名）")
            if endpoint:
                options["endpoint"] = api.host(endpoint)
    if role in ("nat", "socks", "custom") and api.confirm("指定网卡或 NAT 固定监听端口？"):
        iface = field("公网网卡（留空自动检测）")
        if iface and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface):
            raise api.Failure("网卡名称无效。")
        options["wan"] = iface
        if "nat" in selected or role == "nat":
            options["listen"] = integer(api, "NAT 固定监听端口（留空由内核分配）",
                                        1, 65535, optional=True)
    print("选定：" + "、".join(api.COMPONENTS[name][0] for name in app.plan([*required, *selected])))
    app.start([*required, *selected], options=options)
    return False


def node_rows(api, which=None):
    rows = []
    if which in (None, "vless") and api.installed("vless"):
        meta = api.fields(api.MAIN)
        if meta.get("PORT"):
            item = {"kind": "vless", "port": str(api.port(meta["PORT"])), "id": "main", "main": True}
            rows.append((f"VLESS 主节点 · {item['port']}", item))
        for path in sorted(Path("/var/lib/vless-reality/temp").glob("*.env")):
            meta = api.fields(path)
            tag = path.stem
            if re.fullmatch(r"[A-Za-z0-9_.-]+", tag) and meta.get("PORT"):
                identity = hashlib.sha256("\0".join((tag, meta.get("CREATE_EPOCH", ""), meta.get("UUID", ""))).encode()).hexdigest()[:32]
                # The ordinary VLESS creator does not write a LANDING field.
                landing = meta.get("LANDING") or ("local" if not meta.get("WG_IF") else None)
                flavor = "WG-NAT" if landing == "nat" else "VLESS"
                item = {"kind": "vless", "port": str(api.port(meta["PORT"])), "id": tag, "main": False,
                        "instance": identity, "label": flavor, "landing": landing}
                rows.append((f"{flavor} · {meta.get('ID', tag)} · {item['port']}", item))
    if which in (None, "socks5") and api.installed("socks5"):
        for path in sorted(Path("/var/lib/socks5-manager/nodes").glob("*.json")):
            node = api.read(path)
            if node.get("port") and node.get("id") == path.stem:
                item = {"kind": "socks5", "port": str(api.port(node["port"])), "id": path.stem,
                        "public": str(node["public_port"]), "main": False, "instance": node.get("instance")}
                rows.append((f"SOCKS5 · {path.stem} · {item['port']}", item))
    return rows


def create_node(app, api):
    kinds = [("VLESS 临时节点", "vless", api.installed("vless")),
             ("VLESS WG-NAT 临时节点", "wg", api.installed("wg-tools")),
             ("SOCKS5 账号", "socks5", api.installed("socks5"))]
    path = api.STATE / "templates.json"
    allowed = {kind for _, kind, present in kinds if present}
    while True:
        templates = api.read(path)
        choices = [(label, ("new", kind)) for label, kind, present in kinds if present]
        choices += [(f"模板 · {name}（{spec['kind']}）", ("load", name))
                    for name, spec in sorted(templates.items()) if spec["kind"] in allowed]
        if templates:
            choices.append(("删除模板", ("delete", "")))
        selected = choose("创建节点", choices)
        if selected is None:
            return
        try:
            if create_selected_node(app, api, path, templates, selected) is False:
                return
        except (api.Failure, ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"未完成：{error}")


def create_selected_node(app, api, path, templates, selected):
    operation, value = selected
    if operation == "delete":
        name = choose("删除模板", [(name, name) for name in sorted(templates)])
        if name and api.confirm(f"删除模板 {name}？"):
            with api.deployment_lock():
                templates = api.read(path)
                templates.pop(name, None)
                api.save(path, templates)
        return
    if operation == "new":
        seconds = choose("有效期单位", [("分钟", 60), ("小时", 3600), ("天", 86400)])
        if seconds is None:
            return
        amount = integer(api, "有效期", 1)
        quota = decimal(api, "配额 GiB（留空表示不限制）", optional=True)
        limit = integer(api, "来源 IP 数量（0 表示不限制）", default="0")
        sticky = integer(api, "IP 占位秒数", 1, default="120") if limit != "0" else "120"
        spec = {"kind": value, "duration": str(int(amount) * seconds), "quota": quota,
                "ip_limit": limit, "sticky": sticky, "family": "4"}
        if value != "socks5" and api.fields(Path("/etc/default/vless-reality")).get("PUBLIC_IPV6_DOMAIN"):
            if api.confirm("使用 IPv6 入站？"):
                spec["family"] = "6"
    else:
        spec = templates[value]
    keep = False
    fixed = integer(api, "监听端口（留空自动分配）", 1, 65535, optional=True)
    while fixed:
        check = json.loads(api.run(POLICY, "inspect", fixed, capture=True))
        if not check["reasons"]:
            break
        print(f"端口 {fixed} 现状："+"、".join(check["reasons"]))
        choices = [("更换端口或重新选择", "retry"), ("查看并处理端口的防火墙规则", "firewall")]
        if api.installed("portbw"):
            choices.append(("查看并处理此端口限速", "limiter"))
        if check["keep"]:
            choices.insert(0, ("保留独立规则并继续", "keep"))
        change = choose("端口有占用或残留", choices)
        if change == "keep" and api.confirm(f"为新节点有意保留端口 {fixed} 的独立规则？"):
            keep = True
            break
        if change == "firewall":
            firewall(app, api, fixed, owned=False)
        elif change == "limiter":
            limiter(app, api, fixed)
        elif change is None:
            return
        elif change == "retry":
            fixed = integer(api, "监听端口（留空自动分配）", 1, 65535, optional=True)
    env = {"D": spec["duration"], "IP_LIMIT": spec["ip_limit"], "IP_STICKY_SECONDS": spec["sticky"]}
    if keep:
        env["JIESHU_KEEP_PORT_RULES"] = "1"
    if spec["quota"]:
        env["PQ_GIB"] = spec["quota"]
    if spec["kind"] == "socks5":
        args = ["socks5", "add"]
        if operation == "new" and api.confirm("自定义连接限制？默认用户并发及新建速率关闭，节点最大 512"):
            spec["limits"] = edit_connections(api)
        if "limits" in spec:
            args += limit_flags(spec["limits"])
        if fixed:
            args += ["--port", fixed]
        if api.confirm("指定 SOCKS5 公网地址和端口映射？"):
            args += ["--host", api.host(field("公网域名或 IPv4")),
                     "--public-port", integer(api, "公网映射端口", 1, 65535)]
        api.run(*args, env=env)
    else:
        env["IP_VERSION"] = spec["family"]
        if fixed:
            env.update(PORT_START=fixed, PORT_END=fixed)
        api.run("vless_mktemp_nat.sh" if spec["kind"] == "wg" else "vless_mktemp.sh", env=env)
    if operation == "new":
        name = field("保存为模板的名称（留空跳过）")
        if name:
            if len(name) > 48 or not name.isprintable():
                print("节点已创建。模板名称需为不超过 48 个可显示字符。")
                return False
            with api.deployment_lock():
                templates = api.read(path)
                if name not in templates or api.confirm(f"覆盖模板 {name}？"):
                    templates[name] = spec
                    api.save(path, templates)
    return False


POLICY = "/usr/local/lib/jieshu-portstate.py"


def owned_command(api, port, *args, env=None, owner=None, policy=(POLICY,)):
    owner = owner or api.run(*policy, "identity", port, capture=True)
    if args[0] == "portbw":
        installed = Path("/usr/local/sbin/portbw").resolve()
        if (installed == Path("/usr/local/lib/portbw-tbf/portbw.py")
                and installed.read_bytes() != Path(__file__).with_name("portbw.py").read_bytes()):
            raise api.Failure("本机 TBF 版本与菜单不一致，请先安全升级限速组件")
    if (args[0] == "portbw" and owner != "-"
            and Path("/usr/local/sbin/portbw").resolve() == Path("/usr/local/lib/portbw/portbw.py")):
        raise api.Failure("旧版常驻 portbw 只支持独立端口策略，请使用其独立命令管理。")
    api.run(*policy, "manage", port, owner, *args, env=env)


def rule_plan(api, p, family, owner=None, *, ips="", new=False, remove=False, batch=False):
    helper = runpy.run_path(str(Path(__file__).with_name("jieshu-portstate.py")))
    try:
        current, kind, pending = helper["principal"](int(p))
        owners, data, version = helper["snapshot"](p, family)
    except (OSError, ValueError, KeyError, RuntimeError, TypeError, subprocess.SubprocessError) as exc:
        raise api.Failure(f"端口 {p} 无法确认归属：{exc}") from exc
    if pending or (owner and owner != current):
        raise api.Failure("节点已变化或待清理，请重新查询")
    if "!" in owners.values():
        raise api.Failure(f"端口 {p} 归属异常，核对运行与持久化配置")
    if ips:
        requested = {ip.removesuffix("/32") for ip in ips.split()}
        owners = {k: v for k, v in owners.items() if k in requested}
        if new and owners:
            raise api.Failure("以下黑名单已存在，未重复添加：" + "、".join(owners))
        if remove and set(owners) != requested:
            raise api.Failure("部分地址未登记，请重新核对")
    if remove and not owners:
        raise api.Failure("没有可解除的规则")
    choices = {"-" if x == "legacy" else x for x in owners.values()}
    if len(choices) > 1:
        raise api.Failure("混合归属，请按归属分开移出指定地址")
    target = next(iter(choices), current)
    if target not in ("-", current):
        raise api.Failure("规则已失配，禁止接管")
    if kind == "主节点" and family != "limit" and choices and target != "-":
        raise api.Failure("永久主节点的访问限制应为独立端口规则，请核查")
    if owner and target != owner:
        raise api.Failure("已有独立端口规则，请从主菜单处理")
    if not choices and not owner:
        if kind == "主节点" and family != "limit":
            target = "-"
        elif kind not in ("主节点", "无受管节点"):
            choice = field(f"端口 {p} · {kind}  1. 节点专属（随节点清理）  2. 独立端口（长期保留）  0. 返回", "1")
            if choice not in ("1", "2"):
                raise api.Failure("已取消")
            target = current if choice == "1" else "-"
    label = "独立端口" if target == "-" else "节点专属"
    if not batch:
        print(f"本机端口 {p} · {kind} · {label}" + (f" · {len(owners)} 条" if owners else " · 新建"))
    return current, dict(JIESHU_FAMILY=family, JIESHU_TARGET=target, JIESHU_VERSION=version), data


def clear_group(app, api, family, ports):
    plans = {}
    for p in sorted(set(ports), key=int):
        plans[p] = rule_plan(api, p, family, remove=True, batch=True)
    if not plans:
        return
    independent = [p for p, (_, env, _) in plans.items() if env["JIESHU_TARGET"] == "-"]
    print("解除端口：" + "、".join(plans))
    print(f"节点专属 {len(plans)-len(independent)}，独立端口 {len(independent)}：" + "、".join(independent))
    if field("包含以上全部归属，输入 全部 确认解除") != "全部":
        return
    for p, (current, env, _) in plans.items():
        if family == "white":
            command = ("bash", app.source / "jieshu-admin.sh", "white-del")
            env.update(PORT=p, P=p)
        else:
            command = ("portbw", "del", p)
        owned_command(api, p, *command, env=env, owner=current,
                      policy=(sys.executable, "-I", app.source / "jieshu-portstate.py"))
        print(f"已解除端口 {p}")


def firewall(app, api, selected_port=None, *, owned=True, owner=None):
    rows = [("查看端口封禁", "pause-list"), ("查看来源黑名单", "black-list"),
            ("查看来源白名单", "white-list"), ("封禁端口", "pause"), ("恢复端口", "unpause"),
            ("加入黑名单", "black-add"), ("移出黑名单", "black-del"), ("清空端口黑名单", "black-clear"),
            ("添加或替换端口白名单", "white-set"), ("解除端口白名单", "white-del")]
    if selected_port is None:
        if api.installed("socks5"):
            rows.append(("从 SOCKS5 成功访问历史创建白名单", "white-history"))
        rows.append(("批量解除全部来源白名单", "white-clear"))
    labels = {action: label for label, action in rows}
    submenu(api, "访问限制" + (" · 节点专属" if selected_port and owned else ""), rows,
            lambda op: firewall_action(app, api, op, labels[op], selected_port, owned, owner))


def firewall_action(app, api, operation, label, selected_port, owned, owner):
    if operation == "white-clear":
        report = app.script("jieshu-admin.sh", "white-list", capture=True)
        view = runpy.run_path(str(Path(__file__).with_name("jieshu-views.py")))["whitelist_view"]
        ports = dict.fromkeys(view(report))
        clear_group(app, api, "white", ports)
        return
    if operation == "white-history":
        runpy.run_path(str(app.source / "jieshu-history.py"))["menu"](app, api, integer)
        return
    if operation.endswith("-list"):
        views = runpy.run_path(str(Path(__file__).with_name("jieshu-views.py")))
        if operation == "white-list":
            views["whitelist_view"](app.script("jieshu-admin.sh", operation, capture=True), selected_port)
        else:
            views["blacklist_view" if operation == "black-list" else "pause_view"](api, selected_port)
        return
    p = selected_port or integer(api, "本机监听端口（请核对，尤其是 SSH 端口）", 1, 65535)
    if selected_port and owned and not owner:
        raise api.Failure("节点实例身份缺失，禁止修改")
    env = {"PORT": p, "P": p}
    if operation in ("black-add", "black-del"):
        addresses = field("IPv4 或规范 CIDR，多个用空格分隔").split()
        if not addresses:
            raise api.Failure("至少输入一个来源地址。")
        env["IPS"] = " ".join(str(ipaddress.IPv4Network(item)) for item in addresses)
    if operation == "white-set":
        proto = choose("协议范围", [("TCP", "tcp"), ("UDP", "udp"), ("TCP 和 UDP", "both")])
        if not proto:
            return
        v4 = field("允许的 IPv4 列表，空格分隔；留空拦截非回环 IPv4").split()
        v6 = field("允许的 IPv6 列表，空格分隔；留空拦截非回环 IPv6").split()
        if not (v4 or v6):
            raise api.Failure("至少输入一个放行地址。")
        env.update(PROTO=proto, IPS4=" ".join(str(ipaddress.IPv4Address(item)) for item in v4),
                   IPS6=" ".join(str(ipaddress.IPv6Address(item)) for item in v6))
    family = "pause" if operation in ("pause", "unpause") else operation.split("-")[0]
    current, scope, _ = rule_plan(api, p, family, owner if owned else None, ips=env.get("IPS", ""),
                                  new=operation == "black-add",
                                  remove=operation in ("unpause", "black-del", "white-del", "black-clear"))
    env.update(scope)
    if api.confirm(f"{label}，目标本机端口 {p}，继续？"):
        if scope["JIESHU_TARGET"] != "-" and operation == "pause":
            api.run(sys.executable, "-I", app.source / "jieshu-portstate.py", "pause", p, current, env=env)
        else:
            owned_command(api, p, "bash", app.source / "jieshu-admin.sh", operation, env=env, owner=current,
                          policy=(sys.executable, "-I", app.source / "jieshu-portstate.py"))


def auto_limit_options(api, *, previous=None):
    parameters = (
        ("up", "基础上传 Mbps", "50"), ("down", "基础下载 Mbps", "50"),
        ("trigger", "触发阈值百分比", "80"), ("after", "触发时长（秒填 s，分钟填 m）", "60s"),
        ("auto-up", "降档上传 Mbps", "20"), ("auto-down", "降档下载 Mbps", "20"),
        ("hold", "保护时长（如 120s）", "120s"), ("cooldown", "冷却时长（如 0s）", "0s"),
    )
    if previous and previous.get("auto"):
        auto = previous["auto"]
        values = {d: f"{previous['base'][d]/1e6:.6f}".rstrip("0").rstrip(".") for d in ("up", "down")}
        values.update({"auto-"+d: f"{auto['limit'][d]/1e6:.6f}".rstrip("0").rstrip(".") for d in ("up", "down")})
        values.update({key: f"{auto[key]}s" for key in ("after", "hold", "cooldown")})
        values["trigger"] = f"{auto['trigger_bp']/100:g}"
        return {key: field(label, values[key]) for key, label, _ in parameters}
    print("默认：基础 ↑50 ↓50 Mbps，80% 累计 60 秒，降至 ↑20 ↓20 Mbps，保护 120 秒，冷却 0 秒。")
    profile = choose("自动限速参数", [("使用默认值", "default"), ("自定义", "custom")])
    if not profile:
        return None
    options = {}
    for flag, label, default in parameters:
        options[flag] = field(label, default) if profile == "custom" else default
    return options


def auto_limit_args(options):
    return [part for flag, value in options.items() for part in (f"--{flag}", value)]


def limit_history(api, port=None):
    submenu(api, "查询时段", [("最近 24 小时", "recent"), ("全部留存日志", "all")],
            lambda scope: limit_history_query(api, port, scope))


def limit_history_query(api, port, scope):
    args = ["journalctl", "--no-pager", "-u", "portbw-tbf.service", "-o", "json", "--output-fields=MESSAGE"]
    if scope == "recent":
        args.append("--since=24 hours ago")
    log = api.run(*args, capture=True, env={"TZ": "Asia/Shanghai"})
    event = re.compile(rf"^{port or '[0-9]{1,5}'} (?:up|down): ")
    beijing = timezone(timedelta(hours=8))
    found = False
    for line in log.splitlines():
        entry = json.loads(line)
        message = entry.get("MESSAGE")
        if isinstance(message, str) and event.match(message):
            timestamp = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000, beijing)
            print(f"{timestamp.isoformat(timespec='seconds')} {message}")
            found = True
    if not found:
        print("暂无限速历史记录。")


def live_limit(api, port, view):
    print("实时刷新当前速率、采样和计时，按 Ctrl+C 返回。")
    try:
        while True:
            print(time.strftime("%H:%M:%S"))
            if not view(api, port, detailed=True):
                return
            time.sleep(2)
    except KeyboardInterrupt:
        print()


BATCH_LIMIT_TYPES = {"wg": " WG-NAT 临时节点", "vless": "普通 VLESS 临时节点", "socks5": " SOCKS5 节点"}


def batch_limit(app, api):
    while True:
        print("\n—— 批量端口限速 ——")
        for number, name in enumerate(BATCH_LIMIT_TYPES.values(), 1):
            print(f"  {number}. 为全部{name}设置自动限速")
        print("  4. 解除本机全部端口限速\n  5. 返回")
        action = choose_number([*BATCH_LIMIT_TYPES, "clear", None])
        if action is None:
            return
        try:
            batch_limit_action(app, api, action)
        except (api.Failure, ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"未完成：{error}")


def select_batch_targets(targets, before, policy_owner):
    fresh, owned, independent, unknown = [], [], [], []
    for node in targets:
        p = node["port"]
        if p not in before:
            fresh.append(node)
            continue
        owner = policy_owner(before[p])
        expected = node["meta"].get("PORTBW_OWNER") if node["kind"] == "hy2" else node.get("instance")
        if owner == "-":
            independent.append(p)
        elif owner == expected and re.fullmatch("[0-9a-f]{32}", owner or ""):
            owned.append(node)
        else:
            unknown.append(p)
    print(f"未限速 {len(fresh)}，已有专属 {len(owned)}，跳过独立 {len(independent)}，跳过异常 {len(unknown)}")
    for label, group in (("独立", independent), ("异常", unknown)):
        if group:
            print(label + "端口：" + "、".join(map(str, group)))
    if not owned:
        return fresh
    print("已有专属端口：" + "、".join(str(n["port"]) for n in owned))
    mode = choose("批量范围", [("仅设置未限速节点（推荐）", "new"),
                              ("同时替换已有专属限速（含自定义）", "replace")])
    return fresh + owned if mode == "replace" else fresh if mode == "new" else []


def batch_limit_action(app, api, action):
    if action == "clear":
        policies = api.read(Path("/var/lib/portbw-tbf/policies.json")).get("ports", {})
        clear_group(app, api, "limit", policies)
        return
    landing = {"wg": "nat", "vless": "local"}.get(action)
    nodes = [node for _, node in node_rows(api)]
    targets = [node for node in nodes if not node["main"] and (
        node["kind"] == "socks5" if action == "socks5" else
        node["kind"] == "vless" and node["landing"] == landing
    )]
    protected = {22, 443}
    connection = os.environ.get("SSH_CONNECTION", "").split()
    if len(connection) == 4 and connection[-1].isdigit():
        protected.add(int(connection[-1]))
    ports = [int(n["port"]) for n in targets]
    port_counts = Counter(int(node["port"]) for node in nodes)
    if protected.intersection(ports) or any(port_counts[port] > 1 for port in ports):
        raise api.Failure("此批次含受保护端口或重复端口，未应用。")
    if not targets:
        print(f"没有可选的{BATCH_LIMIT_TYPES[action]}。")
        return
    helper = runpy.run_path(str(Path(__file__).with_name("jieshu-portstate.py")))
    try:
        before = helper["read_policies"]()
    except (RuntimeError, KeyError, TypeError) as exc:
        raise api.Failure("无法核对已有策略") from exc
    targets = select_batch_targets(targets, before, helper["policy_owner"])
    if not targets:
        print("没有可应用的端口，未修改。")
        return
    ports = [int(n["port"]) for n in targets]
    options = auto_limit_options(api)
    if options is None or not api.confirm("为以下端口设置自动限速（参数变化时重设计时）？"
                                          + "、".join(map(str, sorted(ports)))):
        return
    args = auto_limit_args(options)
    applied = 0
    for n in targets:
        try:
            owner = n.get("instance")
            if not isinstance(owner, str) or not re.fullmatch(r"[0-9a-f]{32}", owner):
                raise api.Failure("无法确认所选节点实例。")
            owned_command(api, n["port"], "portbw", "auto", "set", n["port"], *args, owner=owner,
                          env={"JIESHU_EXPECT_POLICY": json.dumps(before.get(n["port"]))})
            applied += 1
        except (api.Failure, OSError, subprocess.SubprocessError) as error:
            print(f"端口 {n['port']} 未更新：{error}")
    print(f"已更新 {applied} 个端口，未更新 {len(ports) - applied} 个。")


def limiter(app, api, selected_port=None, *, owner=None):
    actions = [("查看现有限速", "report"), ("查看限速历史", "logs"),
               ("查看自动限速状态", "auto-status"), ("实时查看采样和保护倒计时", "live"),
               ("设置静态限速", "set"), ("修改上传限速", "up"), ("修改下载限速", "down"),
               ("启用自动限速", "auto"), ("关闭自动限速", "off"), ("取消此端口限速", "del")]
    if not selected_port:
        actions.extend((("核查全部限速的内核规则", "audit"), ("批量限速", "batch")))
    submenu(api, "端口限速" + (" · 节点专属" if owner else ""), actions,
            lambda action: limit_action(app, api, action, selected_port, owner))


def limit_action(app, api, action, selected_port, owner):
    if action in ("report", "audit", "auto-status", "live"):
        view = runpy.run_path(str(app.source / "jieshu-views.py"))["limit_view"]
        if action == "audit":
            view(api, audit=True)
        elif action == "report":
            view(api, selected_port)
        else:
            port = selected_port or integer(api, "限制的本机端口", 1, 65535)
            if action == "live":
                live_limit(api, port, view)
            else:
                view(api, port, detailed=True)
        return
    if action == "logs":
        port = selected_port or integer(api, "输入本机端口（留空查询全部）", 1, 65535, optional=True)
        limit_history(api, port)
        return
    if action == "batch":
        batch_limit(app, api)
        return
    p = selected_port or integer(api, "限制的本机端口", 1, 65535)
    # Use the release's helper on portbw-only installations as well.
    policy = (sys.executable, "-I", app.source / "jieshu-portstate.py")
    owner, env, previous = rule_plan(api, p, "limit", owner, remove=action in ("off", "del"))
    if previous and previous.get("auto"):
        if action == "set" and not api.confirm("设置静态限速将关闭现有自动模式，继续？"):
            return
        if action in ("up", "down"):
            print("仅修改基础速度，保留自动参数及保护、冷却截止时间。")
    if action in ("set", "auto", "up", "down"):
        if action == "set":
            args = ["portbw", "set", p, decimal(api, "上传 Mbps"), decimal(api, "下载 Mbps")]
        elif action in ("up", "down"):
            args = ["portbw", action, p, decimal(api, "上传 Mbps" if action == "up" else "下载 Mbps")]
        else:
            options = auto_limit_options(api, previous=previous)
            if options is None:
                return
            args = ["portbw", "auto", "set", p, *auto_limit_args(options)]
    elif api.confirm(f"调整端口 {p} 的限速？"):
        args = ["portbw", "auto", "off", p] if action == "off" else ["portbw", "del", p]
    else:
        return
    owned_command(api, p, *args, owner=owner, policy=policy, env=env)


def find_port(api, value, rows=None):
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise api.Failure("请输入 1 到 65535 的端口号")
    port = str(int(value))
    rows = node_rows(api) if rows is None else rows
    candidates = [(label, n) for label,n in rows if port in (n["port"],n.get("public",n["port"]))]
    if not candidates:
        print(f"未找到端口 {port} 对应的节点")
        return None
    if len(candidates) == 1:
        return candidates[0][1]
    return choose("此端口匹配多个节点，请核对本机和公网端口",
                  [(f"{label} · 公网 {n.get('public', n['port'])}", n) for label,n in candidates])


def manage_node(app, api, node):
    while node:
        try:
            if not node_action(app, api, node):
                return
        except (api.Failure, ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"未完成：{error}")


LIMIT_FIELDS = (("connections", "用户并发（0 关闭）", 0, 2048),
                ("connection_rate", "每60秒新建连接（0 关闭）", 0, 4095),
                ("maxconn", "节点最大连接数", 1, 4096))


def limit_flags(values):
    return ["--connections", str(values["connections"]), "--rate", str(values["connection_rate"]),
            "--maxconn", str(values["maxconn"])]


def edit_connections(api, previous=None):
    values = dict(previous or {"connections": 0, "connection_rate": 0, "maxconn": 512})
    for k, label, low, high in LIMIT_FIELDS:
        values[k] = int(integer(api, label, low, high, default=str(values[k])))
    if values["connections"] > values["maxconn"]:
        raise api.Failure("用户并发不能高于节点最大连接数")
    return values


def connection_limits(api, execute, ref, confirm_change):
    data = json.loads(execute("socks5", "limits", ref, capture=True))
    old = {k: data[k] for k, *_ in LIMIT_FIELDS}
    def summary(values):
        return " / ".join(str(values[k] or "关闭") for k, *_ in LIMIT_FIELDS)
    print("配置值（用户并发 / 每60秒新建 / 节点最大）：" + summary(old))
    if data["pending"] or data["override"]:
        print("有待恢复事务或服务覆盖，实际限制可能不同，请先核实。")
        return
    mode = choose("连接限制", [("修改参数（回车保留原值）", "edit"), ("恢复默认：关闭 / 关闭 / 512", "reset")])
    if not mode:
        return
    new = edit_connections(api, old) if mode == "edit" else dict(connections=0, connection_rate=0, maxconn=512)
    if new == old:
        print("配置未变，无需重启。")
        return
    if confirm_change(f"{summary(old)} → {summary(new)}，仅重启此运行中的节点并断开现有连接，确认？"):
        execute("socks5", "limits-set", ref, *limit_flags(new), "--confirm",
                env={"JIESHU_EXPECT_LIMITS": json.dumps(old)})


def node_action(app, api, node):
    p, name, socks = node["port"], node["id"], node["kind"] == "socks5"
    owner = node.get("instance")
    ref = p if socks and name.isdecimal() else name
    scope = {"JIESHU_EXPECT_INSTANCE": owner} if owner else {}

    def execute(*args, env=None, **kwargs):
        return api.run(*args, env={**(env or {}), **scope}, **kwargs)

    actions = [("查看详情", "show"), ("查看连接链接", "link"),
               ("设置总配额并清零", "quota"), ("取消配额", "quota-del"),
               ("查询 IP 限制或占位", "ips"), ("设置 IP 限制", "ip-set"),
               ("取消 IP 限制", "ip-del"), ("查看当前 TCP 连接", "connections"), ("查看节点运行日志", "logs"),
               ("访问限制", "firewall")]
    if api.installed("socks5-traffic" if socks else "vless-traffic"):
        actions.append(("每日流量", "traffic"))
    if socks or api.installed("vless-abuse"):
        actions.append(("滥用 / 访问审计", "audit"))
    if api.installed("portbw"):
        actions.append(("端口限速", "limit"))
    if not node["main"]:
        actions.extend([("延长有效期", "renew"), ("仅清零已用流量", "quota-clear"),
                        ("修改本期剩余流量", "quota-remaining"), ("删除节点", "delete")])
        if not socks:
            actions.append(("重设总配额并保留周期", "quota-reset"))
    if socks:
        actions.append(("SOCKS5 连接限制", "limits"))
    action = choose(f"管理 {name} · {p}", actions)
    if action is None:
        return False
    if owner and execute(POLICY, "identity", p, capture=True) != owner:
        print("节点实例已变化，请从总览重新选择。")
        return False
    if action == "limits":
        connection_limits(api, execute, ref, api.confirm)
    elif action == "connections":
        report = execute("ss", "-Htn", "state", "established", f"( sport = :{p} )", capture=True)
        runpy.run_path(str(app.source / "jieshu-views.py"))["tcp_connections"](report, p)
    elif action == "logs":
        unit = f"socks5-@{name}.service" if socks else "xray.service" if node["main"] else f"{name}.service"
        count = integer(api, "最近日志行数", 1, 1000, default="80")
        execute("journalctl", "--no-pager", "-u", unit, "-n", count, "-o", "short-iso", env={"TZ": "Asia/Shanghai"})
    elif action == "show":
        if socks:
            result = execute("socks5", "show", ref, capture=True, check=False)
        else:
            result = execute("vless_audit.sh", *(("--tag", name) if not node["main"] else ()),
                             env={"COLUMNS": "240"}, capture=True, check=False)
        runpy.run_path(str(app.source / "jieshu-views.py"))["node_detail"](node, result)
    elif action == "link":
        if socks:
            execute("socks5", "link", ref)
        else:
            path = (Path("/root/vless_reality_vision_url.txt") if node["main"] else
                    Path("/var/lib/vless-reality/temp") / f"{name}.url")
            print(path.read_text(encoding="utf-8").strip())
    elif action == "ips":
        if socks:
            execute("socks5", "ip-show", ref)
        else:
            runpy.run_path(str(app.source / "jieshu-views.py"))["vless_ip_view"](api, node)
    elif action == "ip-set":
        limit = integer(api, "最大来源 IP 数量", 1)
        sticky = integer(api, "占位秒数", 1, default="120")
        execute(*(["socks5", "ip-set", ref, limit, sticky] if socks else ["ip_set.sh", p, limit, sticky]))
    elif action == "ip-del":
        if api.confirm(f"解除 {name} 的来源 IP 数量限制？"):
            execute(*(["socks5", "ip-del", ref] if socks else ["ip_del.sh", p]))
    elif action == "quota":
        amount = decimal(api, "配额 GiB")
        if api.confirm(f"设置 {name} 的配额为 {amount} GiB；原命令可能重置当前用量。继续？"):
            execute(*(["socks5", "pq-set", ref, amount, "--confirm-reset"] if socks else ["pq_add.sh", p, amount]))
    elif action == "quota-del":
        if api.confirm(f"解除 {name} 的配额并清除本期配额状态？"):
            execute(*(["socks5", "pq-del", ref] if socks else ["pq_del.sh", p]))
    elif action == "renew":
        unit = choose("续期时长单位", [("分钟", 60), ("小时", 3600), ("天", 86400)])
        if unit:
            seconds = str(int(integer(api, "延长时长", 1, 2147483647 // unit)) * unit)
            if api.confirm(f"从端口 {p} 的原到期时间延长 {seconds} 秒？运行中的目标节点可能短暂断开。"):
                args = ["socks5", "renew", ref] if socks else ["vless_extend.sh", p]
                execute(*args, seconds, "--confirm")
    elif action in ("quota-reset", "quota-remaining", "quota-clear"):
        value = "" if action == "quota-clear" else decimal(
            api, "重置后配额 GiB" if action == "quota-reset" else "本期剩余 GiB")
        if api.confirm(f"为端口 {p} 执行此次配额变更？原周期与每日真实流量记录保留。"):
            if socks:
                execute("socks5", "pq-clear" if action == "quota-clear" else "pq-remaining", ref,
                        *([value] if value else []), "--confirm-reset")
            else:
                env = {"PORT": p, "LEFT_GIB" if action == "quota-remaining" else "GIB": value}
                app.script("jieshu-admin.sh", "quota-reset" if action == "quota-clear" else action, env={**env, **scope})
    elif action == "audit":
        days = integer(api, "查询天数" if socks else "查询天数（0 查创建以来留存日志）",
                       1 if socks else 0, 90, default="7")
        if socks:
            def access_audit(report):
                flags = []
                if report == "access-errors":
                    count = integer(api, "错误明细条数（0 显示全部）", 0, 10000, default="50")
                    flags = ["--all"] if count == "0" else ["--limit", count]
                execute("socks5", report, p, days, *flags)
            submenu(api, "访问审计", [("访问概览", "access"), ("完整域名排行", "access-domains"),
                                  ("错误码与明细", "access-errors")], access_audit)
        else:
            execute("vless-abuse", env={"PORT": p, "DAYS": days})
    elif action == "traffic":
        def node_traffic(mode):
            execute("socks5-traffic" if socks else "vless_traffic", "main" if node["main"] else p,
                    *(("--json",) if mode == "json" else ()))
        submenu(api, "每日流量查询", [("查看逐日明细", "table"), ("显示完整历史 JSON", "json")], node_traffic)
    elif action == "delete":
        if api.confirm(f"永久删除节点 {name}（端口 {p}）及其配额和 IP 限制？"):
            if socks:
                execute("socks5", "del", ref)
            else:
                execute("vless_cleanup_one.sh", name, env={"FORCE": "1"})
            return False
    elif action == "firewall":
        firewall(app, api, p, owned=not node["main"], owner=owner)
    elif action == "limit":
        if not owner and not node["main"]:
            raise api.Failure("节点实例身份缺失，禁止修改")
        if not owner:
            owner = api.run(sys.executable, "-I", app.source / "jieshu-portstate.py", "identity", p, capture=True)
        limiter(app, api, p, owner=owner)
    return True


def overview(api, app, views):
    if not (api.installed("vless") or api.installed("socks5")):
        return
    sort = "port"
    selected = "all"
    _, nodes = views["snapshot"](api)
    while True:
        items = nodes.copy()
        if selected == "soon":
            items = [n for n in items if n["ttl"] is not None and 0 < n["ttl"] <= 7*86400]
        elif selected == "quota":
            items = [n for n in items if n["left"] == 0]
        elif selected == "broken":
            items = [n for n in items if views["abnormal"](n)]
        items.sort(key=lambda n: (int(n["port"]),) if sort == "port" else
                   ((n[sort] is None), n[sort] or 0, int(n["port"])))
        views["render"](items)
        if not items:
            print("当前筛选无节点。")
        value = input("输入端口管理，S 排序，F 筛选，R 刷新，D 原版明细，0 返回: ").strip().lower()
        if value in ("", "0"):
            return
        if value == "s":
            sort = choose("排序", [("按端口", "port"), ("按有效期", "ttl"), ("按剩余流量", "left")]) or sort
        elif value == "f":
            selected = choose("筛选", [("全部", "all"), ("七天内到期", "soon"), ("配额耗尽", "quota"),
                                     ("异常", "broken")]) or selected
        elif value == "r":
            _, nodes = views["snapshot"](api)
        elif value == "d":
            for name, args in (("vless", ("vless_audit.sh",)), ("socks5", ("socks5", "audit"))):
                if api.installed(name):
                    result = api.run(*args, check=False)
                    if result.returncode:
                        print(f"{name} 原版审计发现异常或检查未完成（退出码 {result.returncode}）。")
            input("按回车返回节点总览。")
        else:
            try:
                node = find_port(api, value)
            except api.Failure as error:
                print(f"未完成：{error}")
                continue
            if node:
                manage_node(app, api, node)
                _, nodes = views["snapshot"](api)


def node_batches(app, api, views):
    submenu(api, "批量操作与待清理节点", [("查看并重试待清理节点", "retry"),
                                      ("清空全部 VLESS 临时节点", "vless"),
                                      ("清空全部 SOCKS5 节点", "socks5")],
            lambda action: node_batch_action(api, views, action))


def node_batch_action(api, views, action):
    rows = node_rows(api)
    if action == "retry":
        _, nodes = views["snapshot"](api, check_wg=False)
        by_id = {(n["kind"], n["id"]): n for _, n in rows}
        pending = [by_id[(n["kind"], n["id"])] for n in nodes if n["deleting"] and (n["kind"], n["id"]) in by_id]
        selection = choose("待清理端口", [(n["port"], n) for n in pending])
        if not selection or not api.confirm(f"重试永久清理端口 {selection['port']} 的原节点？"):
            return
        targets = [selection]
    else:
        targets = [n for _, n in rows if n["kind"] == action and not n["main"]]
        if not targets:
            print("当前无待删除节点")
            return
        print("将永久删除端口："+ "、".join(n["port"] for n in targets))
        if field("输入 全部 确认永久删除") != "全部":
            return
    failed = 0
    for node in targets:
        scope = {"JIESHU_EXPECT_INSTANCE": node["instance"]}
        try:
            if node["kind"] == "socks5":
                api.run("socks5", "del", node["id"], env=scope)
            else:
                api.run("vless_cleanup_one.sh", node["id"], env={**scope, "FORCE": "1"})
        except (api.Failure, OSError, subprocess.SubprocessError) as error:
            failed += 1
            print(f"端口 {node['port']} 未删除或待恢复：{error}")
    print(f"完成 {len(targets)-failed} 个，未完成 {failed} 个。")
    return False


def wg_manage(api, views):
    interfaces = [(label, name) for label, name, active in
                  (("NAT 出口", "wg-exit", api.installed("nat")), ("VLESS VPS", "wg-nat", api.installed("wg-vps")))
                  if active]
    if not interfaces:
        return
    while True:
        interface = interfaces[0][1] if len(interfaces) == 1 else choose("WG 接口", interfaces)
        if not interface:
            return
        actions = [("查看连接和接入服务器", "status"), ("立即尝试恢复", "reconcile"), ("查看故障日志", "logs"),
                   ("暂停自动恢复", "on"), ("恢复自动维护", "off"), ("查看本机公钥", "pub")]
        if interface == "wg-nat":
            actions.append(("握手、防泄漏与出网检查", "health"))
        else:
            actions.extend([("查看或控制 Peer 探测", "probe"), ("编辑已有 Peer", "edit"),
                            ("删除 Peer", "delete")])
        submenu(api, f"WireGuard 管理 · {interface}", actions,
                lambda action: wg_action(api, views, interface, action))
        if len(interfaces) == 1:
            return


def wg_action(api, views, interface, action):
    if action in ("status", "probe", "edit", "delete"):
        snapshot = json.loads(api.run("jieshu-wg", "status", interface, "--json", capture=True))
        peers = snapshot["peers"]
        if action == "status":
            print(f"{interface} · 本机隧道 IP {snapshot['address']}")
            print(f"接口{'运行中' if snapshot['live'] else '未运行'} · "
                  f"自动恢复{'已暂停' if snapshot['maintenance'] else '已启用'}")
            views["render_wg"](snapshot, peers)
        else:
            views["render_wg"](snapshot, peers, numbered=True)
            if peers and (peer := choose_number(peers, prompt="输入 Peer 序号，0 返回: ")):
                wg_peer_action(api, views, snapshot, peer, action)
    elif action == "reconcile" and api.confirm("立即检查并尝试恢复此接口？"):
        api.run("jieshu-wg", action, interface)
    elif action == "logs":
        api.run("journalctl", "--no-pager", "-u", f"jieshu-wg-reconcile@{interface}.service", "-n", "80",
                "-o", "short-iso", env={"TZ": "Asia/Shanghai"})
    elif action in ("on", "off"):
        label = "暂停自动恢复" if action == "on" else "恢复自动维护"
        if api.confirm(f"{interface} {label}？"):
            api.run("jieshu-wg", "maintenance", interface, action)
            print(f"{interface} 已{label}。")
    elif action == "pub":
        print((api.WGS / f"{interface}.pub").read_text(encoding="ascii").strip())
    elif action == "health":
        api.run("wg_nat_healthcheck.sh", timeout=45)


def wg_peer_action(api, views, snapshot, peer, action):
    interface, name = snapshot["interface"], peer["name"]
    expected = f"--expect-key={peer['key']}"
    if action == "probe":
        options = {"status": "查看状态", "once": "立即探测", "enable": "开启定时探测", "disable": "关闭定时探测"}
        choices = [(label, mode) for mode, label in options.items()]
        def probe_action(mode):
            if mode in ("enable", "disable") and not api.confirm(f"{options[mode]} · {name}？"):
                return
            if mode == "status":
                views["wg_probe_status"](peer)
                return
            result = json.loads(api.run("jieshu-wg", "probe", interface, mode, name, expected, "--json", capture=True))
            peer["probe"] = result["enabled"]
            views["wg_probe_status"](peer, result if mode == "once" else None)
        submenu(api, f"探测操作 · {name} · {peer['allowed']}", choices, probe_action)
    elif action == "delete":
        print("将删除以下接入服务器")
        views["render_wg"](snapshot, [peer])
        if api.confirm(f"删除 {name}（{peer['allowed']}）？该 VPS 的 WG-NAT 节点将失去出口。"):
            api.run("jieshu-wg", "delete", interface, name, expected)
            print(f"已删除 {name}（{peer['allowed']}）。")
    else:
        print(f"正在编辑 {name}（{peer['allowed']}）")
        endpoint = field("VPS 域名或 IPv4，VPS 主动连接填 -", peer["host"] or "-")
        endpoint = endpoint if endpoint == "-" else api.host(endpoint)
        args = [f"--endpoint={endpoint}"]
        if endpoint != "-":
            udp = integer(api, "VPS UDP 端口", 1, 65535, default=str(peer["port"] or 51820))
            args.append(f"--port={udp}")
        public_key = field("VPS 公钥（留空保留原值）")
        public_key = api.key(public_key) if public_key else peer["key"]
        if api.confirm(f"更新 {name}，保留已分配地址 {peer['allowed']}？"):
            api.run("jieshu-wg", "add", interface, name, public_key, expected, *args)


def menu(app, api):
    views = runpy.run_path(str(app.source / "jieshu-views.py"))
    while True:
        try:
            options = []
            if api.installed("vless") or api.installed("socks5"):
                options.extend([("全部节点", "overview"), ("按端口找节点", "manage"),
                                ("创建节点与模板", "create"), ("查询所有节点流量重置时间", "reset-time")])
            if api.installed("vless"):
                options.append(("导出有效 VLESS 订阅", "export"))
            if api.installed("vless-traffic") or api.installed("socks5-traffic"):
                options.append(("查看今日流量", "traffic"))
            if api.installed("vless") or api.installed("socks5") or api.installed("nat"):
                options.append(("黑白名单与端口封禁", "firewall"))
            if api.installed("portbw"):
                options.append(("端口限速", "limit"))
            options.append(("一键故障诊断", "doctor"))
            if api.installed("vless") or api.installed("socks5"):
                options.append(("批量操作与待清理节点", "batch"))
            if api.installed("wg-vps") or api.installed("nat"):
                options.append(("WG 出口管理", "wg"))
            options.extend([("安装或补装组件", "install"), ("状态与安装结果", "status"), ("安全更新", "update")])
            if app.pending.exists():
                options.extend([("续办或重新显示 WG 命令", "resume"), ("取消未完成计划", "cancel")])
            action = choose("jieshu 中文管理（也可直接输入端口）", options, port_entry=True)
            if action is None:
                return
            if action == "install":
                installation(app, api)
            elif action == "status":
                app.status(views["render_table"])
            elif action == "update":
                app.script("jieshu.sh", "update-plan")
            elif action == "resume":
                api.run(api.BIN / "jieshu", "resume")
            elif action == "cancel":
                with api.deployment_lock():
                    if api.confirm("取消计划？已安装的组件和已登记的 Peer 会保留。"):
                        app.pending.unlink(missing_ok=True)
            elif action == "create":
                create_node(app, api)
            elif action == "manage":
                while (value := field("本机或公网映射端口（0 或留空返回）")) not in ("", "0"):
                    try:
                        manage_node(app, api, find_port(api, value))
                    except api.Failure as error:
                        print(f"未完成：{error}")
            elif isinstance(action, tuple) and action[0] == "port":
                manage_node(app, api, find_port(api, action[1]))
            elif action == "overview":
                overview(api, app, views)
            elif action == "reset-time":
                rows = [("按端口", "port"), ("按最近重置时间", "reset"), ("只看指定端口", "selected")]
                submenu(api, "重置时间查询", rows, lambda sort: views["reset_view"](
                    api, sort, lambda: integer(api, "本机端口", 1, 65535, optional=True)))
            elif action == "doctor":
                views["diagnose"](app, api)
            elif action == "batch":
                node_batches(app, api, views)
            elif action == "export":
                api.run("vless_temp_sub.sh")
                print("订阅已保存至 /root/vless_temp_subscription.txt")
                if api.confirm("在当前终端显示订阅及连接凭据？"):
                    api.run("cat", "/root/vless_temp_subscription.txt")
            elif action == "traffic":
                if api.installed("vless-traffic"):
                    api.run("vless_traffic")
                if api.installed("socks5-traffic"):
                    api.run("socks5-traffic")
            elif action == "firewall":
                firewall(app, api)
            elif action == "limit":
                limiter(app, api)
            elif action == "wg":
                wg_manage(api, views)
        except (api.Failure, ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"未完成：{error}")
