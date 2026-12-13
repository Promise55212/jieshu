from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


MENU = runpy.run_path(str(Path(__file__).resolve().parents[1] / "jieshu-menu.py"))
INSTANCE = "a" * 32


def managed_node(port, kind="vless", **fields):
    return {"port": str(port), "kind": kind, "main": False, "landing": "local", "instance": INSTANCE, **fields}


class MenuTests(unittest.TestCase):
    def test_overview_keeps_filters_and_sort_after_audit_and_invalid_port(self):
        nodes = [dict(port="40010", ttl=30, left=0), dict(port="40021", ttl=20, left=0),
                 dict(port="40101", ttl=10, left=500)]
        render = Mock()
        views = {"snapshot": Mock(return_value=(0, nodes)), "render": render}
        api = SimpleNamespace(Failure=ValueError, installed=lambda name: name == "vless",
                              run=Mock(return_value=SimpleNamespace(returncode=0)))
        printed = io.StringIO()
        answers = ["f", "3", "s", "2", "d", "", "abc", "0"]
        with redirect_stdout(printed), patch("builtins.input", side_effect=answers) as menu_input:
            MENU["overview"](api, None, views)
        self.assertIn(call("按回车返回节点总览。"), menu_input.call_args_list)
        self.assertIn("请输入 1 到 65535 的端口号", printed.getvalue())
        self.assertEqual([item.args[0] for item in render.call_args_list], [
            nodes, nodes[:2], [nodes[1], nodes[0]], [nodes[1], nodes[0]], [nodes[1], nodes[0]],
        ])
        api.run.assert_called_once_with("vless_audit.sh", check=False)

    def test_vless_ip_query_distinguishes_disabled_empty_active_and_failed(self):
        app = SimpleNamespace(source=Path(__file__).resolve().parents[1])
        node = dict(port="40021", id="vless-temp-test", kind="vless", main=False)
        cases = (
            ("none\n", 0, "0", "未启用 IP 限制"),
            ("none\n", 0, "3", "IP 限制配置或防护状态异常"),
            ("active|3|\n", 0, "3", "占位 0/3，当前无占位"),
            ("active|3|192.0.2.11 192.0.2.12\n", 0, "3", "占位 2/3\n192.0.2.11\n192.0.2.12"),
            ("stale\n", 0, "3", "IP 限制配置或防护状态异常"),
            ("", 1, "3", "无法读取 IP 限制或占位状态"),
        )
        for stdout, returncode, expected_limit, message in cases:
            with self.subTest(message=message):
                api = SimpleNamespace(installed=lambda _: False, Failure=RuntimeError,
                                      fields=lambda _: {"IP_LIMIT": expected_limit},
                                      run=Mock(return_value=SimpleNamespace(stdout=stdout, returncode=returncode)))
                printed = io.StringIO()
                with patch.dict(MENU["node_action"].__globals__, {"choose": Mock(side_effect=["ips", None])}), \
                        redirect_stdout(printed):
                    MENU["manage_node"](app, api, node)
                self.assertIn(message, printed.getvalue())
                self.assertEqual(api.run.call_args.args[-1], node["port"])
                self.assertIs(api.run.call_args.kwargs["capture"], True)

    def test_action_failure_stays_in_submenu_and_zero_returns_to_parent(self):
        api = SimpleNamespace(Failure=ValueError)
        handle = Mock(side_effect=[ValueError("测试失败"), None])
        with patch("builtins.input", side_effect=["1", "1", "0"]) as menu_input:
            MENU["submenu"](api, "测试子菜单", [("查看结果", "view")], handle)
        self.assertEqual(menu_input.call_count, 3)
        self.assertEqual(handle.call_args_list, [call("view"), call("view")])

    def test_install_component_back_returns_to_presets(self):
        api = SimpleNamespace(Failure=ValueError,
                              COMPONENTS={name: (name,) for name in ("vless-traffic", "vless-abuse", "portbw")})
        app = SimpleNamespace(start=Mock())
        with patch("builtins.input", side_effect=["1", "0", "0"]) as menu_input:
            MENU["installation"](app, api)
        self.assertEqual(menu_input.call_count, 3)
        app.start.assert_not_called()

    def test_wg_delete_shows_target_and_requires_confirmation_then_stays_in_menu(self):
        peer = {"name": "lab-offline", "key": "lab-pub", "allowed": "10.66.66.3/32"}
        state = {"interface": "wg-exit", "peers": [peer]}
        for confirmed in (False, True):
            api = SimpleNamespace(Failure=ValueError, installed=lambda name: name == "nat",
                                  run=Mock(return_value=json.dumps(state)), confirm=Mock(return_value=confirmed))
            draw = Mock()
            with patch("builtins.input", side_effect=["9", "1", "0"]) as menu_input:
                MENU["wg_manage"](api, {"render_wg": draw})
            self.assertEqual(menu_input.call_count, 3)
            self.assertEqual(draw.call_args_list, [
                call(state, [peer], numbered=True), call(state, [peer]),
            ])
            self.assertIn("lab-offline（10.66.66.3/32）", api.confirm.call_args.args[0])
            invocations = [call("jieshu-wg", "status", "wg-exit", "--json", capture=True)]
            if confirmed:
                invocations.append(call("jieshu-wg", "delete", "wg-exit", "lab-offline", "--expect-key=lab-pub"))
            self.assertEqual(api.run.call_args_list, invocations)

    def test_batch_respects_protected_ssh_port(self):
        api = SimpleNamespace(Failure=ValueError, confirm=Mock())
        owned = Mock()
        cases = [("22", []), ("443", []), ("59350", []),
                 ("40001", [("SOCKS5", managed_node(40001, "socks5"))])]
        for port, extra in cases:
            rows = [("WG-NAT", managed_node(port, landing="nat")), *extra]
            with self.subTest(port=port), patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.1 42000 192.0.2.2 59350"}), \
                    patch.dict(MENU["batch_limit"].__globals__, {
                        "node_rows": lambda *_: rows, "owned_command": owned,
                    }):
                with self.assertRaisesRegex(ValueError, "受保护端口"):
                    MENU["batch_limit_action"](None, api, "wg")
        api.confirm.assert_not_called()
        owned.assert_not_called()

    def test_batch_actions_use_stored_types_local_ports_and_defaults(self):
        api = SimpleNamespace(read=lambda _: {}, Failure=ValueError, confirm=Mock(return_value=True))
        owned = Mock()
        app = SimpleNamespace(script=Mock())
        rows = [("显示标签与类型不同", managed_node(52000, landing="nat")),
                ("WG-NAT · 显示标签", managed_node(52001)),
                ("SOCKS5", managed_node(52002, "socks5", public="62002")),
                ("Main", managed_node(443, main=True)),
                ("未知类型", managed_node(52003, landing="unknown"))]
        printed = io.StringIO()
        with patch.dict(MENU["batch_limit"].__globals__, {"node_rows": lambda *_: rows, "owned_command": owned}), \
                patch("builtins.input", side_effect=["1", "1", "2", "1", "3", "1", "4", "5"]), redirect_stdout(printed):
            MENU["batch_limit"](app, api)
        listing = printed.getvalue().split("—— 自动限速参数 ——", 1)[0]
        self.assertIn("  1. 为全部 WG-NAT 临时节点设置自动限速\n"
                      "  2. 为全部普通 VLESS 临时节点设置自动限速\n"
                      "  3. 为全部 SOCKS5 节点设置自动限速\n"
                      "  4. 解除本机全部端口限速\n  5. 返回", listing)
        self.assertEqual([int(action.args[0].rsplit("？", 1)[1]) for action in api.confirm.call_args_list[:3]],
                         [52000, 52001, 52002])
        self.assertEqual(api.confirm.call_count, 3)
        expected = ("--up", "40", "--down", "40", "--trigger", "100", "--after", "60s",
                    "--auto-up", "18", "--auto-down", "18", "--hold", "120s", "--cooldown", "0s")
        self.assertEqual(owned.call_args_list, [
            call(api, port, "portbw", "auto", "set", port, *expected, owner=INSTANCE, env={"JIESHU_EXPECT_POLICY": "null"})
            for port in ("52000", "52001", "52002")
        ])
        app.script.assert_not_called()

    def test_batch_empty_cancel_and_unproven_nodes_do_not_write(self):
        api = SimpleNamespace(Failure=ValueError, confirm=Mock(side_effect=[False, True]))
        owned = Mock(side_effect=[api.Failure("端口已有独立限速"), None])
        rows = [("无身份", managed_node(52010, "socks5", instance=None)),
                ("无效身份", managed_node(52011, "socks5", instance="-")),
                ("冲突", managed_node(52012, "socks5")),
                ("可应用", managed_node(52013, "socks5"))]
        printed = io.StringIO()
        answers = ["2", "3", "1", "3", "2", "8", "9", "75", "4s", "2", "3", "15s", "4s", "0"]
        with patch.dict(MENU["batch_limit"].__globals__, {"node_rows": lambda *_: rows, "owned_command": owned}), \
                patch("builtins.input", side_effect=answers), redirect_stdout(printed):
            MENU["batch_limit"](None, api)
        self.assertIn("没有可选的普通 VLESS 临时节点。", printed.getvalue())
        for port in (52010, 52011):
            self.assertIn(f"端口 {port} 未更新：无法确认所选节点实例。", printed.getvalue())
        self.assertIn("端口 52012 未更新：端口已有独立限速", printed.getvalue())
        self.assertIn("已更新 1 个端口，未更新 3 个。", printed.getvalue())
        expected = ("--up", "8", "--down", "9", "--trigger", "75", "--after", "4s",
                    "--auto-up", "2", "--auto-down", "3", "--hold", "15s", "--cooldown", "4s")
        self.assertEqual(owned.call_args_list, [
            call(api, port, "portbw", "auto", "set", port, *expected, owner=INSTANCE, env={"JIESHU_EXPECT_POLICY": "null"})
            for port in ("52012", "52013")
        ])

    def test_vless_batch_type_uses_native_metadata_with_legacy_ordinary_records(self):
        main = Path("main.env")
        ordinary, nat, ambiguous = (Path(f"{name}.env") for name in ("ordinary", "nat", "ambiguous"))
        records = {
            main: {"PORT": "443"},
            ordinary: {"PORT": "52021", "TAG": "ordinary", "CREATE_EPOCH": "100", "UUID": "old"},
            nat: {"PORT": "52022", "TAG": "nat", "CREATE_EPOCH": "100", "UUID": "nat",
                  "LANDING": "nat", "WG_IF": "wg-nat"},
            ambiguous: {"PORT": "52023", "TAG": "ambiguous", "CREATE_EPOCH": "100", "UUID": "bad",
                        "WG_IF": "wg-nat"},
        }
        api = SimpleNamespace(MAIN=main, installed=lambda name: name == "vless", fields=records.__getitem__, port=int)
        temp_dir = SimpleNamespace(glob=lambda pattern: [ordinary, nat, ambiguous])
        with patch.dict(MENU["node_rows"].__globals__, {"Path": lambda _: temp_dir}):
            rows = MENU["node_rows"](api)
        self.assertEqual({node["id"]: node["landing"] for _, node in rows if not node["main"]},
                         {"ordinary": "local", "nat": "nat", "ambiguous": None})

    def test_selected_node_rule_removals_are_scoped(self):
        api = SimpleNamespace(confirm=Mock(return_value=True), run=Mock())
        app = SimpleNamespace(source=Path("/release"), script=Mock())
        owned = Mock()
        with patch.dict(MENU["firewall"].__globals__, {
            "choose": Mock(side_effect=["white-del", None]), "owned_command": owned,
            "rule_plan": lambda *a, **kw: (a[3], {"JIESHU_TARGET": a[3]}, None),
        }):
            MENU["firewall"](app, api, "40000", owner="a"*32)
        owned.assert_called_once_with(api, "40000", "bash", app.source / "jieshu-admin.sh",
                                       "white-del", env={"PORT": "40000", "P": "40000", "JIESHU_TARGET": "a"*32},
                                       owner="a"*32, policy=(sys.executable, "-I", app.source / "jieshu-portstate.py"))
        app.script.assert_not_called()

    def test_bulk_whitelist_removal_requires_confirmation_and_pins_ports(self):
        api = SimpleNamespace(installed=lambda _: False)
        script = Mock(return_value="【端口 40000】 正常\n【端口 40002】 正常")
        app = SimpleNamespace(script=script, source=Path("/release"))
        owned = Mock()
        with patch.dict(MENU["firewall"].__globals__, {
            "choose": Mock(side_effect=["white-clear", None]), "field": lambda *_: "全部",
            "rule_plan": lambda *a, **kw: ("-", {"JIESHU_TARGET": "-"}, None), "owned_command": owned,
        }):
            MENU["firewall"](app, api)
        self.assertEqual(script.call_args_list[0].args, ("jieshu-admin.sh", "white-list"))
        self.assertEqual([c.args[1] for c in owned.call_args_list], ["40000", "40002"])
        self.assertTrue(all(c.args[-1] == "white-del" for c in owned.call_args_list))

    def test_bulk_whitelist_shell_forwards_all_flag(self):
        bash = os.environ.get("JIESHU_TEST_BASH") or shutil.which("bash")
        if not bash:
            self.skipTest("bash is required to check the CLI dispatch")
        admin = Path(__file__).resolve().parents[1] / "jieshu-admin.sh"
        probe = 'python3() { [[ "$1" == -c && "$3" == --all && $# == 3 ]]; }; export -f python3; bash "$1" white-del --all'
        result = subprocess.run([bash, "--noprofile", "--norc", "-c", probe, "_", str(admin)],
                                env={**os.environ, "JIESHU_RULE_OWNER": "a"*32},
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_limit_menu_routes_reports_details_and_audit_to_tables(self):
        api = SimpleNamespace(run=Mock())
        app = SimpleNamespace(source=Path("/release"))
        cases = [("report", "43018", (api, "43018"), {}),
                 ("auto-status", "43018", (api, "43018"), {"detailed": True}),
                 ("audit", None, (api,), {"audit": True})]
        for action, port, expected, kwargs in cases:
            with self.subTest(action=action):
                view = Mock()
                loader = SimpleNamespace(run_path=Mock(return_value={"limit_view": view}))
                with patch.dict(MENU["limiter"].__globals__, {"choose": Mock(side_effect=[action, None]), "runpy": loader}):
                    MENU["limiter"](app, api, port)
                view.assert_called_once_with(*expected, **kwargs)
        api.run.assert_not_called()

    def test_limit_mutations_recheck_expected_instance(self):
        app = SimpleNamespace(source=Path("/release"))
        policy = (sys.executable, "-I", app.source / "jieshu-portstate.py")
        port = "43018"
        owner = "a" * 32
        mutations = {
            "set": ("set", port, "12", "12"),
            "up": ("up", port, "12"),
            "down": ("down", port, "12"),
            "auto": ("auto", "set", port, "--after", "60s"),
            "off": ("auto", "off", port),
            "del": ("del", port),
        }
        for selected, snapshot, current in ((None, None, owner), (port, owner, owner), (None, None, "-")):
            for action, args in mutations.items():
                with self.subTest(selected=selected, current=current, action=action):
                    api = SimpleNamespace(run=Mock(return_value=current), confirm=Mock(return_value=True))
                    with patch.dict(MENU["limit_action"].__globals__, {
                        "integer": Mock(return_value=port), "decimal": Mock(return_value="12"),
                        "rule_plan": lambda *a, **kw: (current, {"JIESHU_TARGET": current}, None),
                        "auto_limit_options": Mock(return_value={"after": "60s"}),
                    }):
                        MENU["limit_action"](app, api, action, selected, snapshot)
                    expected = [call(*policy, "manage", port, current, "portbw", *args, env={"JIESHU_TARGET": current})]
                    self.assertEqual(api.run.call_args_list, expected)

    def test_limit_history_filters_events_in_all_four_queries(self):
        messages = [
            "Started portbw-tbf.service", "Stopping portbw-tbf.service", "Deactivated successfully",
            "Stopped portbw-tbf.service", "43018 down: 自动降速 18 Mbps",
            "43018 down: 恢复基础速度 40 Mbps", "43019 up: 内核队列无法应用",
        ]
        log = "\n".join(json.dumps({"MESSAGE": message, "__REALTIME_TIMESTAMP": "1767225600000000"})
                        for message in messages)
        for port in (None, "43018"):
            for scope in ("recent", "all"):
                with self.subTest(port=port, scope=scope):
                    api = SimpleNamespace(run=Mock(return_value=log))
                    output = io.StringIO()
                    with redirect_stdout(output):
                        MENU["limit_history_query"](api, port, scope)
                    expected = messages[4:6] if port else messages[4:]
                    self.assertEqual(output.getvalue().splitlines(),
                                     [f"2026-01-01T08:00:00+08:00 {message}" for message in expected])
                    args = ["journalctl", "--no-pager", "-u", "portbw-tbf.service", "-o", "json",
                            "--output-fields=MESSAGE"]
                    if scope == "recent":
                        args.append("--since=24 hours ago")
                    api.run.assert_called_once_with(*args, capture=True, env={"TZ": "Asia/Shanghai"})

    def test_limit_history_treats_no_events_and_query_failure_differently(self):
        api = SimpleNamespace(run=Mock(return_value='{"MESSAGE":"Stopped portbw-tbf.service"}'))
        output = io.StringIO()
        with redirect_stdout(output):
            MENU["limit_history_query"](api, None, "all")
        self.assertEqual(output.getvalue().strip(), "暂无限速历史记录。")
        api.run.side_effect = OSError("journalctl unavailable")
        with self.assertRaisesRegex(OSError, "journalctl unavailable"), redirect_stdout(output):
            MENU["limit_history_query"](api, None, "all")
        self.assertEqual(output.getvalue().strip(), "暂无限速历史记录。")

    def test_live_limit_uses_table_and_interrupt_returns(self):
        api = SimpleNamespace(run=Mock())
        view = Mock(return_value=True)
        loader = SimpleNamespace(run_path=Mock(return_value={"limit_view": view}))
        clock = SimpleNamespace(strftime=lambda *_: "12:00:00", sleep=Mock(side_effect=KeyboardInterrupt))
        with patch.dict(MENU["limiter"].__globals__, {
            "choose": Mock(side_effect=["live", None]), "runpy": loader, "time": clock,
        }):
            MENU["limiter"](SimpleNamespace(source=Path("/release")), api, "43018")
        view.assert_called_once_with(api, "43018", detailed=True)
        api.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
