import io
import json
import os
from pathlib import Path
import re
import runpy
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from contextlib import redirect_stdout
from unittest.mock import patch


VIEWS = runpy.run_path(str(Path(__file__).resolve().parents[1] / "jieshu-views.py"))
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Terminal(io.StringIO):
    def isatty(self):
        return True


class ViewTests(unittest.TestCase):
    def capture(self, call, *, width=120, stream=None, **env):
        result = stream if stream is not None else io.StringIO()
        with patch.dict(os.environ, {"COLUMNS": str(width), "TERM": "xterm-256color", **env}), redirect_stdout(result):
            call()
        return result.getvalue()

    def assert_aligned(self, text, columns):
        width = None
        start = None
        for line in ANSI.sub("", text).splitlines():
            if line.startswith("┏"):
                start = VIEWS["display_width"](line)
                self.assertLessEqual(start, columns)
            if line.startswith(("┏", "┃", "┣", "┗")):
                width = VIEWS["display_width"](line)
                self.assertEqual(width, start, line)
        self.assertIsNotNone(width)

    def test_vless_details_keep_selected_wrapped_row_precision_and_audit_status(self):
        tag = "vless-temp-a-long-name-that-needs-wrapping"
        rows = [
            list(VIEWS["VLESS_DETAIL"]),
            ["main/xray.service", "active", "443", "4", "yes", "none", "-", "-", "-", "-", "permanent",
             "-", "-", "-", "-"],
            [tag[:22], "failed", "43000", "6", "no", "stale", "8.00GiB", "10.50KiB", "7.99GiB",
             "0.0001%", "31d00h00m05s", "2027-01-01 09:00:36", "2", "0", "33"],
            [tag[22:], "", "", "", "", "", "", "", "", "", "", "", "", "", ""],
        ]
        frame = lambda row: "┃" + "│".join(row) + "┃"
        report = "\n".join([frame(rows[0]), "┣━┫", frame(rows[1]), "┣━┫",
                            frame(rows[2]), frame(rows[3]), "┗━┛"])
        node = {"main": False, "id": tag, "kind": "vless", "label": "WG-NAT"}
        result = SimpleNamespace(stdout=report, stderr="", returncode=1)
        for width in (70, 118, 160):
            with self.subTest(width=width):
                rendered = self.capture(lambda: VIEWS["node_detail"](node, result), width=width)
                self.assert_aligned(rendered, width)
                for value in (tag, "WG-NAT", "10.50KiB", "0.0001%", "2027-01-01 09:00:36",
                              "33s", "31天0时0分5秒", "状态异常", "退出码 1"):
                    self.assertIn(value, rendered)
                self.assertNotIn("main/xray.service", rendered)

    def test_socks_details_preserve_exact_bytes_and_unknown_live_quota(self):
        data = dict(id="lab", created=1704067200, unit_active=True, sticky=22, pending=False,
                    quota=dict(original=1099511627777, saved=15, realtime_available=False,
                               live_used=None, remaining_estimate=1099511627762))
        node = {"kind": "socks5"}
        result = SimpleNamespace(stdout=json.dumps(data), stderr="", returncode=0)
        rendered = self.capture(lambda: VIEWS["node_detail"](node, result), width=70)
        self.assert_aligned(rendered, 70)
        for value in ("2024-01-01 08:00:00", "1,099,511,627,777 B", "1,099,511,627,762 B",
                      "估算剩余", "未知", "实时计数可用", "22s"):
            self.assertIn(value, rendered)

    def test_overview_keeps_fields_at_narrow_and_wide_widths(self):
        main = dict(port="443", label="VLESS", status="运行中", ttl=None, expires=None,
                    quota=None, used=None, left=None, pending=False, slots=None, iplimit=0,
                    limit="未限速", firewall="无", wg=None, grace=0)
        nat = dict(main, port="44887", label="WG-NAT", ttl=86401, expires=1799232345,
                   quota=4 * 1024**3, used=1024**2, left=4 * 1024**3 - 1024**2,
                   slots=1, iplimit=2, sticky=120, wg="连接超时，标记路由异常", grace=1799222345,
                   limit="上传40Mbps 监测 / 下载18Mbps 降速保护", firewall="白名单、已封禁")
        socks = dict(main, port="41000", public="42000", label="SOCKS5", quota=1024,
                     used=1024, left=0)
        small = dict(socks, port="41001", public="41001", quota=2 * 1024**3,
                     used=3 * 1024, left=2 * 1024**3 - 3 * 1024)
        for width in (70, 80, 100, 118, 180):
            with self.subTest(width=width):
                rendered = self.capture(lambda: VIEWS["render"]([main, nat, socks, small]), width=width)
                self.assert_aligned(rendered, width)
                self.assertEqual(rendered.count("┏"), 1)
                self.assertEqual(rendered.count("┗"), 1)
                for value in ("SOCKS5", "WG-NAT", "公网", "42000", "北京时间", "4.00 GiB", "1.00 MiB",
                              "用量%", "0.02%", "0.0001%", "1/2", "120s", "用尽", "已封禁", "下18",
                              "标记路由异常", "清理宽限剩余"):
                    self.assertIn(value, rendered)

    def test_color_is_applied_only_to_terminal_status_without_changing_width(self):
        draw = lambda: VIEWS["render_table"](("端口", "状态"), [("443", "运行中"), ("50000", "配置异常")], right=(0,))
        with patch.dict(os.environ, clear=True):
            colored = self.capture(draw, stream=Terminal())
            plain = self.capture(draw)
            disabled = self.capture(draw, stream=Terminal(), NO_COLOR="1")
        self.assertIn("\x1b[32m运行中\x1b[0m", colored)
        self.assertIn("\x1b[31m配置异常\x1b[0m", colored)
        self.assertEqual(ANSI.sub("", colored), plain)
        self.assertEqual(disabled, plain)
        self.assert_aligned(colored, 120)

    def test_wg_status_and_peer_picker_share_one_frame_at_every_width(self):
        peer = dict(name="lab-vps", allowed="10.66.66.3/32", host="vps.example.net", port=51820,
                    actual="192.0.2.30:51820", loaded=True, fresh=True,
                    handshake=1704067200, age=45, repair="healthy")
        waiting = dict(peer, name="lab-offline", host="", actual="(none)", handshake=0,
                       age=None, fresh=False, repair="waiting_for_peer")
        for width in (70, 80, 118, 160):
            with self.subTest(width=width):
                rendered = self.capture(lambda: VIEWS["render_wg"](
                    {"role": "exit", "live": True}, [peer, waiting], numbered=True), width=width)
                self.assert_aligned(rendered, width)
                self.assertEqual(rendered.count("┏"), 1)
                for value in ("序号", "北京时间", "2024-01-01", "08:00:00", "0分45秒",
                              "近期已握手", "尚未握手", "由对端发起"):
                    self.assertIn(value, rendered)
                self.assertNotIn("1704067200", rendered)

    def test_restriction_tables_preserve_rule_details_and_filter_node_port(self):
        whitelist = ("【端口 40000】 正常 | 开机恢复：已启用\n协议：TCP、UDP\n"
                     "TCP IPv4：192.0.2.44\nTCP IPv6：2001:db8::5\n"
                     "UDP IPv4：192.0.2.44\nUDP IPv6：2001:db8::6\n"
                     "【端口 40001】 未生效 | 开机恢复：未启用\n协议：TCP\n"
                     "TCP IPv4：192.0.2.45\nTCP IPv6：全部拦截")
        with TemporaryDirectory() as directory:
            rendered = self.capture(lambda: VIEWS["whitelist_view"](whitelist, "40000", directory=Path(directory)),
                                    width=70)
        self.assert_aligned(rendered, 70)
        for value in ("40000", "TCP", "UDP", "192.0.2.44", "2001:db8::5", "2001:db8::6", "未启用"):
            self.assertIn(value, rendered)
        self.assertNotIn("40001", rendered)

    def test_whitelist_rows_merge_only_matching_live_and_saved_rules(self):
        def block(port, values, boot="未启用"):
            lines = [f"【端口 {port}】 正常 | 开机恢复：{boot}"]
            for protocol, ipv4 in values:
                lines += [f"{protocol} IPv4：{ipv4}", f"{protocol} IPv6：禁止"]
            return "\n".join(lines)

        report = "\n".join((
            block(10000, [("UDP", "192.0.2.2"), ("TCP", "192.0.2.1")]),
            block(9000, [("UDP", "192.0.2.1、192.0.2.2"), ("TCP", "192.0.2.2、192.0.2.1")]),
            block(10001, [("UDP", "192.0.2.1")]),
            block(9001, [("TCP", "192.0.2.1"), ("UDP", "192.0.2.1")], "已启用"),
        ))
        with TemporaryDirectory() as directory:
            saved = Path(directory) / "9001.nft"
            saved.write_text('add rule inet s5wl_9001 input meta nfproto ipv4 iifname != "lo" tcp dport 9001 '
                             'ip saddr != { 192.0.2.1 } drop\n'
                             'add rule inet s5wl_9001 input meta nfproto ipv6 iifname != "lo" tcp dport 9001 drop\n',
                             encoding="utf-8")
            result = self.capture(lambda: VIEWS["whitelist_view"](report, directory=saved.parent))
        rows = [tuple(cell.strip() for cell in line[1:-1].split("│"))
                for line in result.splitlines() if re.match(r"^┃ *[0-9]", line)]
        self.assertEqual([(r[0], r[3]) for r in rows], [
            ("9000", "TCP+UDP"), ("9001", "TCP"), ("9001", "UDP"),
            ("10000", "TCP"), ("10000", "UDP"), ("10001", "UDP"),
        ])
        self.assertEqual([r[2] for r in rows if r[0] == "9001"], ["已启用", "未启用"])

    def test_pause_rows_keep_single_protocol_and_pending_restore(self):
        owner = "a" * 32
        tcp = 'iifname != "lo" tcp dport {} reject with tcp reset'
        udp = 'iifname != "lo" udp dport {} drop'
        reports = {
            "tables": "table inet pause_vless_10000\ntable inet pause_vless_9000",
            "pause_vless_10000": tcp.format(10000) + f' comment "jieshu-node:{owner}"',
            "pause_vless_9000": "\n".join((tcp.format(9000), udp.format(9000))),
        }
        api = SimpleNamespace(run=lambda *args, **_: SimpleNamespace(
            returncode=0, stdout=reports[args[-2] if args[-1] == "input" else args[-1]]))
        with TemporaryDirectory() as directory:
            (Path(directory) / "10000").write_text(owner, encoding="ascii")
            result = self.capture(lambda: VIEWS["pause_view"](api, directory=Path(directory)))
        rows = [tuple(cell.strip() for cell in line[1:-1].split("│")[:4])
                for line in result.splitlines() if re.match(r"^┃ *[0-9]", line)]
        self.assertEqual(rows, [
            ("9000", "TCP+UDP", "已封禁", "未登记"),
            ("10000", "TCP", "已封禁", "已登记"),
            ("10000", "UDP", "未生效", "已登记"),
        ])

    def test_blacklist_rows_pair_legacy_and_keep_different_protocol_rules(self):
        cidr = (
            'ip saddr 192.0.2.0/24 udp dport 10000 counter packets 0 bytes 0 drop comment "jshcidr:10000:192.0.2.0/24"\n'
            'ip saddr 198.51.100.1 tcp dport 10000 counter packets 1 bytes 60 drop comment "jshcidr:10000:198.51.100.1/32"\n'
            'ip saddr 203.0.113.1 meta l4proto { 6, 17 } th dport 10001 counter drop comment "jshcidr:10001:203.0.113.1/32"'
        )
        legacy = ('elements = { 192.0.2.1 . 9000 }\n'
                  'meta l4proto { tcp, udp } ip saddr . th dport @banned drop')
        reports = {"jsh_cidrban": cidr, "jsh_ipban": legacy, "jsh-cidrban.service": ""}
        api = SimpleNamespace(run=lambda *args, **_: SimpleNamespace(returncode=0, stdout=reports[args[-1]]))
        with TemporaryDirectory() as directory:
            (Path(directory) / "jsh-cidrban.nft").write_text(cidr.splitlines()[1], encoding="utf-8")
            result = self.capture(lambda: VIEWS["blacklist_view"](api, directory=Path(directory)))
        rows = [tuple(cell.strip() for cell in line[1:-1].split("│"))
                for line in result.splitlines() if re.match(r"^┃ *[0-9]", line)]
        self.assertEqual([(r[0], r[1], r[2], r[5]) for r in rows], [
            ("9000", "TCP+UDP", "192.0.2.1", "未启用"),
            ("10000", "TCP", "198.51.100.1", "已启用"),
            ("10000", "UDP", "192.0.2.0/24", "未启用"),
            ("10001", "TCP+UDP", "203.0.113.1", "未启用"),
        ])

    def test_reset_table_uses_metadata_only_and_orders_upcoming_entries(self):
        step = VIEWS["D30"]
        valid = dict(port="45000", label="WG-NAT", quota=1000, pending=False, deleting=False,
                     created=100, reset=100+step, interval=step, expires=100+2*step)
        unlimited = dict(valid, port="443", label="VLESS", quota=None, reset=0, interval=0)
        broken = dict(valid, port="45001", reset=200+step)
        api = type("NoKernelQueries", (), {"run": lambda *_: self.fail("unexpected kernel probe")})()
        with patch.dict(VIEWS["reset_view"].__globals__, {"reset_records": lambda _: [unlimited, valid, broken]}), \
                patch.object(VIEWS["time"], "time", return_value=200):
            rendered = self.capture(lambda: VIEWS["reset_view"](api, "reset", lambda: self.fail("unexpected port prompt")))
        self.assert_aligned(rendered, 120)
        self.assertLess(rendered.index("45000"), rendered.index("443"))
        for value in ("下次重置（北京时间）", "等待重置", "不限量", "配置异常"):
            self.assertIn(value, rendered)

    def test_vless_reset_table_accepts_historical_and_renewal_anchors(self):
        created = 1794899401
        quota_created = created + 1
        step = VIEWS["D30"]
        meta = {"CREATE_EPOCH": str(created), "EXPIRE_EPOCH": str(created + 3 * step), "LANDING": "nat"}
        quota = {"ORIGINAL_LIMIT_BYTES": "53687091200", "CREATED_EPOCH": str(quota_created),
                 "RESET_INTERVAL_SECONDS": str(step), "REBUILD_PENDING": "0"}
        cases = (
            ("historical quota", quota_created + step, quota, "等待重置"),
            ("historical quota after reset", quota_created + 2 * step, quota, "等待重置"),
            ("renewal starts a cycle at node creation", created + step, quota, "等待重置"),
            ("misaligned with both anchors", quota_created + step + 1, quota, "配置异常"),
            ("deadline at the anchor", quota_created, quota, "配置异常"),
            ("missing deadline", 0, quota, "配置异常"),
            ("wrong interval", quota_created + step, dict(quota, RESET_INTERVAL_SECONDS="86400"), "配置异常"),
            ("interrupted rebuild", quota_created + step, dict(quota, REBUILD_PENDING="1"), "配置异常"),
        )
        api = SimpleNamespace(installed=lambda _: False)
        for name, reset, data, expected in cases:
            with self.subTest(case=name):
                record = ("node", False, "40101", meta, dict(data, NEXT_RESET_EPOCH=str(reset)))
                with patch.dict(VIEWS["reset_view"].__globals__, {"vless_records": lambda _: [record]}), \
                        patch.object(VIEWS["time"], "time", return_value=created + 100):
                    rendered = self.capture(lambda: VIEWS["reset_view"](api, "selected", lambda: "40101"))
                self.assertIn(expected, rendered)

    def test_reset_table_hides_deadlines_at_or_after_expiry(self):
        step = VIEWS["D30"]
        valid = dict(port="40020", label="VLESS", quota=1000, pending=False, deleting=False,
                     created=200, reset=200 + step, interval=step, expires=200 + step + 1)
        at_expiry = dict(valid, port="40010", created=100, reset=100 + step, expires=100 + step)
        after_expiry = dict(at_expiry, port="40011", expires=at_expiry["expires"] - 1)
        records = [at_expiry, after_expiry, valid]
        with patch.dict(VIEWS["reset_view"].__globals__, {"reset_records": lambda _: records}), \
                patch.object(VIEWS["time"], "time", return_value=300):
            rendered = self.capture(lambda: VIEWS["reset_view"](None, "reset", lambda: None))
        rows = [tuple(cell.strip() for cell in line[1:-1].split("│"))
                for line in rendered.splitlines() if re.match(r"^┃ *[0-9]", line)]
        self.assertEqual([row[0] for row in rows], ["40020", "40010", "40011"])
        self.assertEqual(rows[0][3:], (VIEWS["timestamp"](valid["reset"]), "29天23时", "等待重置"))
        for row in rows[1:]:
            self.assertEqual(row[2:], ("30天", "—", "—", "到期前无下次重置"))

    def test_rule_snapshot_keeps_table_declaration_and_rejects_other_families(self):
        nftables = [
            {"table": {"family": "inet", "name": "s5m_ip"}},
            {"table": {"family": "ip", "name": "s5m_ip"}},
            {"chain": {"family": "inet", "table": "s5m_ip", "name": "input"}},
            {"rule": {"family": "inet", "table": "s5m_quota", "chain": "input"}},
        ]
        self.assertEqual(VIEWS["table_rows"](nftables, "s5m_ip"), [nftables[0], nftables[2]])

    def test_abnormal_includes_missing_guards_and_unknown_state(self):
        node = dict(status="运行中", wg=None, pending=False, limit="未限速", firewall="无", guard="正常")
        self.assertFalse(VIEWS["abnormal"](node))
        for field, value in (("guard", "防护异常"), ("guard", "无法确认"), ("limit", "无法确认"),
                             ("firewall", "封禁未加载"), ("firewall", "白名单未加载"), ("wg", "故障")):
            self.assertTrue(VIEWS["abnormal"](dict(node, **{field: value})))

    def limit_api(self, audit_status=0):
        auto = dict(limit=dict(up=18_000_000, down=15_000_000), trigger_bp=10000,
                    after=45, hold=120, cooldown=30)
        entries = [dict(port=43018, policy=dict(base=dict(up=40_000_000, down=40_000_000), auto=auto),
                        directions=dict(up=dict(target=18_000_000, phase="hold", healthy=True,
                                               mbps=16.4, window_mbps=14.2, seconds=10, drops=6),
                                        down=dict(target=40_000_000, phase="monitor", healthy=False,
                                                  error="缺少队列")))]
        def run(*command, **kwargs):
            if command[0] == "ss":
                return "tcp LISTEN 0 4096 *:43018 *:*"
            self.assertTrue(kwargs["capture"])
            self.assertFalse(kwargs["check"])
            self.assertEqual(command[-1], "--json")
            return SimpleNamespace(stdout=json.dumps(entries), stderr="", returncode=audit_status)
        return SimpleNamespace(run=run, Failure=ValueError)

    def test_limit_summary_preserves_rates_and_protection_fields(self):
        rendered = self.capture(lambda: VIEWS["limit_view"](self.limit_api()), width=80)
        self.assert_aligned(rendered, 80)
        self.assertEqual(rendered.count("┏"), 1)
        for field in ("18/40", "40/40", "18/15", "100%", "45s", "120s", "30s", "异常"):
            self.assertIn(field, rendered)

    def test_limit_detail_and_failed_audit_still_render_telemetry_table(self):
        for audit in (False, True):
            with self.subTest(audit=audit):
                rendered = self.capture(lambda: self.assertEqual(
                    VIEWS["limit_view"](self.limit_api(int(audit)), "43018", detailed=not audit, audit=audit),
                    not audit), width=80)
                self.assert_aligned(rendered, 80)
                self.assertEqual(rendered.count("┏"), 1)
                for field in ("上传", "下载", "16.4", "14.2", "10s", "丢包", "缺少队列", "异常"):
                    self.assertIn(field, rendered)
                if audit:
                    self.assertIn("限速内核校验失败", rendered)


if __name__ == "__main__":
    unittest.main()
