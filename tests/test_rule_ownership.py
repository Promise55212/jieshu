import json
from pathlib import Path
import runpy
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
H = runpy.run_path(str(ROOT / "jieshu-portstate.py"))
M = runpy.run_path(str(ROOT / "jieshu-menu.py"))
A, B = "a"*32, "b"*32


class RuleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.api = SimpleNamespace(Failure=ValueError)
        self.g = H["principal"].__globals__
        ctx = patch.dict(self.g, VLESS=self.root, SOCKS=self.root, WHITE=self.root, PAUSES=self.root,
                         TBF=self.root/"config", run=lambda *args: SimpleNamespace(stdout=""))
        ctx.start()
        self.addCleanup(ctx.stop)
        loader = patch.object(runpy, "run_path", return_value=H)
        loader.start()
        self.addCleanup(loader.stop)

    def node(self, owner=A, phase="active"):
        path = self.root/"nodes"/"test.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(dict(instance=owner, port=40001, phase=phase, expires=9999999999)))

    def test_explicit_independent_still_pins_instance(self):
        self.node()
        with patch("builtins.input", return_value="2"):
            expected, env, _ = M["rule_plan"](self.api, "40001", "limit")
        self.assertEqual((expected, env["JIESHU_TARGET"]), (A, "-"))
        self.node(B)
        self.assertNotEqual(H["identity_at"](40001), expected)
        self.assertEqual(H["describe"](40001, A), "已失配")
        self.node(B, "deleting")
        self.assertEqual(H["describe"](40001, B), "待清理")
        with self.assertRaises(ValueError):
            M["rule_plan"](self.api, "40001", "limit")

    def test_default_and_main(self):
        self.assertEqual(M["rule_plan"](self.api, "40001", "limit")[0], "-")
        self.node()
        with patch("builtins.input", return_value=""):
            self.assertEqual(M["rule_plan"](self.api, "40001", "limit")[1]["JIESHU_TARGET"], A)
        (self.root/"main").mkdir()
        (self.root/"main/main.env").write_text("PORT=444\nUUID=test\n")
        self.assertEqual(M["rule_plan"](self.api, "444", "white")[1]["JIESHU_TARGET"], "-")
        self.assertNotEqual(M["rule_plan"](self.api, "444", "limit")[1]["JIESHU_TARGET"], "-")

    def test_reject_bad_owner_and_existing_independent(self):
        self.node()
        for value in (None, "", 0, False, [], "-", "abc", B):
            self.g["TBF"].write_text(json.dumps({"version":1,"ports":{"40001":{"owner":value}}}))
            with self.assertRaises(ValueError):
                M["rule_plan"](self.api, "40001", "limit")
        self.g["TBF"].write_text(json.dumps({"version":1,"ports":{"40001":{"base":{"up":5}}}}))
        self.assertEqual(M["rule_plan"](self.api, "40001", "limit")[1]["JIESHU_TARGET"], "-")
        with self.assertRaises(ValueError):
            M["rule_plan"](self.api, "40001", "limit", A)

    def test_mixed_and_conflicting_bans(self):
        self.node()
        with patch.dict(self.g, stored=lambda _: None):
            book = H["Inventory"]()
        book.add("40001", "192.0.2.1", 0, A, "one")
        book.add("40001", "192.0.2.2", 0, "-", "two")
        with self.assertRaises(H["PortError"]):
            book.check_black_write()
        book.add("40001", "192.0.2.1", 1, A, "one")
        book.add("40001", "192.0.2.2", 1, "-", "two")
        with patch.dict(self.g, Inventory=lambda:book):
            plan = M["rule_plan"]
            with self.assertRaises(ValueError):
                plan(self.api, "40001", "black", remove=True)
            with self.assertRaises(ValueError):
                plan(self.api, "40001", "black", A, ips="192.0.2.2/32", remove=True)
            with self.assertRaises(ValueError):
                plan(self.api, "40001", "black", A, ips="192.0.2.1/32", new=True)
            self.assertEqual(plan(self.api, "40001", "black", A, ips="192.0.2.1/32", remove=True)[0], A)
            book.bans["40001"]["192.0.2.1"][1].clear()
            book.add("40001", "192.0.2.1", 1, "-", "conflict")
            with self.assertRaises(ValueError):
                plan(self.api, "40001", "black", A, ips="192.0.2.1/32", remove=True)

    def test_saved_white_requires_all_rows(self):
        path = self.root/"40001.nft"
        header = "add table inet s5wl_40001\nadd chain inet s5wl_40001 input {}\n"
        rule = 'add rule inet s5wl_40001 input tcp dport 40001 drop comment "jieshu-node:{}"\n'
        path.write_text(header+rule.format(A))
        first = H["snapshot"](40001, "white")
        self.assertEqual(first[0], {"*": A})
        for other in ("", A+"0", B):
            path.write_text(header+rule.format(A)+rule.format(other))
            second = H["snapshot"](40001, "white")
            self.assertNotEqual(first[2], second[2])
            self.assertEqual(second[0], {"*": "!"})

    def test_changed_rule_prevents_execution_under_port_lock(self):
        import os
        import sys
        from contextlib import nullcontext
        self.node()
        _, env, _ = M["rule_plan"](self.api, "40001", "limit", A)
        self.g["TBF"].write_text(json.dumps({"version":1, "ports":{"40001":{"owner":A}}}))
        with patch.dict(os.environ, env), patch.dict(self.g, locked=nullcontext), \
                patch.object(sys, "argv", ["portstate", "manage", "40001", A, "portbw", "del", "40001"]), \
                patch("subprocess.run") as invoke, patch("os.umask"):
            with self.assertRaisesRegex(H["PortError"], "规则或归属已改变"):
                H["main"]()
            invoke.assert_not_called()

    def test_existing_auto_defaults_and_static_confirmation(self):
        old = {"base":{"up":40500000,"down":50000000},"owner":A,
               "auto":{"limit":{"up":10000000,"down":15000000},"trigger_bp":9750,
                       "after":60,"hold":120,"cooldown":15}}
        with patch("builtins.input", return_value=""):
            options = M["auto_limit_options"](self.api, previous=old)
        self.assertEqual(options, {"up":"40.5","down":"50","auto-up":"10","auto-down":"15",
                                   "trigger":"97.5","after":"60s","hold":"120s","cooldown":"15s"})
        self.node()
        self.g["TBF"].write_text(json.dumps({"version":1, "ports":{"40001":old}}))
        self.api.confirm = lambda question: False
        with patch("builtins.input", side_effect=AssertionError("取消后仍要求输入")):
            M["limit_action"](SimpleNamespace(source=ROOT), self.api, "set", "40001", A)
