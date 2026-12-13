import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if importlib.util.find_spec("fcntl") is None:
    raise unittest.SkipTest("jieshu targets Linux.")

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("jieshu", ROOT / "jieshu.py")
jieshu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jieshu)

REF = "a" * 40


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        for name, value in {"STATE": root, "WGS": root / "wg", "MAIN": root / "main.env"}.items():
            override = patch.object(jieshu, name, value)
            override.start()
            self.addCleanup(override.stop)
        jieshu.WGS.mkdir()
        self.app = jieshu.Deployment()
        self.app.ref = REF

    def test_wg_tunnel_and_stats_order(self):
        self.assertEqual(self.app.plan(("wg-tools", "vless-traffic", "socks5-traffic")),
                         ["vless", "wg-vps", "wg-tools", "socks5", "vless-traffic", "socks5-traffic"])

    def test_legacy_payloads_include_node_code_and_exclude_business_data(self):
        payloads = jieshu.legacy_payloads(ROOT)
        self.assertEqual(set(payloads), {"vless", "wg-vps", "wg-tools"})
        self.assertEqual(payloads["wg-vps"][jieshu.BIN / "jieshu-wg"], (ROOT / "wg-reconcile.py").read_bytes())
        self.assertEqual(payloads["vless"][Path("/usr/local/lib/jieshu-portstate.py")],
                         (ROOT / "jieshu-portstate.py").read_bytes())
        paths = set().union(*(files.keys() for files in payloads.values()))
        self.assertFalse(any(path.is_relative_to(jieshu.VLESS_STATE) or path.name == "xray" for path in paths))

    def test_bootstrap_pins_both_copy_lines(self):
        for args in [("enroll", "id", "public-key", "-", 51820),
                     ("finish", "id", "public-key", "nat-key", "10.66.66.3/24", "-")]:
            line = jieshu.bootstrap_line(REF, *args)
            self.assertNotIn("\n", line)
            self.assertIn(f"/{REF}/jieshu.sh", line)
            self.assertIn(f"--ref {REF} {args[0]} ", line)

    def test_bootstrap_update_uses_the_selected_ref_without_resolving_main_again(self):
        releases = Path(self.directory.name) / "releases"
        selected = releases / REF
        selected.mkdir(parents=True)
        (selected / "jieshu.py").write_text("import json, sys\nprint(json.dumps(sys.argv))\n", encoding="utf-8")
        source = (ROOT / "jieshu.sh").read_text(encoding="utf-8")
        # Exercise the bootstrap with an isolated cache and without its root requirement.
        source = source.replace('root=/usr/local/lib/jieshu', f'root={shlex.quote(str(releases.parent))}')
        source = "\n".join(line for line in source.splitlines() if not line.startswith("[[ $EUID =="))
        for action, delegated in (("update", "update-plan"), ("status", "status")):
            with self.subTest(action=action):
                result = subprocess.check_output(["bash", "-c", source, "jieshu.sh", "--ref", REF, action], text=True)
                self.assertEqual(json.loads(result), [str(selected / "jieshu.py"), delegated])

    def test_latest_is_resolved_after_domain_and_retained_through_resume_and_finish(self):
        values = []

        def component(name, plan, **options):
            values.append((name, plan["domain"], plan["xray_version"]))
            if len(values) == 1:
                raise jieshu.Failure("interrupted")

        with patch.object(jieshu, "installed", return_value=False), patch.object(jieshu, "fields", return_value={}), \
                patch.object(self.app, "script", return_value="v26.4.1") as resolve, \
                patch.object(self.app, "component", side_effect=component), \
                patch.object(self.app, "print_nat_line") as first_copy, \
                patch.object(self.app, "apply_receipt"), patch.object(self.app, "publish"):
            with patch("builtins.input", side_effect=["vps.example.org", ""]) as prompt:
                with self.assertRaisesRegex(jieshu.Failure, "interrupted"):
                    self.app.start(["wg-tools"])
            self.assertEqual([c.args[0] for c in prompt.call_args_list], [
                "VLESS 公网域名（请先手工设置 A 记录）: ", "Xray 核心版本（留空安装官方最新版）: "])
            self.app.resume()
            plan = jieshu.read(self.app.pending)
            self.assertTrue(plan["wait_wg"])
            self.assertEqual(plan["xray_version"], "v26.4.1")
            first_copy.assert_called_once()
            public = "A" * 43 + "="
            (jieshu.WGS / "wg-nat.pub").write_text(public)
            self.app.finish(SimpleNamespace(vps_key=public, nat_key=public, address="10.66.66.3/24",
                                            endpoint="-", plan_id=plan["id"]))
        resolve.assert_called_once_with("vless.sh", "--resolve-xray-version", capture=True,
                                        env={"XRAY_VERSION": "latest"})
        self.assertFalse(self.app.pending.exists())
        self.assertEqual(values[-1], ("wg-tools", "vps.example.org", "v26.4.1"))
        self.assertTrue(all(version == "v26.4.1" for _, _, version in values))

    def test_explicit_version_is_normalized_before_installation(self):
        with patch.object(jieshu, "installed", return_value=False), \
                patch.object(self.app, "script", return_value="v26.3.27") as resolve, \
                patch.object(self.app, "continue_plan"), patch("builtins.input") as prompt:
            self.app.start(["vless"], "vps.example.org", {"xray_version": "26.3.27"})
        prompt.assert_not_called()
        resolve.assert_called_once_with("vless.sh", "--resolve-xray-version", capture=True,
                                        env={"XRAY_VERSION": "26.3.27"})
        self.assertEqual(jieshu.read(self.app.pending)["xray_version"], "v26.3.27")

    def test_invalid_version_does_not_create_a_plan(self):
        with patch.object(jieshu, "installed", return_value=False), \
                patch.object(self.app, "script", side_effect=jieshu.Failure("非法 XRAY_VERSION")), \
                patch.object(self.app, "continue_plan") as install:
            with self.assertRaisesRegex(jieshu.Failure, "非法 XRAY_VERSION"):
                self.app.start(["vless"], "vps.example.org", {"xray_version": "bad"})
        install.assert_not_called()
        self.assertFalse(self.app.pending.exists())

    def test_existing_vless_does_not_resolve_versions_even_if_requested(self):
        with patch.object(jieshu, "installed", return_value=True), patch.object(self.app, "script") as resolve, \
                patch.object(self.app, "continue_plan"), patch("builtins.input") as prompt:
            self.app.start(["vless"], options={"xray_version": "v1.2.3"}, update=True)
        self.assertNotIn("xray_version", jieshu.read(self.app.pending))
        resolve.assert_not_called()
        prompt.assert_not_called()

    def test_existing_main_updates_tools_without_invoking_the_core_installer(self):
        jieshu.MAIN.write_text("PORT=443\n")
        self.app.versions.write_text(json.dumps({"vless": {"fingerprint": "old"}}))
        with patch.object(jieshu, "installed", return_value=True), patch.object(jieshu, "unit_active", return_value=True), \
                patch.object(self.app, "script") as script, patch.object(jieshu, "run") as run, \
                patch.dict(jieshu.COMPONENTS, {"vless": ("VLESS", ("vless.sh",), jieshu.MAIN)}):
            self.app.component("vless", {"xray_version": "v26.3.27"}, update=True)
        script.assert_called_once_with("vless.sh", env={"JIESHU_MENU_INSTALL": "1"})
        run.assert_not_called()

    def test_regular_updates_never_enter_legacy_adoption(self):
        with patch.object(jieshu, "installed", side_effect=lambda name: name == "vless"), \
                patch.object(self.app, "legacy_upgrade") as adopt, \
                patch.object(self.app, "publish") as publish, patch.object(self.app, "start") as start, \
                patch.object(jieshu, "confirm", return_value=True):
            self.app.versions.write_text(json.dumps({"vless": {"fingerprint": self.app.fingerprint("vless")}}))
            self.app.update()
            publish.assert_called_once_with(replace=True)
            self.app.versions.write_text(json.dumps({"vless": {"fingerprint": "previous"}}))
            self.app.update()
            start.assert_called_once_with(["vless"], update=True)
        adopt.assert_not_called()

    @patch.object(jieshu, "save")
    def test_waiting_for_wg_defers_selected_components(self, save):
        plan = {"steps": ["vless", "wg-vps", "wg-tools", "portbw"], "wait_wg": True, "update": False}
        with patch.object(self.app, "component") as install, patch.object(self.app, "print_nat_line") as output:
            self.app.continue_plan(plan)
        self.assertEqual([call.args[0] for call in install.call_args_list], ["vless", "wg-vps"])
        output.assert_called_once_with(plan)
        self.assertEqual(save.call_count, 2)

    @patch.object(jieshu, "installed", return_value=True)
    def test_equivalent_component_skips_installer(self, installed):
        self.app.versions.write_text(json.dumps({"vless": {"fingerprint": self.app.fingerprint("vless")}}))
        with patch.object(self.app, "script") as script:
            self.app.component("vless", {})
        script.assert_not_called()

    @patch.object(jieshu, "installed", return_value=True)
    def test_nat_resume_preserves_the_original_intent(self, installed):
        intent = jieshu.STATE / "nat-init.json"
        intent.write_text(json.dumps({"ref": REF, "listen": 44000}))
        with patch.object(self.app, "component") as component:
            with self.assertRaises(jieshu.Failure):
                self.app.prepare_exit(43000)
            self.app.prepare_exit(44000)
        component.assert_called_once_with("nat", {"listen": 44000, "retry_component": "nat"})
        self.assertFalse(intent.exists())

    @patch.object(jieshu, "ensure_iproute2")
    @patch.object(jieshu, "run")
    def test_nat_refuses_overlapping_connected_network(self, run, ensure):
        run.return_value = json.dumps([{"ifname": "wg-other", "addr_info": [
            {"local": "10.66.66.4", "prefixlen": 24}]}])
        with self.assertRaisesRegex(jieshu.Failure, "wg-other"):
            jieshu.check_wg_network("wg-exit", "10.66.66.2/24")

    def test_existing_gateway_cannot_be_replaced_by_finish(self):
        parent = jieshu.WGS / "wg-nat.jieshu"
        parent.mkdir()
        (parent / "state.json").write_text(json.dumps({"address": "10.66.66.3/24",
            "peers": {"gateway": {"key": "current", "host": "", "port": 0}}}))
        with self.assertRaises(jieshu.Failure):
            self.app.apply_receipt({"nat": "different", "address": "10.66.66.3/24", "endpoint": "-"})


if __name__ == "__main__":
    unittest.main()
