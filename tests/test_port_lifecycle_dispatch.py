import importlib.util
from contextlib import nullcontext
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

if importlib.util.find_spec("fcntl") is None:
    raise unittest.SkipTest("The lifecycle commands target Linux.")

spec = importlib.util.spec_from_file_location(
    "lifecycle_policy", Path(__file__).resolve().parents[1] / "jieshu-portstate.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class PolicyDispatchTests(unittest.TestCase):
    def test_hy2_nodes_reserve_their_ports_without_udp_listeners(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main").mkdir()
            (root / "temp").mkdir()
            (root / "main/main.env").write_text("MAIN_PORT=443\n")
            node = root / "temp/hy2-temp-tmp-offline.env"
            node.write_text("PORT=40000\n")

            def no_listeners(*args):
                return Mock(stdout="" if args[0] == "ss" else "[]")

            with patch.multiple(policy, HY2=root, VLESS=root / "vless", SOCKS=root / "socks",
                                WHITE=root / "white", PAUSES=root / "pauses", TBF=root / "tbf",
                                ruleset=lambda: [], run=no_listeners):
                occupied = policy.inspect_ports()
                for port in (443, 40000):
                    self.assertIn("HY2 节点", occupied[port])
                    self.assertFalse(policy.eligible_to_keep(port, occupied[port]))
                node.unlink()
                self.assertNotIn("HY2 节点", policy.inspect_ports().get(40000, ()))

    def test_manage_reaches_the_command_and_propagates_failure(self):
        owner = "b" * 32
        with patch.object(sys, "argv", ["ports", "manage", "443", owner, "command"]), \
                patch.object(policy, "locked", return_value=nullcontext()), \
                patch.object(policy, "identity_at", return_value=owner), \
                patch.object(policy.subprocess, "run", return_value=Mock(returncode=7)) as run:
            self.assertEqual(policy.main(), 7)
        self.assertEqual(run.call_args.args[0], ["command"])
        self.assertEqual(run.call_args.kwargs["env"]["JIESHU_RULE_OWNER"], owner)

    def test_owner_change_never_launches_the_command(self):
        with patch.object(sys, "argv", ["ports", "manage", "443", "a"*32, "command"]), \
                patch.object(policy, "locked", return_value=nullcontext()), \
                patch.object(policy, "identity_at", return_value="b"*32), \
                patch.object(policy.subprocess, "run") as run, \
                self.assertRaises(policy.PortError):
            policy.main()
        run.assert_not_called()

    def test_unmanaged_dispatch_clears_inherited_owner_and_refuses_new_claimant(self):
        with patch.object(sys, "argv", ["ports", "manage", "40000", "-", "portbw", "up", "40000", "1"]), \
                patch.dict(os.environ, {"JIESHU_RULE_OWNER": "b"*32}), \
                patch.object(policy, "locked", return_value=nullcontext()), \
                patch.object(policy, "identity_at", side_effect=["-", "b"*32]) as identity, \
                patch.object(policy.subprocess, "run", return_value=Mock(returncode=0)) as run:
            self.assertEqual(policy.main(), 0)
            self.assertNotIn("JIESHU_RULE_OWNER", run.call_args.kwargs["env"])
            with self.assertRaisesRegex(policy.PortError, "实例已变更"):
                policy.main()
        identity.assert_called_with(40000, allow_unmanaged=True)
        run.assert_called_once()

    def test_owner_lookup_distinguishes_existing_nodes_and_free_ports(self):
        with TemporaryDirectory() as root:
            vless, socks = Path(root) / "vless", Path(root) / "socks"
            (vless / "main").mkdir(parents=True)
            (vless / "temp").mkdir()
            (socks / "nodes").mkdir(parents=True)
            (vless / "main/main.env").write_text("PORT=443\nUUID=main-uuid\n", encoding="utf-8")
            (vless / "temp/plain.env").write_text(
                "PORT=40000\nTAG=plain\nCREATE_EPOCH=1\nUUID=direct\nEXPIRE_EPOCH=200\n", encoding="utf-8")
            (vless / "temp/wg.env").write_text(
                "PORT=40001\nTAG=wg\nCREATE_EPOCH=2\nUUID=via-wg\nEXPIRE_EPOCH=200\nLANDING=nat\n", encoding="utf-8")
            node = {"port": 40002, "phase": "active", "expires": 200, "instance": "c"*32}
            (socks / "nodes/n.json").write_text(json.dumps(node), encoding="utf-8")
            cases = {443: policy.vless_owner("main", "main", "main-uuid"),
                     40000: policy.vless_owner("plain", "1", "direct"),
                     40001: policy.vless_owner("wg", "2", "via-wg"),
                     40002: "c"*32, 40003: "-"}
            with patch.object(policy, "VLESS", vless), patch.object(policy, "SOCKS", socks), \
                    patch.object(policy.time, "time", return_value=100):
                for port, expected in cases.items():
                    with self.subTest(port=port):
                        self.assertEqual(policy.identity_at(port, allow_unmanaged=True), expected)
                with patch.object(policy.time, "time", return_value=201):
                    for port in (40000, 40001, 40002):
                        with self.subTest(expired=port), self.assertRaisesRegex(policy.PortError, "已到期"):
                            policy.identity_at(port, allow_unmanaged=True)

    def test_cleanup_deletes_only_the_matching_managed_limit(self):
        owner = "a"*32
        for shaped in ({"owner": owner}, {"owner": "b"*32}, {"base": {"up": 1000000}}):
            with self.subTest(shaped=shaped):
                with patch.object(policy, "locked", return_value=nullcontext()), \
                        patch.object(policy, "policy_owners", return_value={}), \
                        patch.object(policy, "read_policies", return_value={"40000": shaped}), \
                        patch.object(Path, "is_file", return_value=False), \
                        patch.object(Path, "exists", return_value=False), patch.object(policy, "run") as run:
                    with patch.object(policy, "Inventory") as inventory:
                        inventory.return_value.inspect.return_value = ({}, None)
                        policy.cleanup(40000, owner)
                if shaped.get("owner") == owner:
                    run.assert_called_once_with("portbw", "delete-owned", "40000", owner)
                else:
                    run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
