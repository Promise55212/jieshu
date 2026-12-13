import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
from contextlib import nullcontext, redirect_stdout
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


if os.name == "posix":
    source = Path(__file__).resolve().parents[1] / "wg-reconcile.py"
    spec = importlib.util.spec_from_file_location("wg_reconcile", source)
    wg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wg)


@unittest.skipUnless(os.name == "posix", "WireGuard manager runs on Linux")
class PeerRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.interface = Mock()
        self.peer = {"key": "peer-key", "host": "example.net", "port": 51820}

    def test_json_status_collects_handshakes_once_and_excludes_preshared_keys(self):
        self.interface.name = "wg-exit"
        self.interface.device.return_value = True
        peer = dict(self.peer, allowed="10.66.66.3/32", psk="sensitive")
        self.interface.state.return_value = dict(peers={"lab": peer}, role="exit",
                                                 address="10.66.66.2/24", maintenance=False)
        self.interface.wg.side_effect = ["peer-key\t192.0.2.2:51820", "peer-key\t230"]
        target = io.StringIO()
        with patch.object(wg, "RUN", Mock(exists=Mock(return_value=False))), \
                patch.object(wg.time, "time", return_value=250), redirect_stdout(target):
            wg.status(self.interface, as_json=True)
        self.assertEqual(self.interface.wg.call_count, 2)
        self.assertNotIn("sensitive", target.getvalue())
        status = json.loads(target.getvalue())["peers"][0]
        self.assertEqual(status["age"], 20)
        self.assertTrue(status["fresh"])

    def test_stale_selection_is_rejected_before_any_peer_mutation(self):
        self.interface.lock.return_value = nullcontext()
        self.interface.state.return_value = {"peers": {"lab": dict(key="new-key")}, "role": "exit"}
        for action in ("add", "delete", "probe"):
            args = SimpleNamespace(name="lab", action=action, expect_key="old-key", mode="disable")
            handler = wg.peer_probe_command if action == "probe" else wg.change_peer
            with self.subTest(action=action), patch.object(wg, "write_json") as save:
                with self.assertRaisesRegex(wg.ConfigError, "重新选择"):
                    handler(self.interface, args)
                save.assert_not_called()
        self.interface.wg_set.assert_not_called()

    def test_legacy_peer_endpoints_are_outside_base_interface(self):
        base, peers = wg.config_sections(
            "[Interface]\nAddress=10.66.66.2/24\nPostUp = my-firewall %i\n"
            "[Peer]\nEndpoint = gone.example.net:51820\nAllowedIPs = 10.66.66.3/32\n"
            "[Peer]\nEndpoint = 192.0.2.22:51820\nAllowedIPs = 10.66.66.4/32\n"
        )
        self.assertIn("PostUp = my-firewall %i", base)
        self.assertNotIn("Endpoint", base)
        self.assertEqual([p["endpoint"] for p in peers], ["gone.example.net:51820", "192.0.2.22:51820"])

    def test_duplicate_allowed_ips_are_rejected(self):
        with self.assertRaises(wg.ConfigError):
            wg.validate_peers({"first": dict(key="a", allowed="10.66.66.3/32"),
                               "second": dict(key="b", allowed="10.66.66.3/32")}, "exit")

    def test_initial_assignment_only_changes_empty_vps(self):
        self.interface.name = "wg-unit-test"
        self.interface.device.return_value = False
        desired = ipaddress.IPv4Interface("10.66.66.3/24")
        state = {"address": "10.66.66.1/24", "peers": {}, "maintenance": False}
        with patch.object(wg, "output", return_value="[]"):
            wg.assign_initial_address(self.interface, state, desired)
        self.assertEqual(state["address"], "10.66.66.3/24")
        self.assertEqual(state["initial_address_from"], "10.66.66.1/24")
        state["peers"]["gateway"] = self.peer
        with self.assertRaises(wg.ConfigError):
            wg.assign_initial_address(self.interface, state, ipaddress.IPv4Interface("10.66.66.4/24"))

    def test_backfill_contains_all_parameters_and_optional_receiver_refresh(self):
        key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        command = wg.backfill_command(key, "10.66.66.3/24", "nat.example.net:51830")
        self.assertNotIn("\n", command)
        self.assertIn("jieshu-wg-auto-backfill-v1", command)
        self.assertTrue(command.endswith(f"wg_nat_set_peer.sh '{key}' '10.66.66.3/24' 'nat.example.net:51830' )"))

    def test_peer_must_be_an_address_in_exit_pool(self):
        key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        for ip in ("10.66.66.2/32", "10.66.66.255/32", "10.77.77.3/32"):
            with self.subTest(ip=ip), self.assertRaises(wg.ConfigError):
                wg.peer_from_fields(dict(publickey=key, allowedips=ip), "exit",
                                    ipaddress.IPv4Interface("10.66.66.2/24"))

    def test_fresh_authenticated_endpoint_wins_over_dns(self):
        status, cache = {}, {}
        wg.follow_endpoint(self.interface, self.peer, status, cache, ["192.0.2.31:51820"],
                           "192.0.2.30:51820", 195, 200)
        self.interface.wg_set.assert_not_called()
        self.assertEqual(cache["endpoint"], "192.0.2.30:51820")
        self.assertEqual(status["state"], "healthy")

    def test_candidate_only_cached_after_authenticated_handshake(self):
        status, cache = {}, {}
        wg.follow_endpoint(self.interface, self.peer, status, cache, ["192.0.2.31:51820"], "(none)", 0, 200)
        self.interface.wg_set.assert_called_once_with("peer", "peer-key", "endpoint", "192.0.2.31:51820")
        self.assertFalse(cache)
        wg.follow_endpoint(self.interface, self.peer, status, cache, [],
                           "192.0.2.31:51820", 201, 202)
        self.assertEqual(cache["endpoint"], "192.0.2.31:51820")

    def test_dns_cache_does_not_follow_peer_endpoint_reassignment(self):
        status = {}
        cache = {"host": "old.example.net", "port": 51820, "time": 190,
                 "endpoint": "192.0.2.30:51820"}
        wg.follow_endpoint(self.interface, self.peer, status, cache, [], "(none)", 0, 200)
        self.interface.wg_set.assert_not_called()
        self.assertEqual(status["state"], "endpoint_unresolved")

    def test_runtime_doh_has_a_marked_route_and_no_system_dns_fallback(self):
        old = '{"outbounds":[{"tag":"nat","protocol":"freedom","streamSettings":{"sockopt":{"mark":2333}}}]}'
        with patch.object(wg, "read_secure", return_value=old), patch.object(wg, "write_json") as save:
            wg.nat_proxy_config(Path("old"), Path("new"), 2333)
        config = save.call_args.args[1]
        self.assertEqual(config["outbounds"][0]["settings"]["domainStrategy"], "ForceIPv4")
        self.assertEqual(config["outbounds"][1]["streamSettings"]["sockopt"]["mark"], 2333)
        self.assertEqual(config["routing"]["rules"][0]["inboundTag"], [config["dns"]["tag"]])
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], config["outbounds"][1]["tag"])


if __name__ == "__main__":
    unittest.main()
