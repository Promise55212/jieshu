import importlib.util
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if importlib.util.find_spec("fcntl") is None:
    raise unittest.SkipTest("The lifecycle commands target Linux.")

spec = importlib.util.spec_from_file_location("managed_socks5", ROOT / "socks5.py")
socks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(socks)


class CycleTests(unittest.TestCase):
    def test_replacing_total_keeps_a_valid_historical_cycle_anchor(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        vless = (ROOT / "vless.sh").read_text(encoding="utf-8")
        quota_functions = vless[vless.index("vr_pq_cycle()"):vless.index("vr_pq_delete_managed_port()")]
        harness = r'''
set -eu
meta="$1"
quota="$2"
date() { printf '1796861800\n'; }
vr_pq_lock() { :; }
vr_pq_ensure_base() { :; }
vr_temp_meta_file() { printf '%s\n' "$meta_file"; }
vr_quota_meta_file() { printf '%s\n' "$quota_file"; }
vr_meta_get() { sed -n "s/^$2=//p" "$1"; }
vr_pq_rebuild_port() { :; }
vr_meta_upsert() { :; }
vr_pq_write_meta() { printf '%s %s %s\n' "$9" "${10}" "${11}"; }
meta_file="$meta"
quota_file="$quota"
'''
        with TemporaryDirectory() as directory:
            meta, quota = (Path(directory) / name for name in ("node", "quota"))
            meta.write_text("RENEW_EXPIRE_EPOCH=0\nCREATE_EPOCH=1794899401\nEXPIRE_EPOCH=1801964005\n",
                            encoding="ascii", newline="\n")
            for next_reset, old_anchor, expected_anchor in (
                (1797491402, 1794899402, 1794899402),
                (1797491401, 1794899402, 1794899401),
            ):
                with self.subTest(next_reset=next_reset):
                    quota.write_text("OWNER_TAG=fixture\nREBUILD_PENDING=0\nRESET_INTERVAL_SECONDS=2592000\n"
                                     f"NEXT_RESET_EPOCH={next_reset}\nCREATED_EPOCH={old_anchor}\n",
                                     encoding="ascii", newline="\n")
                    result = subprocess.check_output(
                        [bash, "-c", harness + quota_functions + "\nvr_pq_add_managed_port 40101 500 temp fixture",
                         "_", meta.as_posix(), quota.as_posix()], text=True)
                    self.assertEqual(result.split(), [str(next_reset), "2592000", str(expected_anchor)])

    def test_same_policy_for_vless_and_socks5(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        vless = (ROOT / "vless.sh").read_text(encoding="utf-8")
        function = vless[vless.index("vr_pq_cycle()"):vless.index("# The temp lock is held")]
        day = 86400
        start = 1730000000
        cases = ((30, 10, 0, 0), (31, 10, 0, start + 30*day),
                 (61, 35, 0, start + 60*day), (90, 40, start + 60*day, start + 60*day))
        for duration, today, existing, expected in cases:
            with self.subTest(duration=duration, today=today):
                expires = start + duration*day
                now = start + today*day
                self.assertEqual(socks.quota_deadline(start, expires, existing, now), expected)
                args = [str(v) for v in (start, expires, 30*day if existing else 0, existing, now)]
                result = subprocess.check_output([bash, "-c", function + '\nvr_pq_cycle "$@"', "cycle", *args],
                                                 text=True)
                self.assertEqual([int(value) for value in result.split()], [30*day if expected else 0, expected])

    @patch.object(socks, "systemctl", return_value=None)
    @patch.object(socks, "atomic_json")
    def test_renewal_preserves_usage_and_identity(self, commit, service):
        now = 1730000000
        node = {"phase": "active", "id": "demo", "instance": "unchanged", "created": now-10,
                "expires": now+29*86400, "seconds": 29*86400+10,
                "quota": {"original": 100, "saved": 81, "reset_at": 0}}
        with patch.object(socks.time, "time", return_value=now):
            socks.update_expiry(node, 2*86400)
        self.assertEqual(node["quota"]["saved"], 81)
        self.assertEqual(node["quota"]["reset_at"], node["created"] + socks.D30)
        self.assertEqual(node["instance"], "unchanged")
        commit.assert_called_once()

    def test_expired_node_is_not_renewed(self):
        with patch.object(socks.time, "time", return_value=500), self.assertRaises(socks.Fail):
            socks.update_expiry({"expires": 500, "phase": "active"}, 1)


if __name__ == "__main__":
    unittest.main()
