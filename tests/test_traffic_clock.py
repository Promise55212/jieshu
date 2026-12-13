import datetime as dt
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


class TrafficClockTests(unittest.TestCase):
    def test_both_collectors_keep_history_and_baselines_across_rollback(self):
        vless = runpy.run_path(str(ROOT / "traffic.py"))
        socks = runpy.run_path(str(ROOT / "socks5.py"))
        with patch.dict(sys.modules, {"socks5": SimpleNamespace(**socks)}):
            socks_traffic = runpy.run_path(str(ROOT / "socks5-traffic.py"))

        for filename, entry, is_socks in (("traffic.py", vless["collect"], False),
                                          ("socks5-traffic.py", socks_traffic["collect"], True)):
            with self.subTest(filename=filename), TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "traffic").mkdir()
                node = dict(key="a" * 32, tag="test", id="test", port=40000)
                counter = f"t_{node['key']}_{'b' * 16}_u"
                value = 100
                clock = dt.datetime(2026, 12, 9, 23, 59, tzinfo=vless["TZ"])
                def snapshot():
                    return [{"counter": {"name": counter, "bytes": value}}]

                def save(path, data):  # Isolate persistence from Linux-specific file permissions.
                    path.write_text(json.dumps(data), encoding="utf-8")

                backend = SimpleNamespace(snapshot=snapshot, apply=lambda _: None)
                options = ({"STATE": root, "active_nodes": lambda _: {"test": node}, "nft_snapshot": snapshot,
                            "atomic_json": save, "reconcile": lambda *_: [],
                            "dt": SimpleNamespace(datetime=SimpleNamespace(now=lambda _: clock),
                                                  date=dt.date, timedelta=dt.timedelta)}
                           if is_socks else
                           {"discover": lambda *_: {"test": node}, "save_state": save})

                def sampled_days():
                    result = entry() if is_socks else entry(root, backend, clock)
                    return {day: stats["upload"] for day, stats in result["users"]["test"]["days"].items()}

                with patch.dict(entry.__globals__, options):
                    self.assertEqual(sampled_days(), {"2026-12-09": 100})
                    boundary = clock + dt.timedelta(minutes=1)
                    clock, value = boundary, 130
                    self.assertEqual(sampled_days(), {"2026-12-09": 100, "2026-12-10": 30})
                    clock, value = boundary - dt.timedelta(minutes=2), 147
                    held = {"2026-12-09": 100, "2026-12-10": 47}
                    self.assertEqual(sampled_days(), held)
                    self.assertEqual(sampled_days(), held)
                    clock = boundary
                    self.assertEqual(sampled_days(), held)
                    clock = boundary + dt.timedelta(days=29)
                    self.assertEqual(sampled_days(), {"2026-12-10": 47, "2027-01-08": 0})
                    clock += dt.timedelta(days=1)
                    self.assertEqual(sampled_days(), {"2027-01-08": 0, "2027-01-09": 0})
