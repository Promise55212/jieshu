import importlib.util
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, SOURCE / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


mask = module("whitelist_history", "jieshu-history.py")
audit = module("existing_audit", "socks5-audit.py")


class WhitelistPreviewTests(unittest.TestCase):
    def test_selector_uses_identity_success_and_public_ipv4(self):
        key = "a" * 32
        unit = "socks5-@demo.service"
        row = dict(instance=key, created=1000, ips=set(), ok=0, fail=0,
                   unattributed=0, first=None, last=None)
        lines = (("1.1.1.1", key, 0), ("::ffff:1.1.1.1", key, 0), ("10.0.0.1", key, 0),
                 ("2606:4700:4700::1111", key, 0), ("8.8.8.8", key, 4), ("9.9.9.9", "b"*32, 0))
        journal = ({"MESSAGE":f"1010 S5AUDIT {err} {ip} 443 example.com 8.8.8.8 443 1 2 I={token}",
                    "_SYSTEMD_UNIT":unit} for ip,token,err in lines)
        mask.collect(journal,audit.parse_record,{unit:row},950,1200,{})
        self.assertEqual(row["ips"], {"1.1.1.1"})
        self.assertEqual((row["ok"],row["fail"]), (4,1))

    def test_legacy_without_exact_invocation_is_not_used(self):
        unit = "socks5-@demo.service"
        row = dict(instance="a"*32, created=1000, ips=set(), ok=0, fail=0,
                   unattributed=0, first=None, last=None)
        message = "1010 S5AUDIT 000 1.1.1.1 443 example.com 8.8.8.8 443 1 2"
        mask.collect([{"MESSAGE":message,"_SYSTEMD_UNIT":unit,"_SYSTEMD_INVOCATION_ID":"prior"}],
                     audit.parse_record,{unit:row},950,1200,{unit:"current"})
        self.assertEqual(row["ips"], set())
        self.assertEqual(row["unattributed"], 1)


if __name__ == "__main__":
    unittest.main()
