"""Exercise the embedded Xray installer in a temporary tree, without systemd or downloads."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / "vless.sh").read_text(encoding="utf-8").split("<<'__FINAL_MAIN__'\n", 1)[1]
INSTALLER = INSTALLER.split("\nmain() {", 1)[0]
# Let unprivileged CI exercise the same ownership and mode comparison.
INSTALLER = INSTALLER.replace("/usr/local/bin", "./bin").replace(" -o root -g root ", " ")
INSTALLER = INSTALLER.replace("== 0:0:755", '== "$(id -u):$(id -g):755"')
# Limit backup restoration to the executable in the test tree.
INSTALLER = INSTALLER.replace("tx_restore_file() {", 'tx_restore_file() {\n  [[ "$2" == xray.bin ]] || return 0')
HARNESS = r"""
XRAY_CACHE_DIR=./cache
XRAY_CONFIG_DIR=./conf
XRAY_CONFIG_FILE=./conf/config.json
XRAY_SELECTED_ZIP=./candidate
prefetch_xray_release() { :; }
extract_xray_binary_from_zip() { install -m 755 "$1" "$2/xray"; }
timeout() { :; }
systemctl() { return 1; }
cleanup_transaction_temps() { rm -f -- ./bin/xray.new.*; }
TX_DIR="$(mktemp -d ./transaction.XXXXXXXX)"
tx_backup_file ./bin/xray xray.bin
TX_ACTIVE=1
install_xray_binary
if [[ "$1" == rollback ]]; then die "post-install failure"; fi
commit_transaction
echo "notice=$XRAY_TEMP_RESTART_NOTICE"
"""
BINARY = b"""#!/bin/sh
if [ "$1" = run ]; then
  echo "$4" >> checks
  test "$(cat "$4")" = ok
fi
"""


class XrayReinstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("bin", "cache", "conf"):
            (self.root / name).mkdir()
        self.live = self.root / "bin/xray"
        self.live.write_bytes(BINARY)
        self.live.chmod(0o755)
        for name in ("config", "vless-temp-test"):
            (self.root / f"conf/{name}.json").write_bytes(b"ok\n")

    def install(self, payload=BINARY, *, rollback=False, failed=False):
        (self.root / "candidate").write_bytes(payload)
        result = subprocess.run(["bash", "-s", "--", "rollback" if rollback else "commit"],
                                cwd=self.root, input=INSTALLER + HARNESS, encoding="utf-8",
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, int(rollback or failed), result.stderr)
        self.assertFalse(list(self.live.parent.glob("xray.new.*")))
        return result

    def test_reapply_and_failed_reapply_preserve_running_file(self):
        with self.live.open("rb") as original:
            self.assertIn("notice=0", self.install().stdout)
            self.assertTrue(os.path.samefile(original.fileno(), self.live))
            self.assertEqual((self.root / "checks").read_text().splitlines(),
                             ["./conf/config.json", "./conf/vless-temp-test.json"])
            self.install(rollback=True)
            self.assertTrue(os.path.samefile(original.fileno(), self.live))

    def test_failed_preflight_preserves_original(self):
        (self.root / "conf/vless-temp-test.json").write_bytes(b"invalid")
        with self.live.open("rb") as original:
            self.assertIn("无法加载临时节点配置", self.install(failed=True).stderr)
            self.assertTrue(os.path.samefile(original.fileno(), self.live))

    def test_binary_change_and_rollback(self):
        upgraded = BINARY + b"# changed\n"
        self.assertIn("notice=1", self.install(upgraded).stdout)
        self.assertEqual(self.live.read_bytes(), upgraded)
        self.install(BINARY, rollback=True)
        self.assertEqual(self.live.read_bytes(), upgraded)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux file modes and symlinks")
    def test_repair_mode_and_replace_symlink(self):
        self.live.chmod(0o700)
        self.assertIn("notice=1", self.install().stdout)
        self.assertEqual(self.live.stat().st_mode & 0o7777, 0o755)
        self.live.rename(self.root / "prior")
        self.live.symlink_to("../prior")
        self.assertIn("notice=1", self.install().stdout)
        self.assertFalse(self.live.is_symlink())
        self.assertEqual(self.live.read_bytes(), BINARY)

    def test_first_install_rolls_back_to_absent(self):
        self.live.unlink()
        self.install(rollback=True)
        self.assertFalse(self.live.exists())
        self.assertIn("notice=0", self.install().stdout)
        self.assertEqual(self.live.read_bytes(), BINARY)
