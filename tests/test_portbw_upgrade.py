import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


INSTALLER = (Path(__file__).resolve().parents[1] / "portbw-install.sh").read_text(encoding="utf-8")
FUNCTIONS = INSTALLER[INSTALLER.index("verify() {"):INSTALLER.index("clear_policies() {")]
BASH = os.environ.get("JIESHU_TEST_BASH") or shutil.which("bash")


@unittest.skipUnless(BASH, "bash is required to exercise the installer")
class InstallUpgradeTests(unittest.TestCase):
    def run_upgrade(self, failure="none", recovering=False):
        payload = Path(self.tmp) / "installed"
        backup = payload.with_suffix(".upgrade.previous")
        payload.write_text("new" if recovering else "old", encoding="ascii")
        if recovering:
            backup.write_text("old", encoding="ascii")
        (Path(self.tmp) / "portbw.py").write_text("new", encoding="ascii")
        (Path(self.tmp) / "test-unit").touch()
        (Path(self.tmp) / "test-unit.copy").touch()
        old_hash, new_hash = (hashlib.sha256(raw).hexdigest() for raw in (b"old", b"new"))
        script = r"""
set -euo pipefail
payload=installed
service=test-unit
unit=test-unit.copy
entry=mock_audit
owns_entry() { return 0; }
check_hashes() { return 0; }
fail() { echo "$*" >&2; exit 1; }
sync() { return 0; }
python3() { cat >/dev/null; }
systemctl() {
    if [[ $1 == restart ]]; then
        grep -Fxq new "$payload" && touch new-started
        return 0
    fi
    if [[ $FAILURE == inactive ]] && grep -Fxq new "$payload"; then return 42; fi
    return 0
}
mock_audit() {
    if [[ $FAILURE == audit || $FAILURE == rollback ]] && grep -Fxq new "$payload"; then return 43; fi
    if [[ $FAILURE == rollback && -f new-started ]]; then return 44; fi
    if [[ ${2:-} == --json ]]; then echo '[]'; fi
    return 0
}
""" + FUNCTIONS + "\nupgrade\n"
        # When an interruption left a candidate installed, failure to revalidate
        # the restored daemon must leave the original recovery material intact.
        if recovering:
            (Path(self.tmp) / "new-started").touch()
        result = subprocess.run([BASH, "--noprofile", "--norc"], cwd=self.tmp, text=True,
                                input=script, capture_output=True, timeout=15,
                                env={**os.environ, "compatible_predecessors": old_hash,
                                     "program_hash": new_hash, "FAILURE": failure})
        return result, payload, backup

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def test_successful_verification_commits_candidate(self):
        result, payload, backup = self.run_upgrade()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UPGRADE PASS", result.stdout)
        self.assertEqual(payload.read_text(), "new")
        self.assertFalse(backup.exists())

    def test_failed_post_upgrade_audit_rolls_back(self):
        result, payload, backup = self.run_upgrade("audit")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("UPGRADE PASS", result.stdout)
        self.assertEqual(payload.read_text(), "old")
        self.assertFalse(backup.exists())

    def test_inactive_service_in_conditional_cannot_pass(self):
        result, payload, backup = self.run_upgrade("inactive")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("UPGRADE PASS", result.stdout)
        self.assertEqual(payload.read_text(), "old")
        self.assertFalse(backup.exists())

    def test_failed_recovery_keeps_backup_for_next_attempt(self):
        result, payload, backup = self.run_upgrade("rollback", recovering=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload.read_text(), "old")
        self.assertEqual(backup.read_text(), "old")


if __name__ == "__main__":
    unittest.main()
