from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("bash"), "black-list runs in Bash")
class BlackListTests(unittest.TestCase):
    def query(self, mode):
        admin = Path(__file__).resolve().parents[1] / "jieshu-admin.sh"
        stub = r'''
nft() {
    case "$MODE:$3" in
        error:set) echo 'Error: Operation not permitted' >&2; return 1 ;;
        cidr:chain|both:chain) echo 'comment "jshcidr:51000:192.0.2.0/24"' ;;
        both:set) echo 'elements = { 192.0.2.40 . 51001 }' ;;
        *) echo 'Error: No such file or directory' >&2; return 1 ;;
    esac
}
export -f nft
MODE="$2" bash "$1" black-list
'''
        return subprocess.run(["bash", "-c", stub, "_", str(admin), mode],
                              capture_output=True, text=True, timeout=10)

    def test_missing_optional_objects_are_empty_lists(self):
        for mode, total in (("empty", "0个端口，0项"), ("cidr", "1个端口，1项"), ("both", "2个端口，2项")):
            with self.subTest(mode=mode):
                result = self.query(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(total, result.stdout)

    def test_read_error_is_not_reported_as_an_empty_list(self):
        result = self.query("error")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertEqual(result.stdout, "")
