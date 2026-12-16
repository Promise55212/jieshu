"""Run as root on Linux for the isolated, real nftables regression."""
import os
from types import SimpleNamespace
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(hasattr(os, "geteuid"), "Linux commands")
class RemainingTests(unittest.TestCase):
    def test_menu_passes_zero_and_fraction_with_instance(self):
        menu = runpy.run_path(str(ROOT / "jieshu-menu.py"))
        api = runpy.run_path(str(ROOT / "jieshu.py"))
        app = api["Deployment"]()
        frontend = SimpleNamespace(**api)
        node = dict(port="40133", id="fixture", kind="vless", main=False, instance="a"*32)
        for value in ("0", "11.63"):
            with self.subTest(value=value), patch.object(frontend, "installed", return_value=True), \
                    patch.object(frontend, "run", return_value=node["instance"]), \
                    patch("builtins.input", side_effect=["16", value, "y"]), patch.object(app, "script") as script:
                menu["node_action"](app, frontend, node)
                script.assert_called_once_with("jieshu-admin.sh", "quota-remaining", env={
                    "PORT": node["port"], "LEFT_GIB": value, "JIESHU_EXPECT_INSTANCE": node["instance"]})

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "requires root and nftables")
    def test_remaining_nft(self):
        subprocess.run(["unshare", "-mn", "--propagation", "private", "bash", "-ec", CASES],
                       cwd=ROOT, check=True)


CASES = r'''
set -Euo pipefail
trap 'echo "failed at $LINENO: $BASH_COMMAND" >&2' ERR
for path in /usr/local /run /var/lib /root; do mount -t tmpfs tmpfs "$path"; done
mkdir -p /usr/local/lib/vless-reality /run/lock
ip link set lo up
python3 - <<'PY'
from pathlib import Path
src = Path("vless.sh").read_text()
for name in ("common.sh", "quota-lib.sh", "quota-query.py"):
    path = Path("/usr/local/lib/vless-reality") / name
    tail = src.split(f"cat >'{path}' <<'", 1)[1]
    marker, body = tail.split("'\n", 1)
    path.write_text(body.split("\n"+marker, 1)[0]+"\n")
PY
source /usr/local/lib/vless-reality/quota-lib.sh
vr_ensure_runtime_dirs
total=$((60*1024**3))
step=2592000
set_left() { PORT=$port LEFT_GIB=$1 bash jieshu-admin.sh quota-remaining; }
digest() { { cat "$t" "$q"; nft -a list table inet vr_pq; } | sha256sum; }
reject() {
  local before
  before=$(digest)
  if set_left "$1"; then exit 1; fi
  [[ $(digest) == "$before" ]]
}
check() {
  local state=active
  if (( $1 == 0 )); then state=exhausted; fi
  [[ $(vr_pq_snapshot "$port") == "$state|$total|$((total-$1))|$1" ]]
  [[ $(vr_meta_get "$q" LIMIT_BYTES) == "$1" && $(vr_meta_get "$q" REBUILD_PENDING) == 0 ]]
}
anchors() { { cat "$t"; grep -Ev '^(LIMIT_BYTES|LAST_SAVE_EPOCH|SAVED_USED_BYTES)=' "$q" | sort; } | sha256sum; }
for landing in local nat; do
  port=40133
  if [[ $landing == nat ]]; then port=40134; fi
  tag=vless-temp-$port
  t=$(vr_temp_meta_file "$tag")
  q=$(vr_quota_meta_file "$port")
  start=$(($(date +%s)-100))
  vr_write_meta "$t" "TAG=$tag" "PORT=$port" "LANDING=$landing" "UUID=$(cat /proc/sys/kernel/random/uuid)" \
    "CREATE_EPOCH=$start" "EXPIRE_EPOCH=$((start+2568644))" DURATION_SECONDS=2568644 "PQ_LIMIT_BYTES=$total"
  vr_pq_add_managed_port "$port" "$total" temp "$tag"
  vr_pq_unlock
  before=$(anchors)
  msg=$(set_left 11.63)
  [[ $msg == *到期前无自动重置* && $msg != *1970* ]]
  check $((1163*1024**3/100))
  set_left 0
  check 0
  set_left 60
  check "$total"
  [[ $(anchors) == "$before" ]]
  for bad in 60.000001 -1 1e1 0x2 abc '' .; do reject "$bad"; done
  JIESHU_EXPECT_INSTANCE=wrong reject 1
  for bad in OWNER_TAG=other REBUILD_PENDING=1 RESET_INTERVAL_SECONDS=2592000 NEXT_RESET_EPOCH=1 LAST_RESET_EPOCH=x; do
    cp "$q" "$q.bak"
    vr_meta_commit_fields "$q" "$bad"
    reject 1
    mv "$q.bak" "$q"
  done

  handle=$(nft -a list chain inet vr_pq pq_input | awk -v p="$port" '$0 ~ "vr-pq-count-in-" p {print $NF}')
  nft delete rule inet vr_pq pq_input handle "$handle"
  reject 1
  vr_pq_rebuild_port "$port" "$total"
  vr_pq_unlock
  vr_meta_commit_fields "$t" "RENEW_EXPIRE_EPOCH=$((start+3*step))"
  vr_pq_complete_renewal "$t"
  [[ $(vr_meta_get "$q" NEXT_RESET_EPOCH) == "$((start+step))" ]]
  vr_meta_commit_fields "$q" "CREATED_EPOCH=$((start+1))"
  for offset in 0 1; do
    vr_meta_commit_fields "$q" "NEXT_RESET_EPOCH=$((start+step+offset))"
    before=$(anchors)
    set_left 11
    check $((11*1024**3))
    [[ $(anchors) == "$before" ]]
  done
  for next in 0 $((start+step+2)); do
    vr_meta_commit_fields "$q" "NEXT_RESET_EPOCH=$next"
    reject 1
  done

  # Move both anchors back one period to exercise settlement without sleeping.
  start=$((start-step))
  vr_meta_commit_fields "$t" "CREATE_EPOCH=$start" "EXPIRE_EPOCH=$((start+3*step))"
  vr_meta_commit_fields "$q" "CREATED_EPOCH=$start" "NEXT_RESET_EPOCH=$((start+step))" "EXPIRE_EPOCH=$((start+3*step))"
  reject 2
  vr_pq_lock
  vr_pq_reset_due_one "$q"
  vr_pq_unlock
  check "$total"
  [[ $(vr_meta_get "$q" NEXT_RESET_EPOCH) == "$((start+2*step))" ]]
  msg=$(PORT=$port GIB=60 bash jieshu-admin.sh quota-reset)
  [[ $msg == *下次自动重置:* && $msg != *到期前无自动重置* ]]
  for f in "$t" "$q"; do
    vr_meta_commit_fields "$f" "DURATION_SECONDS=$((2*step))" "EXPIRE_EPOCH=$((start+2*step))"
  done
  before=$(anchors)
  msg=$(set_left 0.0)
  [[ $msg == *到期前无自动重置* && $(anchors) == "$before" ]]
  check 0
  msg=$(PORT=$port GIB="" bash jieshu-admin.sh quota-reset)
  [[ $msg == *到期前无自动重置* && $msg != *下次自动重置:* ]]
  check "$total"
  for f in "$t" "$q"; do
    vr_meta_commit_fields "$f" "DURATION_SECONDS=$((step+1))" "EXPIRE_EPOCH=$((start+step+1))"
  done
  reject 1
done
'''
