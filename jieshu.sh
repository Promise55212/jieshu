#!/usr/bin/env bash
# Load one immutable jieshu release. Component installers remain independently usable.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { echo '请使用 root 运行。' >&2; exit 1; }
root=/usr/local/lib/jieshu
install -d -m 0755 "$root" "$root/releases"
ref=
if [[ ${1:-} == --ref ]]; then
    ref="${2:-}"
    [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || { echo '需要完整 Git 提交 SHA。' >&2; exit 2; }
    shift 2
fi
if ! command -v curl >/dev/null || ! command -v python3 >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    apt-get update -o Acquire::Retries=3
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl python3
fi
if [[ -z "$ref" ]]; then
    ref="$(curl --proto '=https' -fsSL --retry 3 --connect-timeout 10 --max-time 45 \
        https://api.github.com/repos/Promise55212/jieshu/commits/main |
        python3 -I -c 'import json,sys; print(json.load(sys.stdin)["sha"])')"
    [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || { echo '无法确认 main 的提交。' >&2; exit 1; }
fi
release="$root/releases/$ref"
if [[ ! -f "$release/jieshu.py" ]]; then
    stage="$(mktemp -d "$root/.download.XXXXXXXX")"
    trap 'rm -rf -- "$stage"' EXIT
    curl --proto '=https' -fsSL --retry 3 --connect-timeout 10 --max-time 120 \
        "https://codeload.github.com/Promise55212/jieshu/tar.gz/$ref" -o "$stage/release.tgz"
    python3 -I - "$stage" "$release" <<'PY'
import os
import sys
import tarfile
from pathlib import Path

stage, target = map(Path, sys.argv[1:])
files = set("""jieshu.sh jieshu.py jieshu-menu.py jieshu-views.py jieshu-history.py jieshu-admin.sh vless-abuse.py
jieshu-portstate.py vless.sh vpswg.sh nat.sh natjichang.sh wg-reconcile.py traffic.py socks5-install.sh
socks5.py socks5-traffic.py socks5-audit.py portbw.py portbw-install.sh portbw-tbf.service""".split())
prepared = stage / "prepared"
prepared.mkdir(mode=0o700)
with tarfile.open(stage / "release.tgz", "r:gz") as archive:
    selected = {}
    for member in archive:
        directory, _, name = member.name.partition("/")
        if directory != f"jieshu-{target.name}" or name not in files:
            continue
        if not member.isfile() or member.size > 4 * 1024 * 1024 or name in selected:
            sys.exit("下载的发布包包含无效文件。")
        selected[name] = member
    if selected.keys() != files:
        sys.exit("此提交缺少组合安装器的配套文件。")
    for name, member in selected.items():
        with archive.extractfile(member) as source:
            (prepared / name).write_bytes(source.read())
try:
    os.rename(prepared, target)
except OSError:
    if not (target / "jieshu.py").is_file():
        raise
PY
    rm -rf -- "$stage"
    trap - EXIT
fi
if [[ ${1:-} == update ]]; then
    shift
    set -- update-plan "$@"
fi
exec python3 -I "$release/jieshu.py" "$@"
