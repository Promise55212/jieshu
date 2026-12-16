#!/usr/bin/env bash
set -euo pipefail

program_hash=a3ddb2b6c524315132f5f58b07495746094739640e769e04075d42ee30e7bfce
compatible_predecessors=(c0cc2cc88fc5a4dd40ce12e29badd6657bd2e6c3b301902a2277e8af66cc8b01
                         747d6c5435db71e8efdc6d02f6541405ac3198a70f8db8f4e18ce79fb422d7e3
                         7c301add42b7ecc259b99ce3db0455538a4a8671bb7c28f9f900e71fca7d319c
                         951b2a615486f0991c82ef78e5d7e513cd7e13261920669cc4fc1414e050cf01)
unit_hash=ef0bddf1146791b3e541bf7a0d78d55dd1c2f4892323c3331895998a61262c31
payload=/usr/local/lib/portbw-tbf/portbw.py
entry=/usr/local/sbin/portbw
service=portbw-tbf.service
unit=/etc/systemd/system/$service
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset PORTBW_STATE_DIR PORTBW_RUN_DIR

fail() {
    echo "$*" >&2
    exit 1
}

usage() {
    echo '用法：bash portbw-install.sh check|install [--iface eth0]，或 verify|upgrade|clear|uninstall'
}

action=${1:-install}
case "$action" in
    --help|-h) usage; exit 0 ;;
    --iface) action=install ;;
    check|install|verify|upgrade|clear|uninstall) if (( $# )); then shift; fi ;;
    *) usage >&2; exit 2 ;;
esac
case "$action" in
    check|install)
        if (( $# )) && ! [[ $# -eq 2 && $1 == --iface && -n $2 ]]; then
            usage >&2
            exit 2
        fi
        ;;
    *) (( $# == 0 )) || { usage >&2; exit 2; } ;;
esac
[[ $EUID -eq 0 ]] || fail '需要 root'

check_hashes() {
    local directory
    directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    cd -- "$directory"
    printf '%s  %s\n' "$program_hash" portbw.py "$unit_hash" "$service" |
        sha256sum --check --status || fail '配套源码 SHA256 不匹配，请重新下载三个文件'
}

owns_entry() {
    [[ -L "$entry" && "$(readlink -- "$entry")" == "$payload" && -f "$payload" && ! -L "$payload" ]]
}

check_environment() {
    local cmd legacy
    for cmd in python3 ip tc systemctl install ln readlink sha256sum cmp flock; do
        command -v "$cmd" >/dev/null || fail "缺少 $cmd"
    done
    for legacy in /etc/portbw/config.json /usr/local/lib/portbw/portbw.py \
        /etc/systemd/system/portbw-watch.service /etc/systemd/system/portbw-watch.timer \
        /etc/systemd/system/portbw-restore.service; do
        [[ ! -e "$legacy" && ! -L "$legacy" ]] || fail "检测到旧版文件 $legacy，请在新系统安装"
    done
    if [[ -e "$entry" || -L "$entry" ]]; then
        owns_entry || fail "$entry 已被其他程序占用"
    fi
    if [[ -e "$payload" || -L "$payload" ]]; then
        [[ -f "$payload" && ! -L "$payload" ]] && cmp -s portbw.py "$payload" ||
            fail "$payload 已有不同版本，请在新系统安装"
    fi
    if [[ -e "$unit" || -L "$unit" ]]; then
        [[ ! -L "$unit" ]] && cmp -s "$service" "$unit" || fail "$unit 已被占用"
    fi
    python3 -IB -c 'import fcntl, sys; sys.exit(sys.version_info < (3, 8))' ||
        fail '需要 Linux 上的 Python 3.8 或更新版本'
    systemctl show --property=Version >/dev/null
    if (( $# )); then
        ip link show dev "$2" >/dev/null
    else
        ip -j route show default >/dev/null
    fi
    echo 'CHECK PASS'
}

verify() {
    owns_entry || { echo '未找到已安装的 portbw' >&2; return 1; }
    systemctl is-active --quiet "$service" || { echo 'TBF 服务未运行' >&2; return 1; }
    "$entry" audit || { echo 'TBF 内核校验失败' >&2; return 1; }
    systemctl is-active --quiet "$service" || { echo 'TBF 服务在校验期间退出' >&2; return 1; }
    echo 'VERIFY PASS'
}

is_predecessor() {
    local hash
    for hash in "${compatible_predecessors[@]}"; do
        [[ $1 == "$hash" ]] && return 0
    done
    return 1
}

restore_previous() {
    local backup="$1" staged
    # Keep the recovery copy until the old service and kernel rules are verified.
    staged="$(mktemp "${payload}.rollback.XXXXXX")" || return 1
    if ! install -m 0755 "$backup" "$staged" || ! mv -f -- "$staged" "$payload"; then
        rm -f -- "$staged"
        return 1
    fi
    systemctl restart "$service" && verify && rm -f -- "$backup"
}

upgrade() {
    check_hashes
    owns_entry || fail 'TBF 安装归属不匹配'
    [[ -f "$unit" && ! -L "$unit" ]] && cmp -s "$unit" "$service" ||
        fail 'TBF systemd 单元与目标不兼容，保留现版'
    local current backup staged
    backup="${payload}.upgrade.previous"
    current="$(sha256sum "$payload" | cut -d ' ' -f 1)"
    if [[ -e "$backup" || -L "$backup" ]]; then
        [[ -f "$backup" && ! -L "$backup" ]] &&
            is_predecessor "$(sha256sum "$backup" | cut -d ' ' -f 1)" ||
            fail '未完成的 TBF 事务备份无法确认，保守保留运行状态'
        restore_previous "$backup" || fail '上次 TBF 更新的回退未通过校验，保留恢复材料'
        current="$(sha256sum "$payload" | cut -d ' ' -f 1)"
    fi
    if [[ "$current" == "$program_hash" ]]; then verify; return; fi
    is_predecessor "$current" || fail '当前 TBF 版本未验证可升级，保留现版'
    verify || fail '原 TBF 尚有异常，保留现版'
    # The resident process owns the sampling stream. Do not discard an active
    # trigger window. Hold and cooldown already persist with the same boot ID.
    "$entry" audit --json | python3 -c '
import json,sys
policies=json.load(sys.stdin)
for port in policies:
    for direction in port["directions"].values():
        if not direction.get("healthy") or direction.get("error"):
            sys.exit("TBF 内核状态异常，保留现版")
        if direction.get("phase") == "monitor" and direction.get("seconds", 0):
            sys.exit("TBF 正在累计触发采样，稍后重试")
'
    python3 -IB portbw.py audit --json >/dev/null || fail '新版无法验证现有策略'
    staged="$(mktemp "${payload}.staged.XXXXXX")"
    install -m 0755 portbw.py "$staged"
    install -m 0755 "$payload" "${backup}.tmp"
    mv -f -- "${backup}.tmp" "$backup"
    sync -f "$backup"
    # Ensure a signal after switching can be recovered on the next run.
    mv -f -- "$staged" "$payload"
    if systemctl restart "$service" && verify; then
        rm -f -- "$backup"
        echo 'UPGRADE PASS'
    else
        restore_previous "$backup" || fail 'TBF 回退未通过校验，保留恢复材料'
        fail '新版未通过校验，已恢复旧版'
    fi
}

clear_policies() {
    python3 -IB - "$payload" "$action" <<'PY'
import runpy
import sys

portbw = runpy.run_path(sys.argv[1])
remove_state = sys.argv[2] == 'uninstall'
state = portbw['STATE']
try:
    with portbw['locked']():
        if remove_state and not state.exists():
            sys.exit(0)
        config = portbw['settings']()
        for port in list(config['ports']):
            portbw['change_port'](config, port, None)
        if remove_state:
            state.unlink()
except (portbw['Error'], OSError, ValueError) as exc:
    sys.exit(f'portbw: {exc}')
PY
}

case "$action" in
    install|upgrade|clear|uninstall)
        exec 9>/run/lock/portbw-install.lock
        flock -w 30 9
        ;;
esac

case "$action" in
    check|install)
        check_hashes
        check_environment "$@"
        if [[ $action == install ]]; then
            python3 -IB portbw.py install "$@"
            install -d -m 0755 /usr/local/lib/portbw-tbf /usr/local/sbin
            if ! cmp -s portbw.py "$payload"; then
                install -m 0755 portbw.py "$payload"
            fi
            [[ -L "$entry" ]] || ln -s -- "$payload" "$entry"
            install -m 0644 "$service" "$unit"
            systemctl daemon-reload
            systemctl enable --now "$service"
            verify
            echo 'INSTALL PASS'
        fi
        ;;
    verify) verify ;;
    upgrade) upgrade ;;
    clear|uninstall)
        owns_entry || fail '未找到已安装的 portbw'
        if [[ $action == clear ]]; then
            clear_policies
        else
            [[ -f "$unit" && ! -L "$unit" ]] &&
                printf '%s  %s\n' "$unit_hash" "$unit" | sha256sum --check --status ||
                fail '未找到配套的 systemd 服务'
            clear_policies
            systemctl disable --now "$service"
            rm -f -- "$entry" "$payload" "$unit"
            systemctl daemon-reload
            echo 'UNINSTALL PASS'
        fi
        ;;
esac
