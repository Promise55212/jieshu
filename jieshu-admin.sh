#!/usr/bin/env bash
# Existing CLI operations from the project reference. The menu supplies validated inputs.
set -euo pipefail
umask 077

read_blacklist_nft() {
  local result code
  if result="$(LC_ALL=C nft -n list "$@" 2>&1)"; then
    printf '%s\n' "$result"
  else
    code=$?
    # Absent optional nftables objects mean there are no entries of this type.
    if [[ ${result%%$'\n'*} == 'Error: No such file or directory' ]]; then
      return 0
    fi
    printf '%s\n' "$result" >&2
    return "$code"
  fi
}

# Instance-scoped calls already hold this lock in jieshu-portstate manage.
case "${1:-}" in
  pause|unpause|black-add|black-del|black-clear|white-set|white-del)
    if [[ -z "${JIESHU_RULE_OWNER:-}" && "${JIESHU_MANAGED_LOCK:-}" != 1 ]]; then
      exec 6>/run/lock/jieshu-ports.lock
      flock -w 15 6 || { echo '端口管理锁繁忙，请重试' >&2; exit 1; }
      # Standalone callers may only touch unowned rules. Batch removal uses per-port plans.
      [[ "${2:-}" != --all ]] || { echo "请从菜单逐端口核对归属后批量解除" >&2; exit 1; }
      python3 -I - "$(dirname -- "$0")/jieshu-portstate.py" "$1" <<'PY'
import os, runpy, sys
family = sys.argv[2].split("-")[0]
p = int(os.environ["PORT" if family in ("pause", "unpause") else "P"])
book = runpy.run_path(sys.argv[1])["Inventory"]()
if family == "black":
    book.check_black_write()
owners = book.inspect(p, "pause" if family == "unpause" else family)[0]
if any(owner not in ("-", "legacy") for owner in owners.values()):
    sys.exit("包含专属或异常规则，请从菜单处理")
PY
    elif [[ -n "${JIESHU_RULE_OWNER:-}" && ! "$JIESHU_RULE_OWNER" =~ ^[0-9a-f]{32}$ ]]; then
      echo '节点归属无效' >&2
      exit 1
    fi
    ;;
esac

case "${1:-}" in
  quota-reset)
    bash -c 'set -Eeuo pipefail; source /usr/local/lib/vless-reality/quota-lib.sh; (( EUID == 0 )) || vr_die "请用root执行"; [[ "$PORT" =~ ^[0-9]{1,5}$ ]] && (( PORT >= 1 && PORT <= 65535 )) || vr_die "端口非法"; vr_ensure_runtime_dirs; vr_acquire_lock_fd 7 "${VR_LOCK_DIR}/temp.lock" 120 "节点锁繁忙"; export VR_TEMP_LOCK_HELD=1; vr_pq_lock; T="$(vr_temp_meta_by_port "$PORT")"; vr_assert_expected_owner "$T"; Q="$(vr_quota_meta_file "$PORT")"; [[ -n "$T" && -f "$T" && -f "$Q" ]] || vr_die "节点或配额不存在"; TAG="$(vr_meta_get "$T" TAG)"; [[ "$(vr_meta_get "$Q" OWNER_KIND)" == temp && "$(vr_meta_get "$Q" OWNER_TAG)" == "$TAG" && "$(vr_meta_get "$Q" PORT)" == "$PORT" ]] || vr_die "配额归属异常"; [[ "$(vr_meta_get "$T" PQ_LIMIT_BYTES)" == "$(vr_meta_get "$Q" ORIGINAL_LIMIT_BYTES)" ]] || vr_die "原始配额不一致"; vr_pq_complete_renewal "$T" || vr_die "续期待恢复"; if [[ -n "${GIB:-}" ]]; then BYTES="$(vr_parse_gib_to_bytes "$GIB")" || vr_die "流量值非法"; else BYTES="$(vr_meta_get "$Q" ORIGINAL_LIMIT_BYTES)"; GIB="$(vr_meta_get "$T" PQ_GIB)"; fi; [[ "$BYTES" =~ ^[1-9][0-9]*$ ]] || vr_die "原始配额无效"; START="$(vr_meta_get "$T" CREATE_EPOCH)"; DURATION="$(vr_meta_get "$T" DURATION_SECONDS)"; EXPIRE="$(vr_meta_get "$T" EXPIRE_EPOCH)"; INTERVAL="$(vr_meta_get "$Q" RESET_INTERVAL_SECONDS)"; NEXT="$(vr_meta_get "$Q" NEXT_RESET_EPOCH)"; QCREATED="$(vr_meta_get "$Q" CREATED_EPOCH)"; for N in "$START" "$DURATION" "$EXPIRE" "$INTERVAL" "$NEXT" "$QCREATED"; do [[ "$N" =~ ^[0-9]+$ ]] || vr_die "时间配置错误"; done; NOW="$(date +%s)"; (( START > 0 && START <= NOW && EXPIRE > NOW && EXPIRE == START + DURATION )) || vr_die "节点已到期或日期异常"; if (( INTERVAL == 0 && NEXT == 0 )); then if (( DURATION > 2592000 )); then INTERVAL=2592000; NEXT=$((START + ((NOW-START)/INTERVAL+1)*INTERVAL)); fi; elif (( INTERVAL > 0 && NEXT > 0 )); then if (( NEXT <= NOW )); then NEXT=$((NEXT+((NOW-NEXT)/INTERVAL+1)*INTERVAL)); fi; else vr_die "自动重置配置不完整"; fi; BACKUP="$(mktemp -d "/root/pq-keepcycle-${PORT}-XXXXXXXX")"; chmod 700 "$BACKUP"; cp -p "$Q" "$BACKUP/quota.env"; cp -p "$T" "$BACKUP/node.env"; echo "备份完成: $BACKUP"; vr_pq_write_meta "$PORT" "$BYTES" 0 "$BYTES" temp "$TAG" "$DURATION" "$EXPIRE" "$NEXT" "$INTERVAL" "$QCREATED" "$NOW" "$NOW" 1; vr_pq_rebuild_port "$PORT" "$BYTES"; vr_meta_upsert "$T" PQ_LIMIT_BYTES "$BYTES"; vr_meta_upsert "$T" PQ_GIB "$GIB"; vr_meta_upsert "$Q" REBUILD_PENDING 0; vr_pq_unlock; flock -u 7; echo "已重置端口 $PORT 为 $GIB GiB"; if (( INTERVAL > 0 && NEXT > NOW && NEXT < EXPIRE )); then TZ=Asia/Shanghai date -d "@$NEXT" "+下次自动重置: %F %T (北京时间)"; else echo "到期前无自动重置"; fi; pq_audit.sh | grep -F "┃${PORT}│" || true'
    ;;
  quota-remaining)
    (( EUID == 0 )) || { echo "请用root执行"; exit 1; }
    source /usr/local/lib/vless-reality/quota-lib.sh
    [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] && (( PORT <= 65535 )) || vr_die "端口无效"
    [[ "$LEFT_GIB" =~ ^[0-9]{1,10}(\.[0-9]{1,6})?$ ]] || vr_die "剩余流量无效"
    if [[ "$LEFT_GIB" =~ ^0+(\.0+)?$ ]]; then
      WANT=0
    else
      WANT="$(vr_parse_gib_to_bytes "$LEFT_GIB")" || vr_die "剩余流量无效"
    fi

    vr_ensure_runtime_dirs
    vr_acquire_lock_fd 7 "${VR_LOCK_DIR}/temp.lock" 120 "节点锁繁忙"
    export VR_TEMP_LOCK_HELD=1
    vr_pq_lock
    T="$(vr_temp_meta_by_port "$PORT")"
    vr_assert_expected_owner "$T"
    Q="$(vr_quota_meta_file "$PORT")"
    [[ -n "$T" && -f "$Q" ]] || vr_die "节点或配额不存在"
    TAG="$(vr_meta_get "$T" TAG)"
    [[ "$(vr_meta_get "$Q" OWNER_KIND)" == temp && "$(vr_meta_get "$Q" OWNER_TAG)" == "$TAG" && "$(vr_meta_get "$Q" PORT)" == "$PORT" ]] || vr_die "配额归属异常"
    [[ "$(vr_meta_get "$T" DELETE_PENDING)" != 1 ]] || vr_die "节点正在删除"
    vr_pq_complete_renewal "$T" || vr_die "续期待恢复"
    ORIG="$(vr_meta_get "$Q" ORIGINAL_LIMIT_BYTES)"
    [[ "$ORIG" =~ ^[1-9][0-9]{0,18}$ && "$(vr_meta_get "$T" PQ_LIMIT_BYTES)" == "$ORIG" && "$(vr_meta_get "$Q" REBUILD_PENDING)" == 0 ]] || vr_die "配额元数据异常"
    (( WANT <= ORIG )) || vr_die "剩余不能超过原始周期配额"
    START="$(vr_meta_get "$T" CREATE_EPOCH)"
    NEXT="$(vr_meta_get "$Q" NEXT_RESET_EPOCH)"
    INTERVAL="$(vr_meta_get "$Q" RESET_INTERVAL_SECONDS)"
    EXPIRE="$(vr_meta_get "$Q" EXPIRE_EPOCH)"
    DURATION="$(vr_meta_get "$Q" DURATION_SECONDS)"
    CREATED="$(vr_meta_get "$Q" CREATED_EPOCH)"
    LAST="$(vr_meta_get "$Q" LAST_RESET_EPOCH)"
    for V in "$START" "$NEXT" "$INTERVAL" "$EXPIRE" "$DURATION" "$CREATED" "$LAST"; do
      [[ "$V" =~ ^(0|[1-9][0-9]{0,11})$ ]] || vr_die "时间元数据异常"
    done
    [[ "$(vr_meta_get "$T" EXPIRE_EPOCH)" == "$EXPIRE" && "$(vr_meta_get "$T" DURATION_SECONDS)" == "$DURATION" ]] \
      && (( START > 0 && CREATED > 0 && DURATION == EXPIRE - START )) || vr_die "节点与配额时间异常"
    # 历史配额的重置锚点可能与节点创建时间不同。
    if (( DURATION <= 2592000 )); then
      (( INTERVAL == 0 && NEXT == 0 )) || vr_die "重置周期异常"
    else
      (( INTERVAL == 2592000 &&
         ((NEXT > START && (NEXT - START) % INTERVAL == 0) ||
          (NEXT > CREATED && (NEXT - CREATED) % INTERVAL == 0)) )) || vr_die "重置周期异常"
    fi

    IFS="|" read -r STATE TOTAL USED LEFT <<< "$(vr_pq_snapshot_unlocked "$PORT")"
    [[ "$STATE" == active || "$STATE" == exhausted ]] && [[ "$TOTAL" == "$ORIG" ]] || vr_die "实时配额异常"
    NOW="$(date +%s)"
    (( START <= NOW && CREATED <= NOW && LAST <= NOW && EXPIRE > NOW )) || vr_die "节点已到期或时间异常"
    (( NEXT == 0 || NEXT > NOW )) || vr_die "重置已到期，请等待结算"
    vr_pq_write_meta "$PORT" "$ORIG" "$((ORIG-WANT))" "$WANT" temp "$TAG" \
      "$DURATION" "$EXPIRE" "$NEXT" "$INTERVAL" "$CREATED" "$LAST" "$NOW" 1
    vr_pq_rebuild_port "$PORT" "$WANT"
    vr_meta_upsert "$Q" REBUILD_PENDING 0
    vr_pq_unlock
    echo "端口 $PORT 已设置当前剩余 $LEFT_GIB GiB"
    if (( NEXT > 0 && NEXT < EXPIRE )); then
      TZ=Asia/Shanghai date -d "@$NEXT" "+下次重置：%F %T（北京时间），恢复原总配额"
    else
      echo "到期前无自动重置"
    fi
    ;;
  pause)
    ( [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] && (( PORT <= 65535 )) || { echo "❌ 端口无效"; exit 1; }; T="pause_vless_$PORT"; if ! nft list table inet "$T" >/dev/null 2>&1; then nft -f - >/dev/null 2>&1 <<< "add table inet $T"$'\n'"add chain inet $T input { type filter hook input priority -20; policy accept; }"$'\n'"add rule inet $T input iifname != \"lo\" tcp dport $PORT reject with tcp reset"$'\n'"add rule inet $T input iifname != \"lo\" udp dport $PORT drop"; fi; R=$(nft list chain inet "$T" input 2>/dev/null) || R=""; if grep -Fq "iifname != \"lo\" tcp dport $PORT reject with tcp reset" <<<"$R" && grep -Fq "iifname != \"lo\" udp dport $PORT drop" <<<"$R"; then echo "✅ $PORT 已临时封禁（IPv4 + IPv6 + TCP + UDP）"; else echo "❌ $PORT 封禁失败或存在旧版规则；如存在旧版临时表，请先执行第 2 条解封，再重试"; exit 1; fi; )
    ;;
  unpause)
    [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] && (( PORT <= 65535 )) || { echo "端口无效" >&2; exit 1; }
    T="pause_vless_$PORT"
    saved="/var/lib/jieshu/node-pauses/$PORT"
    tables="$(nft -n list tables)"
    if [[ -n "${JIESHU_RULE_OWNER:-}" && -e "$saved" ]] && [[ "$(cat -- "$saved")" != "$JIESHU_RULE_OWNER" ]]; then
      echo "此端口封禁归属不同，请从全局封禁管理处理" >&2
      exit 1
    fi
    if grep -Fxq "table inet $T" <<<"$tables"; then
      if [[ -n "${JIESHU_RULE_OWNER:-}" ]]; then
        nft -j list table inet "$T" | python3 -B -c '
import json, os, sys
rows = [item["rule"] for item in json.load(sys.stdin)["nftables"] if "rule" in item]
tag = "jieshu-node:" + os.environ["JIESHU_RULE_OWNER"]
if not rows or any(row.get("comment") != tag for row in rows):
    sys.exit("此端口有独立或其他节点的封禁，请从全局封禁管理处理")
'
      fi
      nft delete table inet "$T"
    fi
    rm -f -- "$saved"
    echo "端口 $PORT 已解封"
    ;;
  pause-list)
    printf '\n========== 临时封禁端口查询 ==========\n'; nft list tables | awk '$1=="table"&&$2=="inet"&&$3~/^pause_vless_[0-9]+$/{print $3}' | sort -V | while read -r t; do p=${t#pause_vless_}; r=$(nft list chain inet "$t" input 2>/dev/null); tcp="NO"; udp="NO"; grep -Fq "iifname != \"lo\" tcp dport $p reject with tcp reset" <<<"$r" && tcp="YES"; grep -Fq "iifname != \"lo\" udp dport $p drop" <<<"$r" && udp="YES"; [[ "$tcp" == YES && "$udp" == YES ]] && status="✅ 完整封禁" || status="⚠️ 规则不完整"; printf '\n端口: %s\nTCP : %s\nUDP : %s\n状态: %s\n' "$p" "$tcp" "$udp" "$status"; done; printf '\n======================================\n\n'
    ;;
  black-add)
    bash -c 'set -euo pipefail; (( EUID==0 )) || { echo "需root权限"; exit 1; }; [[ $P =~ ^[1-9][0-9]{0,4}$ ]] && (( P<=65535 )) || { echo "端口无效"; exit 1; }; read -r -a A <<< "$IPS"; (( ${#A[@]} > 0 )) || { echo "IP列表为空"; exit 1; }; NETS=$(python3 -B -c "import ipaddress,sys; [print(ipaddress.IPv4Network(s,strict=True)) for s in sys.argv[1:]]" "${A[@]}"); exec 9>/run/jsh-cidrban.lock; flock -x 9; if ! nft list table inet jsh_cidrban >/dev/null 2>&1; then printf "%s\n" "add table inet jsh_cidrban" "add chain inet jsh_cidrban pre { type filter hook prerouting priority -150; policy accept; }" | nft -f -; fi; for NET in $NETS; do MARK="jshcidr:$P:$NET"; RULES="$(nft -a list chain inet jsh_cidrban pre)"; if ! grep -Fq -e "comment \"$MARK\"" -e "comment \"$MARK jieshu-node:" <<<"$RULES"; then if [[ -n "${JIESHU_RULE_OWNER:-}" ]]; then [[ "$JIESHU_RULE_OWNER" =~ ^[0-9a-f]{32}$ ]] || exit 1; MARK="$MARK jieshu-node:$JIESHU_RULE_OWNER"; fi; printf "add rule inet jsh_cidrban pre ip saddr %s meta l4proto { tcp, udp } th dport %s counter drop comment \"%s\"\n" "$NET" "$P" "$MARK" | nft -f -; fi; done; umask 077; nft list table inet jsh_cidrban >/etc/jsh-cidrban.nft.tmp; mv -f /etc/jsh-cidrban.nft.tmp /etc/jsh-cidrban.nft; printf "%s\n" "[Unit]" "Description=Jieshu CIDR port blacklist" "After=nftables.service" "Before=network.target" "[Service]" "Type=oneshot" "ExecStart=/usr/sbin/nft -f /etc/jsh-cidrban.nft" "[Install]" "WantedBy=multi-user.target" >/etc/systemd/system/jsh-cidrban.service; systemctl daemon-reload; systemctl enable jsh-cidrban.service >/dev/null; echo "已封禁端口 $P：${A[*]}"'
    ;;
  black-list)
    cidr="$(read_blacklist_nft chain inet jsh_cidrban pre)"
    legacy="$(read_blacklist_nft set inet jsh_ipban banned)"
    { printf '%s\n' "$cidr" | sed -E 's/ jieshu-node:[0-9a-f]{32}"/"/g' | sed -n 's/.*comment "jshcidr:\([0-9][0-9]*\):\([^"]*\)".*/\1 \2/p'; printf '%s\n' "$legacy" | awk '/elements =/ {inside=1} inside {gsub(/[{},]/," "); for(i=1;i<=NF-2;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $(i+1)=="." && $(i+2) ~ /^[0-9]+$/) print $(i+2),$i}'; } | sort -k1,1n -k2,2V -u | awk 'BEGIN{print "========== IP黑名单总览 =========="} {if($1!=p){if(NR>1)printf "  小计：%d项\n\n",c; p=$1; c=0; ports++; printf "【端口 %s】\n",p} addr=$2; if(addr ~ /\/32$/)sub(/\/32$/,"",addr); printf "  %-22s %s\n",addr,(index(addr,"/")?"整个网段":"单独IP"); c++; total++} END{if(total){printf "  小计：%d项\n",c}else print "没有查到这两套黑名单的封禁条目"; printf "\n总计：%d个端口，%d项封禁\n",ports,total}'
    ;;
  black-del)
    bash -c 'set -euo pipefail; (( EUID==0 )) || { echo "需root权限"; exit 1; }; [[ $P =~ ^[1-9][0-9]{0,4}$ ]] && (( P<=65535 )) || { echo "端口无效"; exit 1; }; read -r -a A <<< "$IPS"; (( ${#A[@]} > 0 )) || { echo "IP列表为空"; exit 1; }; NETS=$(python3 -B -c "import ipaddress,sys; [print(ipaddress.IPv4Network(s,strict=True)) for s in sys.argv[1:]]" "${A[@]}"); exec 8>/run/jsh-ipban.lock; flock -x 8; exec 9>/run/jsh-cidrban.lock; flock -x 9; N=0; for NET in $NETS; do if [[ -z "${JIESHU_RULE_OWNER:-}" && $NET == */32 ]] && nft list set inet jsh_ipban banned >/dev/null 2>&1; then IP=${NET%/32}; if nft get element inet jsh_ipban banned "{ $IP . $P }" >/dev/null 2>&1; then nft delete element inet jsh_ipban banned "{ $IP . $P }"; N=$((N+1)); fi; fi; if nft list chain inet jsh_cidrban pre >/dev/null 2>&1; then MARK="jshcidr:$P:$NET"; for H in $(nft -a list chain inet jsh_cidrban pre | { if [[ -n "${JIESHU_RULE_OWNER:-}" ]]; then grep -F "comment \"$MARK jieshu-node:$JIESHU_RULE_OWNER\""; else sed -E "s/ jieshu-node:[0-9a-f]{32}\"/\"/g" | grep -F "comment \"$MARK\""; fi; } | sed -n "s/.*# handle \([0-9][0-9]*\).*/\1/p" || true); do nft delete rule inet jsh_cidrban pre handle "$H"; N=$((N+1)); done; fi; done; if [[ -z "${JIESHU_RULE_OWNER:-}" ]] && nft list table inet jsh_ipban >/dev/null 2>&1; then umask 077; nft list table inet jsh_ipban >/etc/jsh-ipban.nft.tmp; mv -f /etc/jsh-ipban.nft.tmp /etc/jsh-ipban.nft; fi; if nft list table inet jsh_cidrban >/dev/null 2>&1; then REM=$(nft -j list chain inet jsh_cidrban pre | python3 -B -c "import json,sys; print(sum(\"rule\" in x for x in json.load(sys.stdin)[\"nftables\"]))"); if [[ $REM == 0 ]]; then systemctl disable jsh-cidrban.service >/dev/null 2>&1 || true; nft delete table inet jsh_cidrban; rm -f /etc/jsh-cidrban.nft /etc/jsh-cidrban.nft.tmp /etc/systemd/system/jsh-cidrban.service; systemctl daemon-reload; else umask 077; nft list table inet jsh_cidrban >/etc/jsh-cidrban.nft.tmp; mv -f /etc/jsh-cidrban.nft.tmp /etc/jsh-cidrban.nft; fi; fi; echo "端口 $P 已解除 $N 条指定封禁；其他端口保持不变"'
    ;;
  black-clear)
    bash -c 'set -euo pipefail; (( EUID==0 )) || { echo "需root权限"; exit 1; }; [[ $P =~ ^[1-9][0-9]{0,4}$ ]] && (( P<=65535 )) || { echo "端口无效"; exit 1; }; exec 8>/run/jsh-ipban.lock; flock -x 8; exec 9>/run/jsh-cidrban.lock; flock -x 9; OLD=0; NEW=0; if [[ -z "${JIESHU_RULE_OWNER:-}" ]] && nft list set inet jsh_ipban banned >/dev/null 2>&1; then IPS=$(nft -j list set inet jsh_ipban banned | python3 -B -c "import json,sys,ipaddress; a=[x[\"set\"] for x in json.load(sys.stdin)[\"nftables\"] if \"set\" in x and x[\"set\"].get(\"name\")==\"banned\"]; assert len(a)==1; e=a[0].get(\"elem\",[]); v=[x[\"elem\"][\"val\"] if isinstance(x,dict) and \"elem\" in x else x for x in e]; pairs=[x[\"concat\"] for x in v if isinstance(x,dict) and isinstance(x.get(\"concat\"),list) and len(x[\"concat\"])==2]; assert len(pairs)==len(v),\"元素格式异常\"; [print(ipaddress.IPv4Address(x[0])) for x in pairs if int(x[1])==int(sys.argv[1])]" "$P"); for IP in $IPS; do nft delete element inet jsh_ipban banned "{ $IP . $P }"; OLD=$((OLD+1)); done; umask 077; nft list table inet jsh_ipban >/etc/jsh-ipban.nft.tmp; mv -f /etc/jsh-ipban.nft.tmp /etc/jsh-ipban.nft; fi; if nft list chain inet jsh_cidrban pre >/dev/null 2>&1; then HANDLES=$(nft -j -a list chain inet jsh_cidrban pre | python3 -B -c "import json,sys; a=[x[\"rule\"] for x in json.load(sys.stdin)[\"nftables\"] if \"rule\" in x]; [print(x[\"handle\"]) for x in a if str(x.get(\"comment\",\"\")).startswith(\"jshcidr:\"+sys.argv[1]+\":\") and (not sys.argv[2] or x.get(\"comment\",\"\").endswith(\" jieshu-node:\"+sys.argv[2]))]" "$P" "${JIESHU_RULE_OWNER:-}"); for H in $HANDLES; do [[ $H =~ ^[0-9]+$ ]] || exit 1; nft delete rule inet jsh_cidrban pre handle "$H"; NEW=$((NEW+1)); done; REM=$(nft -j list chain inet jsh_cidrban pre | python3 -B -c "import json,sys; print(sum(\"rule\" in x for x in json.load(sys.stdin)[\"nftables\"]))"); if [[ $REM == 0 ]]; then systemctl disable jsh-cidrban.service >/dev/null 2>&1 || true; nft delete table inet jsh_cidrban; rm -f /etc/jsh-cidrban.nft /etc/jsh-cidrban.nft.tmp /etc/systemd/system/jsh-cidrban.service; systemctl daemon-reload; else umask 077; nft list table inet jsh_cidrban >/etc/jsh-cidrban.nft.tmp; mv -f /etc/jsh-cidrban.nft.tmp /etc/jsh-cidrban.nft; fi; fi; echo "端口 $P 已清除：原版单IP $OLD 条，混合规则 $NEW 条；其他端口保留"'
    ;;
  white-set)
    python3 -c 'exec("import fcntl\nimport ipaddress\nimport os\nimport subprocess\nfrom pathlib import Path\n\nport = int(os.environ[\"P\"])\nowner = os.environ.get(\"JIESHU_RULE_OWNER\", \"\")\nnew_only = os.environ.get(\"JIESHU_WHITE_NEW\", \"\") == \"1\"\nif owner and not __import__(\"re\").fullmatch(\"[0-9a-f]{32}\", owner):\n    raise SystemExit(\"白名单归属标识无效\")\n\nif os.geteuid() != 0 or not 1 <= port <= 65535:\n    raise SystemExit(\"需要 root，端口必须为 1–65535\")\nmode = os.environ.get(\"PROTO\", \"tcp\").lower()\nif mode not in (\"tcp\", \"udp\", \"both\"):\n    raise SystemExit(\"PROTO 必须为 tcp、udp 或 both\")\nprotocols = (\"tcp\", \"udp\") if mode == \"both\" else (mode,)\n\n\ndef addresses(name, address_type):\n    values = os.environ[name].replace(\",\", \" \").split()\n    if any(\"%\" in ip for ip in values):\n        raise SystemExit(\"请填写不带网卡后缀的 IP\")\n    return list(dict.fromkeys(str(address_type(ip)) for ip in values))\n\n\nipv4 = addresses(\"IPS4\", ipaddress.IPv4Address)\nipv6 = addresses(\"IPS6\", ipaddress.IPv6Address)\nif not (ipv4 or ipv6):\n    raise SystemExit(\"IPv4、IPv6 不能同时为空\")\n\ntable = f\"s5wl_{port}\"\ndirectory = Path(\"/etc/jsh-whitelist\")\nunit = Path(\"/etc/systemd/system/jsh-whitelist@.service\")\nhead = (\n    f\"add table inet {table}\\n\"\n    f\"add chain inet {table} input {{ type filter hook input priority -30; policy accept; }}\\n\"\n)\nrules = \"\"\nnote = f\u0027 comment \"jieshu-node:{owner}\"\u0027 if owner else \"\"\nfor protocol in protocols:\n    for family, source, ips in ((\"ipv4\", \"ip\", ipv4), (\"ipv6\", \"ip6\", ipv6)):\n        exception = f\"{source} saddr != {{ {\u0027, \u0027.join(ips)} }} \" if ips else \"\"\n        rules += (\n            f\u0027add rule inet {table} input meta nfproto {family} \u0027\n            f\u0027iifname != \"lo\" {protocol} dport {port} {exception}drop{note}\\n\u0027\n        )\n\nwith open(\"/run/lock/jsh-whitelist.lock\", \"a\") as lock:\n    fcntl.flock(lock, fcntl.LOCK_EX)\n    tables = subprocess.check_output([\"nft\", \"-n\", \"list\", \"tables\"], text=True)\n    exists = f\"table inet {table}\" in tables.splitlines()\n    saved = directory / f\"{port}.nft\"\n    start_link = unit.parent / \"sysinit.target.wants\" / f\"jsh-whitelist@{port}.service\"\n    if new_only and (exists or saved.exists() or start_link.is_symlink()):\n        raise SystemExit(\"端口已有白名单或开机恢复配置，保留不变\")\n    if owner and not new_only and (exists or saved.exists() or start_link.is_symlink()):\n        tag = f\"jieshu-node:{owner}\"\n        if start_link.is_symlink() and not saved.exists():\n            raise SystemExit(\"白名单开机归属无法确认\")\n        if saved.exists():\n            configured = [row for row in saved.read_text(encoding=\"utf-8\").splitlines()\n                          if row.startswith(\"add rule \")]\n            if not configured or any(not row.endswith(f\x27comment \"{tag}\"\x27) for row in configured):\n                raise SystemExit(\"白名单是独立规则或归属已变更，请先处理\")\n        if exists:\n            import json\n            current = json.loads(subprocess.check_output([\"nft\",\"-j\",\"list\",\"table\",\"inet\",table], text=True))\n            rules_now = [entry[\"rule\"] for entry in current[\"nftables\"] if \"rule\" in entry]\n            if not rules_now or any(row.get(\"comment\") != tag for row in rules_now):\n                raise SystemExit(\"运行白名单归属不同，请先处理\")\n    batch = (f\"flush chain inet {table} input\\n\" if exists else head) + rules\n    subprocess.run([\"nft\", \"-c\", \"-f\", \"-\"], input=batch, text=True, check=True)\n    committed = False\n    try:\n        subprocess.run([\"nft\", \"-f\", \"-\"], input=batch, text=True, check=True)\n        directory.mkdir(mode=0o700, exist_ok=True)\n        temp = directory / f\".{port}.tmp\"\n        temp.write_text(head + rules, encoding=\"utf-8\")\n        temp.chmod(0o600)\n        temp.replace(directory / f\"{port}.nft\")\n        unit.write_text(\"\"\"[Unit]\n    Description=Jieshu IP whitelist %i\n    DefaultDependencies=no\n    After=local-fs.target nftables.service\n    Before=sysinit.target network-pre.target\n    [Service]\n    Type=oneshot\n    RemainAfterExit=yes\n    ExecStartPre=-/usr/sbin/nft delete table inet s5wl_%i\n    ExecStart=/usr/sbin/nft -f /etc/jsh-whitelist/%i.nft\n    [Install]\n    WantedBy=sysinit.target\n    \"\"\", encoding=\"utf-8\")\n        subprocess.run([\"systemctl\", \"daemon-reload\"], check=True)\n        subprocess.run([\"systemctl\", \"enable\", f\"jsh-whitelist@{port}.service\"], check=True)\n        committed = True\n    finally:\n        if new_only and not committed:\n            # Before the transaction the white table/file/unit for this port\n            # did not exist. Own changes can be removed without touching other ports.\n            import json\n            current = subprocess.run([\"nft\",\"-j\",\"list\",\"table\",\"inet\",table],\n                                     capture_output=True, text=True)\n            if current.returncode == 0:\n                installed = [entry[\"rule\"] for entry in json.loads(current.stdout)[\"nftables\"]\n                             if \"rule\" in entry]\n                if installed and all(row.get(\"comment\") == f\"jieshu-node:{owner}\" for row in installed):\n                    subprocess.run([\"nft\",\"delete\",\"table\",\"inet\",table], check=True)\n            if saved.is_file() and f\"jieshu-node:{owner}\" in saved.read_text(encoding=\"utf-8\"):\n                subprocess.run([\"systemctl\", \"disable\", \"--now\", f\"jsh-whitelist@{port}.service\"],\n                               check=True)\n                saved.unlink()\n\n\nprint(f\"端口 {port}：白名单已更新，开机恢复已启用\")\nprint(\"协议：\" + \"、\".join(protocol.upper() for protocol in protocols))\nprint(\"IPv4：\" + (\"、\".join(ipv4) or \"禁止\"))\nprint(\"IPv6：\" + (\"、\".join(ipv6) or \"禁止\"))")'
    ;;
  white-list)
    python3 -c 'exec("import ipaddress\nimport re\nimport subprocess\nfrom pathlib import Path\n\ndirectory = Path(\"/etc/jsh-whitelist\")\ntables = subprocess.check_output([\"nft\", \"-n\", \"list\", \"tables\"], text=True)\nlive = {int(p) for p in re.findall(r\"(?m)^table inet s5wl_([1-9][0-9]{0,4})$\", tables)}\nsaved = {\n    int(file.stem): file for file in directory.glob(\"*.nft\")\n    if re.fullmatch(r\"[1-9][0-9]{0,4}\", file.stem)\n}\nports = sorted(p for p in live | saved.keys() if p <= 65535)\nfamilies = {\"2\": 4, \"ipv4\": 4, \"10\": 6, \"ipv6\": 6}\nsources = {\"ip\": 4, \"ip6\": 6}\n\n\ndef parse(lines, port):\n    rule = re.compile(\n        rf\u0027(?:meta nfproto (ipv4|ipv6|2|10)\\s+)?\u0027\n        rf\u0027iifname\\s+!=\\s+\"lo\"\\s+(tcp|udp)\\s+dport\\s+{port}\\s+\u0027\n        rf\u0027(?:(ip6?) saddr\\s+!=\\s+(\\{{[^{{}}]+\\}}|\\S+)\\s+)?drop\u0027\n    )\n    lists = {}\n    valid = bool(lines)\n    for line in lines:\n        match = rule.fullmatch(re.sub(r\u0027\\s+comment \"jieshu-node:[0-9a-f]{32}\"$\u0027, \"\", line.strip()))\n        if not match:\n            valid = False\n            continue\n        family, protocol, source, values = match.groups()\n        explicit = families.get(family)\n        version = sources.get(source, explicit)\n        if version is None or explicit not in (None, version):\n            valid = False\n            continue\n        key = protocol, version\n        if key in lists:\n            valid = False\n            continue\n        try:\n            ips = [ipaddress.ip_address(ip.strip()) for ip in values.strip(\"{}\").split(\",\")] if values else []\n            if any(ip.version != version or \"%\" in str(ip) for ip in ips):\n                raise ValueError\n            lists[key] = \"、\".join(map(str, ips)) or \"禁止\"\n        except ValueError:\n            valid = False\n    protocols = [p for p in (\"tcp\", \"udp\") if any((p, v) in lists for v in (4, 6))]\n    valid = valid and bool(protocols) and all(\n        (p, v) in lists for p in protocols for v in (4, 6)\n    )\n    return protocols, lists, valid\n\n\nprint(f\"========== IP白名单（{len(ports)}个端口）==========\")\nfor port in ports:\n    table = f\"s5wl_{port}\"\n    if port in live:\n        result = subprocess.run(\n            [\"nft\", \"-n\", \"list\", \"chain\", \"inet\", table, \"input\"],\n            capture_output=True, text=True\n        )\n        lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]\n        has_hook = any(re.fullmatch(r\"type filter hook input priority .+; policy accept;\", line) for line in lines)\n        headers = (f\"table inet {table} {{\", \"chain input {\", \"}\")\n        lines = [line for line in lines if line not in headers and not line.startswith(\"type \")]\n        if result.returncode or not has_hook:\n            lines = []\n    else:\n        prefix = f\"add rule inet {table} input \"\n        lines = [\n            line.removeprefix(prefix) for line in saved[port].read_text(encoding=\"utf-8\").splitlines()\n            if line.startswith(prefix)\n        ]\n    protocols, lists, valid = parse(lines, port)\n    state = (\"正常\" if valid else \"规则异常\") if port in live else \"未生效\"\n    enabled = port in saved and subprocess.run(\n        [\"systemctl\", \"is-enabled\", \"--quiet\", f\"jsh-whitelist@{port}.service\"],\n        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL\n    ).returncode == 0\n    boot = \"已启用\" if enabled else \"未启用\"\n    print(f\"\\n【端口 {port}】 {state} | 开机恢复：{boot}\")\n    print(\"协议：\" + (\"、\".join(p.upper() for p in protocols) or \"规则异常\"))\n    for protocol in protocols:\n        for version in (4, 6):\n            print(f\"{protocol.upper()} IPv{version}：{lists.get((protocol, version), \u0027规则异常\u0027)}\")\n\nif not ports:\n    print(\"没有设置任何白名单\")")'
    ;;
  white-del)
    python3 -c 'exec("import fcntl\nimport os\nimport re\nimport subprocess\nimport sys\nfrom pathlib import Path\n\nif os.geteuid() != 0:\n    raise SystemExit(\"必须使用 root\")\nif sys.argv[1:] not in ([], [\"--all\"]):\n    raise SystemExit(\"白名单解除参数无效\")\nall_ports = sys.argv[1:] == [\"--all\"]\nport = None if all_ports else int(os.environ[\"P\"])\nif port is not None and not 1 <= port <= 65535:\n    raise SystemExit(\"端口必须为 1–65535\")\ndirectory = Path(\"/etc/jsh-whitelist\")\ntemplate = Path(\"/etc/systemd/system/jsh-whitelist@.service\")\nboot_directory = template.parent / \"sysinit.target.wants\"\n\n\ndef numbers(pattern, body):\n    return {int(item) for item in re.findall(pattern, body) if 1 <= int(item) <= 65535}\n\n\nwith open(\"/run/lock/jsh-whitelist.lock\", \"a\") as lock:\n    fcntl.flock(lock, fcntl.LOCK_EX)\n    tables = subprocess.check_output([\"nft\", \"-n\", \"list\", \"tables\"], text=True)\n    live = numbers(r\"(?m)^table inet s5wl_([1-9][0-9]{0,4})$\", tables)\n    listed = subprocess.check_output(\n        [\"systemctl\", \"list-unit-files\", \"--no-legend\", \"--no-pager\"], text=True\n    )\n    loaded = subprocess.check_output(\n        [\"systemctl\", \"list-units\", \"--type=service\", \"--all\", \"--plain\",\n         \"--no-legend\", \"--no-pager\"], text=True\n    )\n    links = \"\\n\".join(link.name for link in boot_directory.glob(\"jsh-whitelist@*.service\"))\n    units = numbers(\n        r\"(?m)^\\s*jsh-whitelist@([1-9][0-9]{0,4})\\.service(?:\\s|$)\",\n        \"\\n\".join((listed, loaded, links))\n    )\n    saved = numbers(\n        r\"(?m)^([1-9][0-9]{0,4})\\.nft$\", \"\\n\".join(file.name for file in directory.glob(\"*.nft\"))\n    )\n    targets = sorted(live | saved | units) if all_ports else [port]\n    confirmed = os.environ.get(\"JIESHU_WHITE_REMOVE_PORTS\")\n    if confirmed is not None and (not all_ports or set(confirmed.split(\",\")) != {str(p) for p in targets}):\n        raise SystemExit(\"白名单范围已变化，请重新预览或逐端口处理\")\n    for item in targets:\n        if os.environ.get(\"JIESHU_RULE_OWNER\"):\n            tag = \"jieshu-node:\" + os.environ[\"JIESHU_RULE_OWNER\"]\n            if item in units and item not in saved:\n                raise SystemExit(\"白名单开机归属不明，请从全局管理处理\")\n            if item in saved:\n                rows = [row for row in (directory / f\"{item}.nft\").read_text(encoding=\"utf-8\").splitlines() if row.startswith(\"add rule \")]\n                if not rows or any(not row.endswith(f\x27comment \"{tag}\"\x27) for row in rows):\n                    raise SystemExit(\"白名单有其他归属，请从全局管理处理\")\n            if item in live:\n                import json\n                active = json.loads(subprocess.check_output([\"nft\", \"-j\", \"list\", \"table\", \"inet\", f\"s5wl_{item}\"], text=True))\n                rules = [row[\"rule\"] for row in active[\"nftables\"] if \"rule\" in row]\n                if not rules or any(row.get(\"comment\") != tag for row in rules):\n                    raise SystemExit(\"运行白名单有其他归属，请从全局管理处理\")\n        if item in units or template.is_file():\n            subprocess.run(\n                [\"systemctl\", \"disable\", \"--now\", f\"jsh-whitelist@{item}.service\"],\n                check=True\n            )\n        if item in live:\n            subprocess.run([\"nft\", \"delete\", \"table\", \"inet\", f\"s5wl_{item}\"], check=True)\n        (directory / f\"{item}.nft\").unlink(missing_ok=True)\n        (directory / f\".{item}.tmp\").unlink(missing_ok=True)\n        print(f\"端口 {item}：白名单已解除\")\n\nif all_ports:\n    print(f\"共解除 {len(targets)} 个端口\" if targets else \"没有需要解除的白名单\")")' "${@:2}"
    ;;
  *) echo '未知管理操作' >&2; exit 2 ;;
esac
