#!/usr/bin/env bash
# report.sh — 只读报表：cost / show / status / metrics。不改任何状态。
. "$(dirname "$0")/lib.sh"

cmd="${1:-}"; shift || true

case "$cmd" in
  cost)
    if [ ! -f "$COST_LEDGER" ]; then echo "暂无账本（$COST_LEDGER）。第一次运行 make next 之后会生成。"; exit 0; fi
    echo "今日：$(cost_today) USD    预算：${MAX_COST_PER_DAY}（0=不限）    未知成本按 ${COST_NA_ASSUMED} 计"
    echo
    printf '%-10s %-12s %5s %10s %8s\n' 日期 角色 次数 美元 未知
    awk -F, 'NR>1 { d=substr($1,1,10); k=d" "$3; n[k]++; if ($4=="NA") na[k]++; else s[k]+=$4 }
             END { for (k in n) { split(k,p," "); printf "%-10s %-12s %5d %10.4f %8d\n", p[1], p[2], n[k], s[k]+0, na[k]+0 } }' "$COST_LEDGER" | sort
    ;;
  *)
    echo "用法: report.sh cost" >&2; exit 2 ;;
esac
