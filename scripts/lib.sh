#!/usr/bin/env bash
# lib.sh — autodev 公共函数，被 run.sh / merge.sh / human.sh / review.sh source。
# 兼容 macOS bash 3.2：不用关联数组、mapfile、${var,,}。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
[ -f "$ROOT/scripts/config.sh" ] && . "$ROOT/scripts/config.sh"

default() { [ -n "${!1:-}" ] || printf -v "$1" '%s' "$2"; }

default MAIN_BRANCH 'main'
default ACCEPT_CMD 'make accept'
default TEST_CMD 'make test'
default TEST_PATH_REGEX '(^|/)(tests?|spec|__tests__)/|_test\.[A-Za-z]+$|\.test\.[A-Za-z]+$|\.spec\.[A-Za-z]+$|(^|/)test_[^/]+$'
default PROTECTED_REGEX '^(ACCEPTANCE\.md|AGENTS\.md|CLAUDE\.md|LESSONS\.md|README\.md|Makefile|\.gitignore|scripts/|tasks/|decisions/|loops/|docs/principles\.md|docs/charter\.md|docs/[a-z-]*prompt\.md|golden/.*expect\.yaml|\.github/)'
default IMPL_TOOLS 'Read,Grep,Glob,Edit,Write,Bash(git add:*),Bash(git commit:*),Bash(git status:*),Bash(git diff:*),Bash(git log:*),Bash(git show:*),Bash(make test:*),Bash(make accept:*)'
default REVIEW_TOOLS 'Read,Grep,Glob,Bash(git log:*),Bash(git show:*),Bash(git diff:*),Bash(git status:*)'
default MAX_ATTEMPTS 2
default TASK_TIMEOUT 1800
default ACCEPT_TIMEOUT 1200
default AUTO_MERGE 'off'
default MAX_AUTO_LINES 200
default MAX_MERGES_PER_DAY 5
default BOT_NAME 'autodev-bot'
default BOT_EMAIL 'autodev-bot@localhost'
default CLAUDE_BIN 'claude'
default COST_LEDGER "$ROOT/.autodev/cost.csv"
default MAX_COST_PER_DAY 0        # 美元；0 = 不限
default COST_NA_ASSUMED 0.5       # 成本未知（超时、非 JSON）时，预算里按每次这个数计，不当作 0

log() { printf '[autodev %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# ---- 超时 ----
run_timeout() {
  local s="$1"; shift
  if command -v gtimeout >/dev/null 2>&1; then gtimeout "$s" "$@"
  elif command -v timeout >/dev/null 2>&1; then timeout "$s" "$@"
  else "$@"; fi
}

# ---- 调用 claude（统一入口：记账 + 拆分 stdout/stderr）----
# 用法：<prompt 走 stdin> | claude_run ROLE TASK OUTBASE [claude 参数…]
# 产物：OUTBASE.json（原始 stdout）、OUTBASE.err（stderr）、OUTBASE.txt（提取后的 result 文本）
# 记账：追加一行到 COST_LEDGER；取不到成本记 NA，不记 0。返回 claude 的退出码。
claude_run() {
  local role="$1" task="$2" base="$3" rc=0
  shift 3
  mkdir -p "$(dirname "$base")" "$(dirname "$COST_LEDGER")"
  run_timeout "$TASK_TIMEOUT" "$CLAUDE_BIN" -p --output-format json "$@" >"$base.json" 2>"$base.err" || rc=$?
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import json' >/dev/null 2>&1; then
    python3 - "$base" "$role" "$task" "$COST_LEDGER" "$rc" <<'PY' || cp "$base.json" "$base.txt"
import json, os, sys, time
base, role, task, ledger, rc = sys.argv[1:6]
raw = open(base + ".json", errors="replace").read()
text, usd, denials, status = raw, "NA", "NA", "unparsed"
try:
    d = json.loads(raw)
    if isinstance(d, dict) and "result" in d:
        r = d["result"]
        text = r if isinstance(r, str) else json.dumps(r, ensure_ascii=False)
        c = d.get("total_cost_usd")
        usd = ("%.4f" % c) if isinstance(c, (int, float)) else "NA"
        pd = d.get("permission_denials")
        denials = str(len(pd)) if isinstance(pd, list) else "NA"
        status = "error" if d.get("is_error") else "ok"
except Exception:
    pass
open(base + ".txt", "w").write(text if (not text or text.endswith("\n")) else text + "\n")
new = not os.path.exists(ledger)
with open(ledger, "a") as f:
    if new:
        f.write("ts,task,role,usd,denials,status,exit\n")
    f.write("%s,%s,%s,%s,%s,%s,%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), task, role, usd, denials, status, rc))
PY
  else
    cp "$base.json" "$base.txt"
    [ -f "$COST_LEDGER" ] || echo "ts,task,role,usd,denials,status,exit" >"$COST_LEDGER"
    printf '%s,%s,%s,NA,NA,no-python,%s\n' "$(date +%Y-%m-%dT%H:%M:%S)" "$task" "$role" "$rc" >>"$COST_LEDGER"
  fi
  return "$rc"
}

# 今日花费（美元）。成本未知的行按 COST_NA_ASSUMED 计入，避免低估。
cost_today() {
  [ -f "$COST_LEDGER" ] || { echo 0; return 0; }
  awk -F, -v d="$(date +%F)" -v na="$COST_NA_ASSUMED" \
    'NR>1 && substr($1,1,10)==d { if ($4=="NA") s+=na; else s+=$4 } END { printf "%.4f", s+0 }' "$COST_LEDGER"
}
cost_over_budget() {
  [ "$MAX_COST_PER_DAY" != "0" ] || return 1
  awk -v c="$(cost_today)" -v m="$MAX_COST_PER_DAY" 'BEGIN { exit !(c >= m) }'
}

# ---- 任务文件 frontmatter ----
task_file() {
  local f
  f=$(ls "$ROOT"/docs/specs/*"$1"*/task.md 2>/dev/null | head -1 || true)
  if [ -z "$f" ]; then
    f=$(ls "$ROOT"/tasks/"$1"-*.md 2>/dev/null | head -1 || true)
  fi
  [ -n "$f" ] || die "找不到任务 $1"
  printf '%s\n' "$f"
}

fm_get() { # file key
  awk -v k="$2" '
    NR==1 && $0!="---" {exit}
    /^---$/ {n++; if (n==2) exit; next}
    n==1 { i=index($0,":"); if (i>0 && substr($0,1,i-1)==k) { v=substr($0,i+1); sub(/^[ \t]+/,"",v); print v; exit } }
  ' "$1"
}

fm_set() { # file key value
  local t; t=$(mktemp)
  awk -v k="$2" -v v="$3" '
    /^---$/ { n++; if (n==2 && !done) { print k": "v; done=1 } print; next }
    n==1 { i=index($0,":"); if (i>0 && substr($0,1,i-1)==k) { print k": "v; done=1; next } }
    { print }
  ' "$1" >"$t" && cat "$t" > "$1" && rm -f "$t"
}

note() { # file text  — 追加运行记录
  printf '\n- %s %s\n' "$(date '+%F %T')" "$2" >>"$1"
}

# ---- git ----
require_main_clean() {
  [ "$(git rev-parse --abbrev-ref HEAD)" = "$MAIN_BRANCH" ] || die "当前不在 $MAIN_BRANCH 分支"
  [ -z "$(git status --porcelain --untracked-files=no)" ] || die "主工作区有未提交改动，先提交或暂存"
}

bot_commit() { # file message — 以 bot 身份只提交这一个文件
  local f="$1" m="$2"
  git add -- "$f"
  git diff --cached --quiet -- "$f" && return 0
  git -c user.name="$BOT_NAME" -c user.email="$BOT_EMAIL" commit -q -m "$m" -- "$f"
}

human_commit() { # file message — 用当前 git 身份提交（人工动作）
  git add -- "$1"
  git commit -q -m "$2" -- "$1"
}

# 今天（本地 0 点起）已有多少次「自动」合并；人工 approve 不计入
auto_merges_today() {
  git log "$MAIN_BRANCH" --since=midnight --format='%B' 2>/dev/null | grep -c '^Approved-by: auto$' || true
}

changed_lines() { # base head
  git diff --numstat "$1" "$2" | awk '{s+=$1+$2} END{print s+0}'
}

# risk: low 必须是人（非 bot）设置的
risk_low_by_human() { # task-file
  local rel e
  rel="${1#$ROOT/}"
  [ "$(fm_get "$1" risk)" = "low" ] || return 1
  e=$(git log --format=%ae -S'risk: low' -- "$rel" | head -1)
  [ -n "$e" ] && [ "$e" != "$BOT_EMAIL" ]
}

remove_worktree() { # path
  [ -d "$1" ] && git worktree remove --force "$1" 2>/dev/null || true
  git worktree prune
}

# ---- 锁（mkdir 原子；macOS 无 flock）----
LOCKDIR="$ROOT/.git/autodev.lock"
release_lock() { [ "${AUTODEV_LOCK_OWNER:-}" = "$$" ] && rm -rf "$LOCKDIR" || true; }
acquire_lock() {
  [ "${AUTODEV_LOCKED:-}" = "1" ] && return 0
  local p
  if ! mkdir "$LOCKDIR" 2>/dev/null; then
    p=$(cat "$LOCKDIR/pid" 2>/dev/null || true)
    if [ -n "$p" ] && ! kill -0 "$p" 2>/dev/null; then
      log "清理过期锁（pid $p 已不存在）"; rm -rf "$LOCKDIR"; mkdir "$LOCKDIR" || die "抢锁失败"
    else
      die "另一个 autodev 正在运行（pid ${p:-?}）"
    fi
  fi
  echo $$ >"$LOCKDIR/pid"
  export AUTODEV_LOCKED=1 AUTODEV_LOCK_OWNER=$$
  trap release_lock EXIT
}
