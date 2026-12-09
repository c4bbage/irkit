#!/usr/bin/env bash
# merge.sh — 合并一个 review 状态的任务。
#   merge.sh ID           人工批准后合并（make approve ID=...）
#   merge.sh --auto ID    L3 自动合并：必须同时满足全部条件，否则什么都不做
# 只合并「被审查的那个 commit」：分支在审查之后又动过，拒绝。
# 先 --no-commit 合并，在合并结果上再跑一遍验收，通过才提交。
. "$(dirname "$0")/lib.sh"

AUTO=0
if [ "${1:-}" = "--auto" ]; then AUTO=1; shift; fi
ID="${1:?用法: merge.sh [--auto] ID}"

acquire_lock
require_main_clean

TF=$(task_file "$ID")
BRANCH="task/$ID"
TITLE=$(fm_get "$TF" title)
HEAD_REC=$(fm_get "$TF" head)

[ "$(fm_get "$TF" status)" = "review" ] || die "任务 $ID 状态不是 review"
git rev-parse --verify -q "refs/heads/$BRANCH" >/dev/null || die "分支 $BRANCH 不存在"
TIP=$(git rev-parse "$BRANCH")
[ -n "$HEAD_REC" ] && [ "$TIP" = "$HEAD_REC" ] || die "分支在审查之后发生了变化（记录 ${HEAD_REC:-空}，当前 ${TIP}），需重新审查"

BASE=$(git merge-base "$MAIN_BRANCH" "$BRANCH")
CHANGED=$(git diff --name-only "$BASE" "$TIP")
BAD=$(printf '%s\n' "$CHANGED" | grep -E "$PROTECTED_REGEX" || true)
[ -z "$BAD" ] || die "改动触及受保护路径，必须人工处理：$BAD"

if [ "$AUTO" = 1 ]; then
  [ "$AUTO_MERGE" = "on" ] || die "AUTO_MERGE 未开启"
  risk_low_by_human "$TF" || { log "不自动合并：risk 不是由人设置的 low（当前 $(fm_get "$TF" risk)）"; exit 1; }
  LINES=$(changed_lines "$BASE" "$TIP")
  [ "$LINES" -le "$MAX_AUTO_LINES" ] || { log "不自动合并：改动 $LINES 行 > $MAX_AUTO_LINES"; exit 1; }
  TODAY=$(auto_merges_today)
  [ "$TODAY" -lt "$MAX_MERGES_PER_DAY" ] || { log "不自动合并：今日已自动合并 ${TODAY} 个，达到每日上限 ${MAX_MERGES_PER_DAY}（留在 review 等人）"; exit 1; }
  APPROVER="auto"
else
  APPROVER="human"
fi

mkdir -p "$ROOT/.autodev"
log "合并 $BRANCH → ${MAIN_BRANCH}（${APPROVER}）"
if ! git merge --no-ff --no-commit "$BRANCH" >/dev/null 2>&1; then
  git merge --abort 2>/dev/null || true
  fm_set "$TF" status needs-human
  printf '\n## 待裁决（%s）\n\n合并 %s 到 %s 时冲突。\n' "$(date '+%F %T')" "$BRANCH" "$MAIN_BRANCH" >>"$TF"
  bot_commit "$TF" "task($ID): needs-human (merge conflict)"
  die "合并冲突，已转人工"
fi

if ! run_timeout "$ACCEPT_TIMEOUT" bash -c "$ACCEPT_CMD" >"$ROOT/.autodev/merge-$ID.log" 2>&1; then
  git merge --abort 2>/dev/null || git reset -q --hard HEAD
  fm_set "$TF" status needs-human
  printf '\n## 待裁决（%s）\n\n合并结果上验收未通过（日志 .autodev/merge-%s.log）。\n' "$(date '+%F %T')" "$ID" >>"$TF"
  bot_commit "$TF" "task($ID): needs-human (accept failed on merge result)"
  die "合并结果验收未通过，已回滚并转人工"
fi

MSG="merge $BRANCH: $TITLE

Task: $ID
Reviewed-head: $TIP
Approved-by: $APPROVER"
SRC=$(fm_get "$TF" source)
[ -z "$SRC" ] || MSG="$MSG
Source: $SRC"
if [ "$AUTO" = 1 ]; then
  git -c user.name="$BOT_NAME" -c user.email="$BOT_EMAIL" commit -q -m "$MSG"
else
  git commit -q -m "$MSG"
fi

fm_set "$TF" status done
note "$TF" "已合并（${APPROVER}），merge=$(git rev-parse --short HEAD)"
bot_commit "$TF" "task($ID): done"
remove_worktree "$ROOT/.worktrees/$ID"
git branch -q -d "$BRANCH" 2>/dev/null || true
log "$ID 已合并并关闭"
