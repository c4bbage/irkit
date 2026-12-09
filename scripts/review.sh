#!/usr/bin/env bash
# review.sh — 复盘：扫描新提交与人工反馈，把教训写进 LESSONS.md。
# 为什么走分支：LESSONS.md / principles.md 是「规则」，agent 只能提议，人合并才生效。
# 产物是分支 review/<日期>，由你审阅后 git merge；未合并前不会再开新一轮复盘。
. "$(dirname "$0")/lib.sh"

acquire_lock
require_main_clean

pending=$(git branch --list 'review/*' | tr -d ' *' || true)
[ -z "$pending" ] || die "还有未合并的复盘分支：$pending （合并或删除后再跑）"
[ -f "$ROOT/docs/review-prompt.md" ] || die "缺少 docs/review-prompt.md"

day=$(date +%Y%m%d-%H%M)
branch="review/$day"
wt="$ROOT/.worktrees/review-$day"
mkdir -p "$ROOT/.worktrees"
git worktree add -q -b "$branch" "$wt" "$MAIN_BRANCH"

TOOLS='Read,Grep,Glob,Bash(git log:*),Bash(git show:*),Bash(git diff:*),Bash(git status:*),Edit(LESSONS.md),Edit(docs/principles.md)'
mkdir -p "$ROOT/.autodev/runs"
rbase="$ROOT/.autodev/runs/review-$day"
( cd "$wt" && cat "$ROOT/docs/review-prompt.md" | claude_run retro review "$rbase" --permission-mode dontAsk --allowedTools "$TOOLS" ) || log "复盘进程非零退出（见 ${rbase}.err）"
[ -f "$rbase.txt" ] && cat "$rbase.txt"

if [ -n "$(git -C "$wt" status --porcelain)" ]; then
  git -C "$wt" add -A
  git -C "$wt" -c user.name="$BOT_NAME" -c user.email="$BOT_EMAIL" commit -q -m "review: lessons $day"
  remove_worktree "$wt"
  log "已生成分支 ${branch}。审阅：git diff $MAIN_BRANCH..$branch ；采纳：git merge $branch && git branch -d $branch"
else
  remove_worktree "$wt"; git branch -q -D "$branch"
  log "本轮无改动。"
fi
