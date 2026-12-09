#!/usr/bin/env bash
# run.sh — L1/L2 驱动器
#   取 todo 任务 → 独立 worktree 实现 → 篡改检查 → 回退测试 → 验收 → 独立审查 → 置 review
# 用法：
#   run.sh [ID]        跑一个任务（默认队首 todo）          = L1
#   run.sh --drain N   最多清 N 个任务（给 cron/launchd）   = L2
# 本脚本绝不合并；合并走 merge.sh（人工 approve，或 L3 满足全部条件时自动）。
. "$(dirname "$0")/lib.sh"

next_todo() {
  local f
  for f in "$ROOT"/tasks/[0-9]*.md; do
    [ -f "$f" ] || continue
    if [ "$(fm_get "$f" status)" = "todo" ]; then basename "$f" | cut -d- -f1; return 0; fi
  done
  return 1
}

to_human() { # id message
  local tf; tf=$(task_file "$1")
  fm_set "$tf" status needs-human
  printf '\n## 待裁决（%s）\n\n%s\n\n> 回答：make decide ID=%s MSG="..."；打回重做：make reject ID=%s MSG="..."\n' \
    "$(date '+%F %T')" "$2" "$1" "$1" >>"$tf"
  bot_commit "$tf" "task($1): needs-human"
  log "任务 $1 → needs-human：$(printf '%s' "$2" | head -1)"
}

build_impl_prompt() { # id taskfile
  cat "$ROOT/docs/implementer-prompt.md"
  printf '\n=== 任务文件 %s ===\n' "${2#$ROOT/}"
  cat "$2"
  if [ -n "${FAIL_CTX:-}" ]; then
    printf '\n=== 上一轮未通过，原因如下。请在同一分支上修复并重新提交 ===\n%s\n' "$FAIL_CTX"
  fi
}

build_review_prompt() { # id taskfile base head implfile revertlog acceptlog
  cat "$ROOT/docs/reviewer-prompt.md"
  printf '\n=== 任务文件 ===\n'; cat "$2"
  printf '\n=== 范围 ===\nbase=%s\nhead=%s\n用 git diff %s %s 查看改动。\n' "$3" "$4" "$3" "$4"
  printf '\n=== 实现者的最终汇报（节选）===\n'; tail -n 60 "$5" 2>/dev/null || true
  printf '\n=== 新测试在旧代码上的运行输出（节选；应当因行为差异而失败）===\n'; tail -n 40 "$6" 2>/dev/null || echo "(无)"
  printf '\n=== 验收输出（节选）===\n'; tail -n 40 "$7" 2>/dev/null || echo "(无)"
}

# 检查分支；返回 0=通过 1=可重试失败(设 FAIL_CTX) 2=篡改，直接转人工
check_branch() { # id wt runs n
  local id="$1" wt="$2" runs="$3" n="$4" tf base head changed tests bad rt
  tf=$(task_file "$id")
  head=$(git -C "$wt" rev-parse HEAD)
  base=$(git -C "$wt" merge-base "$MAIN_BRANCH" HEAD)

  if [ -n "$(git -C "$wt" status --porcelain)" ]; then
    git -C "$wt" add -A
    git -C "$wt" -c user.name="$BOT_NAME" -c user.email="$BOT_EMAIL" commit -q -m "task($id): leftover changes" || true
    head=$(git -C "$wt" rev-parse HEAD)
  fi

  changed=$(git -C "$wt" diff --name-only "$base" "$head")
  if [ -z "$changed" ]; then FAIL_CTX="分支上没有任何改动。"; return 1; fi

  bad=$(printf '%s\n' "$changed" | grep -E "$PROTECTED_REGEX" || true)
  if [ -n "$bad" ]; then
    FAIL_CTX="改动触及受保护路径（实现者无权修改验收/规则/脚本/任务/黄金样本）：
$bad"
    return 2
  fi

  # 回退测试：旧代码 + 新测试，必须失败
  if [ "$(fm_get "$tf" needs-test)" != "false" ]; then
    tests=$(git -C "$wt" diff --name-only --diff-filter=AM "$base" "$head" | grep -E "$TEST_PATH_REGEX" || true)
    if [ -z "$tests" ]; then
      FAIL_CTX="没有新增或修改测试文件。每个改动必须带一个在旧代码上失败的测试（TEST_PATH_REGEX 匹配的路径）。"
      return 1
    fi
    rt="$ROOT/.worktrees/$id-revert"
    remove_worktree "$rt"
    git worktree add -q --detach "$rt" "$base"
    printf '%s\n' "$tests" | while IFS= read -r t; do git -C "$rt" checkout -q "$head" -- "$t"; done
    if ( cd "$rt" && run_timeout "$ACCEPT_TIMEOUT" bash -c "$TEST_CMD" ) >"$runs/revert.$n.log" 2>&1; then
      remove_worktree "$rt"
      FAIL_CTX="回退检查失败：新测试在旧代码上也通过，说明它没有验证到本次行为变化。请写一个在旧代码上会失败的测试。"
      return 1
    fi
    remove_worktree "$rt"
  else
    : >"$runs/revert.$n.log"
  fi

  # 验收
  if ! ( cd "$wt" && run_timeout "$ACCEPT_TIMEOUT" bash -c "$ACCEPT_CMD" ) >"$runs/accept.$n.log" 2>&1; then
    FAIL_CTX="验收命令（${ACCEPT_CMD}）未通过，输出末尾：
$(tail -n 60 "$runs/accept.$n.log")"
    return 1
  fi
  return 0
}

work_one() { # id
  local id="$1" tf title branch wt base head runs n=0 rc attempts verdict reason
  tf=$(task_file "$id")
  [ "$(fm_get "$tf" status)" = "todo" ] || die "任务 $id 状态不是 todo"
  title=$(fm_get "$tf" title)
  branch="task/$id"; wt="$ROOT/.worktrees/$id"
  runs="$ROOT/.autodev/runs/$id-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$runs"
  attempts=$(( $(fm_get "$tf" attempts) + 0 ))
  FAIL_CTX=""

  fm_set "$tf" status doing; fm_set "$tf" branch "$branch"; fm_set "$tf" attempts "$((attempts + 1))"
  bot_commit "$tf" "task($id): claim"
  log "开始 ${id}：$title"

  mkdir -p "$ROOT/.worktrees"; remove_worktree "$wt"
  if git rev-parse --verify -q "refs/heads/$branch" >/dev/null; then
    git worktree add -q "$wt" "$branch"
    if ! git -C "$wt" -c user.name="$BOT_NAME" -c user.email="$BOT_EMAIL" merge -q --no-edit "$MAIN_BRANCH" >/dev/null 2>&1; then
      git -C "$wt" merge --abort 2>/dev/null || true
      remove_worktree "$wt"
      to_human "$id" "已有分支 $branch 与 $MAIN_BRANCH 合并冲突，需人工处理。"; return 0
    fi
  else
    git worktree add -q -b "$branch" "$wt" "$MAIN_BRANCH"
  fi
  base=$(git -C "$wt" merge-base "$MAIN_BRANCH" HEAD)

  while [ "$n" -lt "$MAX_ATTEMPTS" ]; do
    n=$((n + 1))
    log "$id 第 $n/$MAX_ATTEMPTS 轮：实现"
    ( cd "$wt"
      export GIT_AUTHOR_NAME="$BOT_NAME" GIT_AUTHOR_EMAIL="$BOT_EMAIL" GIT_COMMITTER_NAME="$BOT_NAME" GIT_COMMITTER_EMAIL="$BOT_EMAIL"
      build_impl_prompt "$id" "$tf" | claude_run implementer "$id" "$runs/impl.$n" --permission-mode dontAsk --allowedTools "$IMPL_TOOLS"
    ) || log "implementer 非零退出（见 ${runs}/impl.$n.err）"

    rc=0; check_branch "$id" "$wt" "$runs" "$n" || rc=$?
    if [ "$rc" = 2 ]; then
      remove_worktree "$wt"; to_human "$id" "$FAIL_CTX"; return 0
    fi
    if [ "$rc" = 0 ]; then
      head=$(git -C "$wt" rev-parse HEAD)
      log "$id 第 $n 轮：独立审查"
      build_review_prompt "$id" "$tf" "$base" "$head" "$runs/impl.$n.txt" "$runs/revert.$n.log" "$runs/accept.$n.log" \
        | ( cd "$wt" && claude_run reviewer "$id" "$runs/review.$n" --permission-mode dontAsk --allowedTools "$REVIEW_TOOLS" ) \
        || true
      [ -f "$runs/review.$n.txt" ] || : >"$runs/review.$n.txt"
      verdict=$(grep -E '^VERDICT: (APPROVE|REJECT)' "$runs/review.$n.txt" | tail -1 || true)
      if [ "$verdict" = "VERDICT: APPROVE" ]; then
        fm_set "$tf" head "$head"; fm_set "$tf" status review
        note "$tf" "审查通过，待合并。head=$head 日志=${runs#$ROOT/}"
        bot_commit "$tf" "task($id): review"
        remove_worktree "$wt"
        log "$id → review（head ${head:0:8}）"
        return 0
      fi
      reason=$(grep -v '^VERDICT:' "$runs/review.$n.txt" | tail -n 25)
      FAIL_CTX="独立审查未通过：
${reason:-（审查输出为空或缺少 VERDICT 行）}"
    fi
  done

  remove_worktree "$wt"
  to_human "$id" "自动重试 $MAX_ATTEMPTS 轮仍未通过。最后一轮原因：
$FAIL_CTX

日志目录：${runs#$ROOT/}（本地，不入库）"
}

preflight() {
  require_main_clean
  mkdir -p "$ROOT/.autodev"
  if ! run_timeout "$ACCEPT_TIMEOUT" bash -c "$ACCEPT_CMD" >"$ROOT/.autodev/baseline.log" 2>&1; then
    log "基线验收未通过：$(tail -n 3 "$ROOT/.autodev/baseline.log" | tr '\n' ' ')"
    die "拒绝开工——验收未配置或主干已红。先让 \`$ACCEPT_CMD\` 通过（这也是 v1 冻结条件）。"
  fi
}

main() {
  local limit=1 id=""
  case "${1:-}" in
    --drain) limit="${2:?--drain 需要数量}" ;;
    "") ;;
    *) id="$1" ;;
  esac
  acquire_lock
  preflight
  local done_n=0
  while [ "$done_n" -lt "$limit" ]; do
    # L3 刹车：今日自动合并已达上限就不再开新任务（防止「修昨天刚发的问题」的连锁）
    if [ "$AUTO_MERGE" = "on" ] && [ "$(auto_merges_today)" -ge "$MAX_MERGES_PER_DAY" ]; then
      log "今日自动合并已达每日上限 ${MAX_MERGES_PER_DAY}，停止开新任务"; break
    fi
    # 成本刹车：今日花费（含未知成本的保守估计）达到预算就不再开新任务
    if cost_over_budget; then
      log "今日花费已达预算 ${MAX_COST_PER_DAY} USD（当前 $(cost_today)），停止开新任务"; break
    fi
    if [ -z "$id" ]; then id=$(next_todo) || { log "队列为空"; break; }; fi
    work_one "$id"
    if [ "$AUTO_MERGE" = "on" ] && [ "$(fm_get "$(task_file "$id")" status)" = "review" ]; then
      "$ROOT/scripts/merge.sh" --auto "$id" || log "自动合并未执行（见上）"
    fi
    done_n=$((done_n + 1)); id=""
    require_main_clean
  done
  log "本轮处理 $done_n 个任务"
}

main "$@"
