#!/usr/bin/env bash
# human.sh — 人工动作：建任务 / 看队列 / 打回 / 裁决。
# 这些动作都以「你本人的 git 身份」提交到主干，作为人工反馈的唯一入口，并带 trailer
#   Human-Feedback: / Human-Decision:
# 供复盘（review.sh）作为教训来源。
. "$(dirname "$0")/lib.sh"

cmd="${1:-}"; shift || true

case "$cmd" in
  tasks)
    printf '%-6s %-12s %-5s %s\n' ID STATUS RISK TITLE
    for f in "$ROOT"/docs/specs/*/task.md "$ROOT"/tasks/[0-9]*.md; do
      [ -f "$f" ] || continue
      printf '%-6s %-12s %-5s %s\n' "$(fm_get "$f" id)" "$(fm_get "$f" status)" "$(fm_get "$f" risk)" "$(fm_get "$f" title)"
    done
    ;;

  new)
    title="${1:?用法: human.sh new \"标题\" [来源]}"
    source_="${2:-}"
    last=$(ls "$ROOT"/docs/specs/ "$ROOT"/tasks/ 2>/dev/null | grep -oE '[0-9]{4}' | sort | tail -1 || true)
    id=$(printf '%04d' $(( 10#${last:-0} + 1 )))
    slug=$(printf '%s' "$title" | tr 'A-Z' 'a-z' | sed -E 's/[^a-z0-9]+/-/g; s/^-+|-+$//g' | cut -c1-40)
    f="$ROOT/tasks/$id-${slug:-task}.md"
    mkdir -p "$ROOT/tasks"
    cp "$ROOT/tasks/_template.md" "$f"
    fm_set "$f" id "$id"; fm_set "$f" title "$title"; fm_set "$f" source "$source_"
    echo "$f"
    echo "编辑目标/验收/不做三段后提交：git add $f && git commit -m 'task($id): add'"
    ;;

  bundle)
    title="${1:?用法: human.sh bundle \"标题\" [来源]}"
    source_="${2:-}"
    last=$(ls "$ROOT"/docs/specs/ "$ROOT"/tasks/ 2>/dev/null | grep -oE '[0-9]{4}' | sort | tail -1 || true)
    id=$(printf '%04d' $(( 10#${last:-0} + 1 )))
    slug=$(printf '%s' "$title" | tr 'A-Z' 'a-z' | sed -E 's/[^a-z0-9]+/-/g; s/^-+|-+$//g' | cut -c1-40)
    today=$(date +%Y-%m-%d)
    bdir="$ROOT/docs/specs/${today}-${id}-${slug:-bundle}"
    mkdir -p "$bdir"

    # 查找规格包模板源
    tpl_dir=""
    if [ -d "$ROOT/docs/spec-bundle" ]; then
      tpl_dir="$ROOT/docs/spec-bundle"
    elif [ -d "$(dirname "$0")/../docs/spec-bundle" ]; then
      tpl_dir="$(dirname "$0")/../docs/spec-bundle"
    fi
    if [ -n "$tpl_dir" ] && [ -d "$tpl_dir" ]; then
      cp "$tpl_dir"/* "$bdir/" 2>/dev/null || true
    fi

    tf="$bdir/task.md"
    fm_set "$tf" id "$id"; fm_set "$tf" title "$title"; fm_set "$tf" source "$source_"

    echo "已创建需求规格包（零冗余单目录）：$bdir"
    echo "  - 澄清与不做：$bdir/clarification.md"
    echo "  - 架构设计：  $bdir/README.md"
    echo "  - 模型设计：  $bdir/model.md"
    echo "  - 任务与目标：$bdir/task.md"
    echo "  - 验收记录：  $bdir/acceptance.md"
    echo ""
    echo "提交结构：git add $bdir && git commit -m 'spec($id): add spec bundle for $title'"
    ;;

  ledger)
    exec "$ROOT/scripts/ledger.sh"
    ;;

  reject) # ID MSG — 打回重做
    id="${1:?ID}"; msg="${2:?MSG 不能为空}"
    f=$(task_file "$id")
    case "$(fm_get "$f" status)" in review|needs-human) ;; *) die "任务 $id 不在 review/needs-human" ;; esac
    fm_set "$f" status todo; fm_set "$f" head ""
    printf '\n## 人工反馈（%s）\n\n%s\n' "$(date '+%F %T')" "$msg" >>"$f"
    human_commit "$f" "task($id): rejected

Human-Feedback: $msg"
    echo "已打回 ${id}，下次 run 会带上你的反馈重做。"
    ;;

  decide) # ID MSG — 回答 needs-human 的问题
    id="${1:?ID}"; msg="${2:?MSG 不能为空}"
    f=$(task_file "$id")
    [ "$(fm_get "$f" status)" = "needs-human" ] || die "任务 $id 不在 needs-human"
    fm_set "$f" status todo
    printf '\n## 裁决（%s）\n\n%s\n' "$(date '+%F %T')" "$msg" >>"$f"
    human_commit "$f" "task($id): decided

Human-Decision: $msg"
    echo "已裁决 ${id}，状态回到 todo。"
    ;;

  *)
    echo "用法: human.sh tasks | new \"标题\" [来源] | bundle \"标题\" [来源] | ledger | reject ID MSG | decide ID MSG" >&2; exit 2 ;;
esac
