#!/usr/bin/env bash
# freeze-check.sh — v1 冻结清单的机械部分。通过后才应开 L2（make drain / 定时）。
# 人才能回答的两项（范围是否合理、环境是否无生产凭据）只提示，不判定。
. "$(dirname "$0")/lib.sh"

fail=0
ok()   { printf '  [ok]   %s\n' "$*"; }
bad()  { printf '  [FAIL] %s\n' "$*"; fail=1; }
warn() { printf '  [warn] %s\n' "$*"; }

echo "v1 冻结检查：$ROOT"

# 1. 待填项
for f in docs/charter.md docs/principles.md; do
  n=$(grep -c '【' "$f" 2>/dev/null || true)
  if [ "${n:-0}" -eq 0 ]; then ok "$f 无未填的【】"; else bad "$f 仍有 $n 处【】待人填写"; fi
done
grep -qE '^- .+' <(sed -n '/第一版明确不做/,/^## /p' docs/charter.md | grep -v '【') \
  && ok "章程「不做」清单有内容" || bad "章程「不做」清单为空"

# 2. 验收可执行
if run_timeout "$ACCEPT_TIMEOUT" bash -c "$ACCEPT_CMD" >/dev/null 2>&1; then ok "$ACCEPT_CMD 通过"; else bad "$ACCEPT_CMD 未通过（未配置或已红）"; fi
if run_timeout "$ACCEPT_TIMEOUT" bash -c "$TEST_CMD"   >/dev/null 2>&1; then ok "$TEST_CMD 通过";   else bad "$TEST_CMD 未通过（回退检查依赖它）"; fi

# 3. 验收逻辑不在实现者可改的路径
if printf '%s\n' "$ACCEPT_CMD $TEST_CMD" | grep -qE '(^|[ /])tests?/'; then
  bad "验收/测试入口指向 tests/ 下的文件：实现者可改，必须挪到 scripts/"
else ok "验收入口不在 tests/ 下"; fi

# 4. git 状态
[ "$(git rev-parse --abbrev-ref HEAD)" = "$MAIN_BRANCH" ] && ok "在 $MAIN_BRANCH 分支" || bad "不在 $MAIN_BRANCH 分支"
[ -z "$(git status --porcelain --untracked-files=no)" ] && ok "工作区干净" || bad "工作区有未提交改动"

# 5. 样本集（可选）
if [ -d golden/bad ] && [ -d golden/good ]; then
  nb=$(find golden/bad -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
  ng=$(find golden/good -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
  if [ "$nb" -ge 5 ] && [ "$ng" -ge 5 ]; then ok "golden 样本 bad=$nb good=$ng"
  else warn "golden 样本偏少 bad=$nb good=${ng}（建议各 ≥5；不适用请删除 golden/）"; fi
fi

# 6. 只能人确认的
warn "请人确认：开发环境不持有生产凭据（见 docs/autonomy.md §安全）"
warn "请人确认：手动演练过一次 make new → make next → make approve"

echo
if [ "$fail" = 0 ]; then echo "冻结检查通过（机械部分）。"; else echo "未通过：先处理 [FAIL] 项。"; exit 1; fi
