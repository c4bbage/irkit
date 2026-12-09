# 自动化分级与安全边界

全部状态在 git 里：任务是 `tasks/*.md`，状态变化是提交，人工反馈是带 trailer 的提交，
实现在 `task/<ID>` 分支 + 独立 worktree，复盘产物是 `review/<日期>` 分支。

## 分级

| 级别 | 入口 | 行为 | 人做什么 |
|---|---|---|---|
| L0 | 对话 | 你说它做 | 全程 |
| L1 | `make next` | 取队首 todo，实现 → 检查 → 独立审查 → 置 review。不合并 | 触发，`make approve` / `make reject` |
| L2 | `make drain N=3`（cron/launchd） | 同上，一次清多个。不合并 | 写任务，处理 review / needs-human |
| L3（实验性） | `AUTO_MERGE='on'` | L2 + 满足全部条件时自动合并 | 设 `risk: low`；看复盘 |

**建议长期停在 L2。** 合并是不可逆的放大器，保留给人。L3 目前只有假 claude 的自测，没有任何真实运行证据；
默认关闭，只有在 L2 稳定运行、且你能说出「哪一类任务出错也无所谓」时再考虑。

## 一次任务的流水线（run.sh）

```
基线验收必须绿（否则拒绝开工）
 → claim（bot 提交：status doing）
 → worktree .worktrees/<ID> 在 task/<ID> 上
 → implementer（claude -p，写权限仅限 worktree 与白名单命令）
 → 篡改检查：改动触及 PROTECTED_REGEX → needs-human，不重试
 → 回退测试：旧代码 + 新测试 必须失败
 → 验收命令必须通过
 → reviewer（另一个 claude -p 进程，只读工具）→ VERDICT
 → 通过：status review，记录被审 head；不通过：带原因重试（上限 MAX_ATTEMPTS），仍失败 → needs-human
```

## L3 自动合并的全部条件（缺一不可）

1. `AUTO_MERGE='on'`
2. 任务 `risk: low`，且该行是**非 bot 身份**的提交写入的
3. 状态 review，分支 tip == 审查记录的 head（审查后没动过）
4. 改动不触及受保护路径
5. 改动行数 ≤ `MAX_AUTO_LINES`
6. 今日自动合并数 < `MAX_MERGES_PER_DAY`（默认 5）。到顶后 `run.sh` 也不再开新任务，已就绪的留在 review 等人
7. 合并结果上验收再次通过（先 `--no-commit` 合并，验收后才提交）

> 为什么要速率上限：速度本身不是问题，「修自己刚发出去的东西」的连锁才是。
> 当一天里相当比例的合并是在修前一天刚合并的内容，同时 CI 被后续推送取消、测试红着就继续合并时，
> 说明合并速度已经超过验证速度，应该先停下来批量修复、等基线变绿再继续。

## 人工反馈与裁决怎么进系统

| 动作 | 命令 | 记录 |
|---|---|---|
| 批准合并 | `make approve ID=` | merge 提交，`Approved-by: human` |
| 打回重做 | `make reject ID= MSG=` | 任务文件「人工反馈」段 + `Human-Feedback:` trailer |
| 回答卡点 | `make decide ID= MSG=` | 任务文件「裁决」段 + `Human-Decision:` trailer |
| 采纳教训 | `git merge review/<日期>` | LESSONS.md / principles.md 变更 |

复盘把这些记录作为权重最高的教训来源；下一轮 implementer 会读到它们。

## 两个「审计 agent」不要混

1. **开发闭环里的 reviewer**：run.sh 起的独立 `claude -p` 进程，新上下文、只读工具，
   只审开发分支。不是 Agent 工具派生的子 agent——那会继承实现者的权限与框架。
2. **产品运行时**（若项目本身是审计/分析类系统）：独立服务，独立凭据，读取不可信输入。
   **永远不与开发闭环共用环境、凭据或 worktree。**

## 安全

- 开发闭环必须跑在**没有生产凭据**的环境里（专用用户或机器）。
- 不用 `--dangerously-skip-permissions`；headless 使用 `--permission-mode dontAsk` + 白名单。
- 白名单不含 `git push`、`git checkout`、`git worktree`、任意 `make`。
- 受保护路径（验收、规则、脚本、任务、黄金样本）是闸门本身：agent 能改闸门就等于没有闸门。
- implementer 的网络能力不由这些脚本限制；需要时用 OS 级沙箱或网络策略限制。
