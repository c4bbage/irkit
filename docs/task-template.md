# 任务与需求规格包格式

任务支持两种组织形态：
1. **轻量任务**：单文件 `tasks/NNNN-slug.md`。用 `make new TITLE="..."` 生成。
2. **复合需求规格包（Spec Bundle）**：目录化规范 `docs/specs/<日期>-NNNN-<slug>/`，用 `make bundle TITLE="..."` 生成。

## 规格包目录结构（复杂需求推荐）

对于涉及业务澄清、架构调整、模型 Prompt 设计或多阶段验收的复杂需求，采用目录化规格包：

```text
docs/specs/YYYY-MM-DD-NNNN-slug/
├── README.md           # 技术架构方案、数据流、API 契约
├── clarification.md    # 业务场景、核心价值、明确不做（防范围漂移）
├── model.md            # 模型选型、提示词工程、Tool 与输出规范
├── task.md             # 任务元数据（已软链到 tasks/NNNN-slug.md）
└── acceptance.md       # 验收记录（四栏证据）
```

执行 `make ledger` 可自动扫描所有任务与规格包，编译输出全量需求进度台账 HTML。

## 任务卡片定义（task.md）

```markdown
---
id: 0001
title: <一句话>
source:               # 需求来源：Discord / 用户 / 复盘 / 自己用出来的…（可带链接或编号），会写进合并提交的 Source: trailer
status: todo          # todo → doing → review → done ；任何时候可到 needs-human / rejected
risk: high            # 仅人可改为 low；low 才有资格被 L3 自动合并
needs-test: true      # 仅人可改为 false（文档/纯配置类任务）
attempts: 0
branch:
head:
spec_bundle: true     # 可选：标记为复合规格包
---
## 目标
<谁在什么情况下能做到什么>

## 验收
<怎么证明做到了：命令 / 真实场景 / golden 样本>

## 不做
<这次明确不动的东西>
```

## 状态与谁能动

| 状态 | 谁设置 | 含义 |
|---|---|---|
| todo | 人（new / reject / decide） | 待做 |
| doing | 驱动器 | 已认领，在 worktree 实现中 |
| review | 驱动器 | 实现完成、检查与独立审查通过，待合并 |
| needs-human | 驱动器 | 被卡住或触线，等人回答 |
| done | merge.sh | 已合并 |
| rejected | 人 | 不做了 |

## 规则

- 「验收」写不出来的任务不要入队，先把目标说清楚。
- 人工动作全部是主干上的提交（`Human-Feedback:` / `Human-Decision:` trailer），复盘会读它们。
- 任务文件在 `tasks/` 下，属于受保护路径：实现者改不了。
