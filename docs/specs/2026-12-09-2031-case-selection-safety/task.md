---
id: 2031
title: case selection safety
source: field feedback 2026-12-09
status: todo
risk: high
needs-test: true
attempts: 0
branch:
head:
spec_bundle: true
---
## 目标
两个会话（两个 agent，或人和 agent）在同一个工作目录里各办各的案件时，谁也不会悄悄把证据写进对方的案件。

现状：`irkit case init` 无条件改写当前目录的 `.irkit-case`。另一个会话随后执行的 `analyze`、`import` 等命令按这个文件解析案件，结果写进了别人的案件，输出里没有任何提示。

另一个实测到的问题（同一天的第二批反馈）：`irkit case init X --root <自定义目录>` 之后，`irkit import --case X` 报「案件目录不存在」，去掉 `--case` 反而成功。原因是按名字给出的案件只在默认根目录下找，不看 `.irkit-case` 里记着的位置。

## 架构与澄清
- 需求澄清与不做：[clarification.md](clarification.md)
- 技术方案与契约：[README.md](README.md)
- 模型设计与协议：[model.md](model.md)

## 验收
- `make accept` 通过。
- 单元测试：
  - 当前目录的 `.irkit-case` 指向案件 A 时执行 `irkit case init B`：退出码 2，`.irkit-case` 内容不变，**案件 B 没有被创建**，提示里给出 `--select` 和 `--no-select` 两种做法；
  - `irkit case init B --no-select`：创建 B，`.irkit-case` 不变；
  - `irkit case init B --select`：创建 B，`.irkit-case` 指向 B；
  - `.irkit-case` 不存在、或已指向同一个案件：行为和现在一样；
  - 每个用到案件的命令，结果里有 `case` 和 `case_source`（`flag`、`env`、`pointer` 之一）；Markdown 输出的头部同样写出；
  - 同时给了 `IRKIT_CASE` 和 `.irkit-case` 且两者不同：按 `IRKIT_CASE`（CLI-02 的顺序不变），结果里 `case_source` 为 `env`；
  - 并发：两个进程同时 `case init` 不同案件，至多一个改到指针文件，另一个得到退出码 2。
- 根目录（第二批反馈的缺陷）：
  - `case init X --root D` 之后，在同一目录执行 `irkit case status --case X`（不带 `--root`、没有 `IRKIT_ROOT`）：成功，解析到 `D/X`；
  - 同样条件下 `--case Y`，而 `D/Y` 不存在、默认根目录下有 `Y`：解析到默认根目录下的 `Y`；
  - 哪里都找不到：退出码 2，错误信息列出找过的每个目录，并提示 `--root`；
  - 显式给了 `--root` 或 `IRKIT_ROOT` 时只在那里找，不回退。
- `case init` 的 `next` 里给出把本会话固定到该案件的写法（设置 `IRKIT_CASE` 为案件目录的绝对路径）。
- 新契约编号都能在测试里搜到。

## 不做
- 不提供把已经写错案件的运行挪到另一个案件的命令。写错了由人处理。
- 不做会话识别（不记录是哪个终端、哪个 agent 选的案件）。
- 不取消 `.irkit-case`：单人单会话时它仍然方便。
- 不给案件加锁：同一个案件被两个会话同时写是允许的。

## 验收记录
- 详细验收四栏证据：[acceptance.md](acceptance.md)
