---
id: 2028
title: offline collect bundle and import
source: user request 2026-12-09: run irkit on the target and bring results back
status: todo
risk: high
needs-test: true
attempts: 0
branch:
head:
spec_bundle: true
---
## 目标
没有可用的传输（没有堡垒机插件、不能从本机直连）时，响应人员把 irkit 可执行文件复制到目标机，执行一条命令，得到**一个**带哈希的采集包；把包拿回本机后用一条命令导入案件，得到和远程排查同样的发现和证据引用。

这是对「不往目标机落文件」原则的一次有意放宽，只在使用者明确执行 `irkit collect` 时发生。

## 架构与澄清
- 需求澄清与不做：[clarification.md](clarification.md)
- 技术方案与契约：[README.md](README.md)
- 模型设计与协议：[model.md](model.md)

## 验收
- `make accept` 通过。
- 容器测试（三个镜像）：把可执行文件放进容器的 `/dev/shm`，执行 `irkit collect`；
  - 目标上除了那一个采集包，没有新增或改动的文件（沿用现有的前后比对）；
  - 采集包权限 600，默认落在 `/dev/shm`；
  - 把包拷出来，在另一个目录 `irkit import`：得到和直接跑探针相同的预置发现；
  - 采集器自己（进程、可执行文件）不出现在发现里，说明里写了排除的条数。
- 单元测试：
  - `collect` 在没有 `/dev/shm` 且没给 `--out` 时拒绝，不写任何文件；
  - `import` 对以下输入一律拒绝且案件里不留半成品：哈希与 `--sha256` 不符、清单缺失或不合规、条目名不在白名单、条目内容哈希与清单不符、含符号链接或目录穿越的条目、超过大小上限、不是 gzip；
  - 采集包里的恶意文本（控制字符、伪造指令、口令形态）导入后仍按不可信文本处理；
  - 某个探针被截断 → 导入结果为 `partial`，退出码 4。
- 新契约编号都能在测试里搜到。

## 不做
- 不解决老内核跑不了的问题（Go 1.26 构建的文件需要内核 3.2 以上）。
- 不做自动上传、自动删除：把文件传上去、拿回来、删掉，都由人做。
- 不做加密和签名。包内哈希只能防传输损坏，防不了目标机上的篡改。
- 不做内存采集；不采集文件（日志、样本仍用现有办法取）。
- `collect` 不支持需要参数的探针（`process`）。

## 验收记录
- 详细验收四栏证据：[acceptance.md](acceptance.md)
