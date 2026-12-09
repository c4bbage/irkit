---
id: 2027
title: integrity probe and hidden object crosschecks
source: user request 2026-12-09: tampered system tools and memory forensics gap
status: todo
risk: high
needs-test: true
attempts: 0
branch:
head:
spec_bundle: true
---
## 目标
响应人员或 agent 在怀疑目标机的系统工具（`sshd`、`ssh`、`ps`、`ls` 等）被替换、或有进程、模块、端口被隐藏时：

1. 能用一个只读探针拿到关键系统二进制的哈希和包管理器校验结果；
2. 能在首轮排查里直接看到「两种取数方式对不上」的隐藏迹象；
3. 在每一份主机结果里都被明确告知：数据是用目标机自己的工具取的，这类结果证明不了「没有」。

## 架构与澄清
- 需求澄清与不做：[clarification.md](clarification.md)
- 技术方案与契约：[README.md](README.md)
- 模型设计与协议：[model.md](model.md)

## 验收
- `make accept` 通过。
- 单元测试（假插件喂固定输出）：
  - 包校验报告二进制摘要不符 → 高危发现；只有配置文件变化 → 不出高危、中危发现。
  - 只在逐个探测里出现的 PID、只在一种列表里出现的模块、只在一种来源里出现的监听端口 → 各出一条高危发现；三者一致 → 不出发现。
  - 线程 ID（`Tgid` 不等于自身）不算隐藏进程。
  - 任何 `host` 子命令的结果，`data_quality.notes` 里都有信任前提说明，`ok` 时也有。
- 容器测试（`debian:12`、`nginx:alpine`）：`integrity` 探针和带新段的 `triage` 都得到 `ok`；干净容器里不出隐藏类发现；在容器里改动一个包内二进制后，`integrity` 报出它；目标机文件不变的检查仍然通过。
- 新探针段通过只读检查器。
- 新契约编号都能在测试里搜到；做不到的写进发布文件「未验证」。

## 不做
- **内存取证**：进程内存转储、全机内存镜像都不做（要落盘、可能影响业务，属于待裁决的 D2）。
- **往目标机推可信工具**（静态 busybox、采集器）：不做，和「不落文件」冲突，另行裁决。
- 内核态 rootkit 的检测：不承诺。交叉比对只能发现「藏得不彻底」的情况。
- 全量 `rpm -Va`、全盘哈希：不做，太慢且读盘量大。
- Alpine 的 `apk` 校验：这次不做，只输出哈希并报「跳过」。

## 验收记录
- 详细验收四栏证据：[acceptance.md](acceptance.md)
