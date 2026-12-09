---
id: 0001
title: skeleton cli envelope casestore
source: docs/releases/0.1.md task 1
status: todo
risk: high
needs-test: true
attempts: 0
branch:
head:
spec_bundle: true
---
## 目标
响应人员或 agent 能用一个可执行文件建案件、对一台主机跑只读探针、把原始输出落盘并拿到一份不超限额、带证据引用的摘要，再用 `irkit show` 按引用取回原文。

说明：这个规格包是按 `docs/releases/0.1.md` 的任务 1 入队的。实现时任务 2 至 8（探针、传输、插件协议、分析器、验收脚本）在同一个工作区里一并做完了，没有另开规格包；是否补开由人决定。

## 架构与澄清
- 需求澄清与不做：[clarification.md](clarification.md)
- 技术方案与契约：[README.md](README.md)
- 模型设计与协议：[model.md](model.md)

## 验收
- `make accept` 通过，输出里的「NOT RUN」逐条可解释。
- `bash scripts/container-test.sh`：两个 Linux 镜像里六个探针都得到 `ok`，预置的痕迹被报出，目标机文件不变。
- `bash scripts/container-ssh-test.sh`：经真实 sshd 跑通排查和拉文件；认证失败退出码 6，连接被拒退出码 3。
- `bash scripts/contract-ids.sh`：契约编号全部有测试或列在「未验证」。

## 不做
- 数据源插件、处置动作、Velociraptor 后端、Windows 目标机探针。
- `golden/` 样本和 `expect.yaml`（由人编写）。
- README 里的【】、许可证、模块路径。

## 验收记录
- 详细验收四栏证据：[acceptance.md](acceptance.md)
