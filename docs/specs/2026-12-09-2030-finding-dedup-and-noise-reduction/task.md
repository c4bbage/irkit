---
id: 2030
title: finding dedup and noise reduction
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
导入一个采集包后，响应人员看到的高危条数等于真正需要先看的条数：

- 同一件事被两个探针各报一遍时，只算一条；
- 仅仅因为「路径里有以点开头的目录」就报 `high` 的规则降一级；
- 长时间没重启的主机上，系统升级留下的「可执行文件已删除」进程合成一条，不再逐个报 `medium`；
- 进程命令行在原始证据里保留得更长，回看时不必再上机。

任何一条都**只合并或降级，不丢弃**。

## 架构与澄清
- 需求澄清与不做：[clarification.md](clarification.md)
- 技术方案与契约：[README.md](README.md)
- 模型设计与协议：[model.md](model.md)

## 验收
- `make accept` 通过。
- 单元测试（罐装输出）：
  - 同一条 cron 行同时出现在 `triage` 和 `persistence` 的输出里，`import` 的结果里只有一条发现，它带两个证据引用和 `seen_in` 两个探针名；`by_severity` 各项之和仍等于 `total`；
  - 代码相同但文本不同的两条不合并；
  - cron 或 systemd 行只命中「隐藏路径」→ `medium`，带 `reason: hidden_path`；同时命中临时目录或「下载后执行」→ 仍是 `high`；
  - 「系统目录下、原路径上现在有文件、该文件的 ctime 晚于进程启动时间」的已删除可执行文件，7 个进程 → 一条 `low` 发现，带个数和进程名；
  - 同样是已删除，但原路径上没有文件、或不在系统目录、或文件 ctime 早于进程启动 → 维持现在的逐条 `medium` / `high`；
  - 合成的那条发现的文字里写明「与被替换的程序外观相同，需用 `integrity` 探针核对」；
  - 长命令行：原始证据里保留到 2048 字符，发现里的文本仍是 200 字符加截断标记。
- 容器测试：预置的恶意 cron、临时目录下的 systemd 单元仍是 `high`（降级规则没有误伤现有预置项）。
- 新契约编号都能在测试里搜到。

## 不做
- 不做按名字的白名单丢弃（见 clarification 第 3 节）。
- `triage` 里不调用 `rpm`、`dpkg` 判断文件归属：`rpm` 查询的副作用是否可接受还没裁决。
- 不合并不同次 `host probe` 之间的发现；只合并同一份输出里的。
- 不做「云厂商元数据地址」的降噪：没查到是哪条规则报的（见待裁决）。

## 验收记录
- 详细验收四栏证据：[acceptance.md](acceptance.md)
