---
id: 2029
title: web probe config discovery and log inventory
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
Web 服务装在非默认位置时（例如 nginx 或其衍生版装在自定义前缀下，站点配置在 `vhost/*.conf`，日志在数据盘），`web` 探针仍能给出实际生效的配置文件、站点根目录和日志文件，并列出每个日志文件的体量，让响应人员一轮采集就知道该先看哪份日志。

现状：`web_servers` 段能看到进程和它的 `-c <配置>`，但 `web_config`、`web_recent` 只扫固定的几个默认目录，其他位置一律为空。这与 PRB-34「实际生效的站点根目录和日志路径」的承诺不符，属于 0.1 的缺陷。

## 架构与澄清
- 需求澄清与不做：[clarification.md](clarification.md)
- 技术方案与契约：[README.md](README.md)
- 模型设计与协议：[model.md](model.md)

## 验收
- `make accept` 通过。
- 容器测试（至少 `nginx:alpine`）：预置一个用 `-c` 指向非默认前缀配置的 nginx，主配置 `include vhost/*.conf`，站点的 `root` 和 `access_log` 都在默认目录之外，并预置三个未压缩的轮转日志和一个体量是它们十倍以上的当前日志。跑 `web` 探针：
  - 发现里有该配置文件、该站点根目录、该日志文件；
  - 该日志有体量发现，且因为远大于轮转兄弟文件被标出；
  - 站点根目录下预置的近期脚本文件出现在 `web.recent_script`；
  - 探针前后目标文件系统无变化（沿用现有前后比对）。
- 容器测试：Web 进程打开着一个已被删除的日志文件 → 有对应发现。
- 单元测试（罐装输出）：
  - 只有压缩的轮转文件、或没有轮转文件 → 只报体量，不出现「增长」类发现；
  - 配置里的路径含空格、引号、`$变量`、`..`、以 `-` 开头、换行 → 不进入任何命令参数，计入「跳过」并在说明里给出条数；
  - `include` 成环或超过深度、文件数上限 → 探针正常结束，说明里写明截断；
  - 配置文件不可读 → 该段 `SKIP`，结果为 `partial`，不呈现为「没有站点」。
- 探针脚本通过现有的只读检查（PRB-20、PRB-21、PRB-23），**检查器的允许清单不放宽**。
- 新契约编号都能在测试里搜到。

## 不做
- **不执行目标机上的 Web 服务程序**（不跑 `<exe> -T`、`-V`、`apachectl -S`）。理由见 clarification。
- 不解析完整的配置语法：不展开变量、不处理 `map`、不算 `if` 分支。只取少数几个指令的字面参数。
- 不把日志文件采回来、不在目标机上分析日志内容。只读每个日志的首行和末行。
- 不做基于历史的增长率：单次采集没有基线。
- 不覆盖 Web 服务以外的应用日志（应用自己写的业务日志）。

## 验收记录
- 详细验收四栏证据：[acceptance.md](acceptance.md)
