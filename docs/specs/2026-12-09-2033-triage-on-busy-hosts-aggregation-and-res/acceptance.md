# 验收记录（四栏证据）

实现于 2026-12-09，版本 0.2.0-dev。未提交。

## 1. 已跑检查
- `make accept`：通过。
- 新测试：`TestPRB45_ConnectionsGroupedAndHonestAboutWhatIsMissing`、`TestPRB46_BusyDirectoryIsOneRow`、`TestPRB47_ResourceContextIsInfoOnly`；容器测试断言 `CONN_TOTAL` 行和 `sys.context`。
- 手工：用 2 万行合成的 `ss` 文本和一份 `netstat` 文本跑了聚合脚本，结果符合预期（含 IPv6 和带区域标识的地址）。这一步没有固化成自动测试。

## 2. 哪个测试在没有改动时会失败
- 植入「不说明有多少组没列出」：被抓到。

## 3. 真实使用验证
- 没有。

## 4. 没试过什么
- 聚合脚本本身（shell 加 `awk`）没有自动测试，只有上面的手工运行和 alpine 容器里的一次真实运行；汇总规则有自动测试。
- 真实规模、老版本工具、`gawk`/`mawk`：见发布文件「未验证」。
- **与规格不同**：没有单独的 `net.connections_truncated` 发现（没有 `low` 级别），改为同一条发现里的字段加一条说明；`recent_files` 的合并行没有给「最新时间」；`ss` 一行里有多个进程时只按第一个进程名和进程号计。
- 规格验收里的「预置 300 个连接的容器测试」没做：三个镜像里都没有方便的客户端工具。
