# 技术方案与架构设计

只写增量。通用架构见 `docs/design.md`。

## 1. 架构总览
- 动的模块：
  - `probes/linux/parts/connections.sh`、`recent_files.sh`：改写。
  - `probes/linux/parts/sys_context.sh`：新增（仅第二部分）；`probes/linux/probes.txt` 的 `triage` 行。
  - `internal/summarize`：新增 `connections` 处理函数（现在没有）；`recentFiles` 适配合并行。
  - `internal/i18n`：新代码。
- 数据流：

```
ss -ntup（或 netstat -ntup）──► awk：取 状态、对端地址、对端端口、进程名
                               ──► 按四元组计数 ──► 排序 ──► 截到上限
输出： CONN_TOTAL <套接字数> <组数> <丢弃组数> <丢弃套接字数>
       C <计数> <状态> <对端地址> <对端端口> <进程名或 ->
```

## 2. 接口与数据契约
- 聚合键里的「进程」取进程名，不含进程号：同一个服务的多个工作进程算一组。每组另给出涉及的进程数。
- 监听套接字不进这一段（已有 `listeners`）。
- 新的发现代码：

| 代码 | 级别 | 条件 |
|---|---|---|
| `net.connections` | info | 总数、组数、计数最高的 5 组 |
| `net.connections_truncated` | low | 有组被丢弃；字段为丢弃的组数和套接字数 |
| `sys.context` | info | （第二部分）内存、套接字、文件句柄的关键数值 |

- `recent_files` 的新行：`RD <个数> <最新 mtime> <目录>`；原有 `R` 行不变。
- `sys_context`（第二部分）只读：`/proc/meminfo` 的固定几行、`/proc/net/sockstat`、`/proc/sys/fs/file-nr`。
- 对端地址、进程名是目标机数据，只进 `untrusted_text`。

## 3. 错误处理与容错
- `ss` 的输出格式随版本不同（进程信息的写法、IPv6 的方括号）。`awk` 解析不了的行计入 `CONN_UNPARSED <行数>`，条数大于零时结果说明里写明，且这些行的前 20 行原样保留。
- `ss` 在上万套接字时本身的耗时和内存没有实测；沿用探针的超时，超时则该段 `partial`。
- 聚合发生在目标机：说明里固定写一句「本段在目标机上聚合，证据里没有逐条连接」。

## 4. 实现风险
- 只读检查器对 `awk` 的限制（不允许 `system`、管道、输出重定向）不影响计数，但脚本要写在检查器认得的子集里。
- 现有测试、容器脚本和 `hidden_check` 是否依赖 `connections` 段的原始格式：实现前先查；`hidden_check` 有自己的数据来源，预计不受影响，以查到的为准。
- 反馈里的场景（上万套接字、老版本 `ss`）在容器里只能模拟到几百个连接；真实规模需要一台指定的测试机，否则标「未在真实规模验证」。
