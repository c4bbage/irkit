# 技术方案与架构设计

通用架构见 `docs/design.md`。这里只写本次落地时的具体选择。

## 1. 模块

| 包 | 作用 |
|---|---|
| `cmd/irkit`、`internal/cli` | 参数解析、子命令分发、退出码 |
| `internal/envelope` | 结果结构、JSON 和 Markdown 渲染、按限额收缩 |
| `internal/guard` | 控制字符清理、打码、不可信文本截断、探针只读检查器 |
| `internal/casestore` | 案件目录、运行目录、清单、SQLite 索引、目标锁 |
| `internal/transport` | `local`、`ssh`（系统 OpenSSH）、插件 |
| `probes`、`internal/probe` | 内嵌的 shell 段、拼装、输出解析 |
| `internal/summarize` | 探针输出的判读规则 |
| `internal/analyze` | 离线分析器 |
| `internal/i18n` | 标签和发现摘要的两种语言 |

数据流：`cli` 校验参数 → `probe.Build` → `transport.Exec`（输出直接写入证据文件，带字节上限和超时）→ `casestore.Register`（哈希、清单）→ `probe.Parse` → `summarize` → `envelope.Render`。

## 2. 落地时的选择

- Go，`CGO_ENABLED=0`，SQLite 用纯 Go 实现，一个文件六个平台。
- 探针参数不拼进脚本正文：校验后以 `ARG_x='值'` 赋值，检查器只认这种来源的变量出现在选项位置。
- 检查器是失败即拒绝的允许清单：认不出的写法判失败，所以探针写法受限（没有 `case`、`sed`）。
- 库外的分析输入不复制，只登记哈希，`show` 时重新核对。
- 目标机文本只进 `untrusted_text`；`fields` 的值过白名单，`next` 里的命令逐词校验。

## 3. 错误处理

| 情况 | 结果 |
|---|---|
| 参数、目标、路径不合规 | 退出码 2，不发起连接 |
| 传输失败 | 3；认证失败或插件返回 6 → 6，不重试 |
| 输出被截断、超时、缺结束标记、缺段 | 4，已得到的部分照常判读 |
| 脚本超过插件声明的上限、目标被另一次调用占用、已登记文件哈希变了 | 5 |

默认超时 120 秒，默认输出上限 4 MiB，单行超过 8 KiB 的探针输出行被截断并计数。
