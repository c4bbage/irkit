# 技术方案与架构设计

只写增量。通用架构见 `docs/design.md`。

## 1. 架构总览
- 动的模块：
  - `probes/linux/parts/web_config.sh`、`web_recent.sh`：改写。
  - `probes/linux/parts/web_logs.sh`：新增；`probes/linux/probes.txt` 的 `web` 行加上这一段。
  - `internal/summarize`：`web_config`、`web_logs` 的处理函数；`internal/i18n`：新的发现代码。
  - `scripts/container-test.sh`：预置非默认前缀的 nginx 和日志。
  - 不动：`internal/guard/lint.go` 的允许清单、传输、信封。
- 数据流：

```
web_servers ──► 进程号、可执行文件真实路径、命令行
                  │
web_config  ◄─────┘  找配置文件（三个来源，按序合并去重）
   │   1. 命令行里的 -c <文件>、-f <文件>、-p <前缀>
   │   2. 由可执行文件位置推出的前缀：<exe 所在目录>/../conf/
   │   3. 现有的固定默认目录
   │   再沿 include 指令展开（深度 ≤ 3，文件总数 ≤ 200）
   ▼
   指令的字面参数：root、access_log、error_log、server_name、listen
                 及 Apache 的对应指令
   │
web_logs    ◄── 日志路径 = 配置里的日志路径 ∪ Web 进程已打开的普通文件
   │              （/proc/<pid>/fd 的链接目标，上限 200 条）
   ▼
   每个日志：体量、mtime、首行、末行、同目录同前缀的兄弟文件（上限 20）
web_recent  ◄── 站点根目录 = 配置里的 root ∪ 现有的固定默认目录
```

- **为什么要看进程已打开的文件**：不依赖配置解析。配置用了变量、被 `include` 到解析不到的地方、或者配置文件已被改过，进程实际在写的日志仍然能列出来。链接目标带 `(deleted)` 的日志单独成一类发现。

## 2. 接口与数据契约
- 探针输出的新行类型（制表符分隔，沿用现有风格）：
  - `CONF <来源> <路径>`，来源为 `cmdline`、`prefix`、`default`、`include`；
  - `D <配置文件> <指令> <参数>`；
  - `FD <进程号> <路径>`；
  - `LOG <体量> <mtime> <来源:conf|fd|both> <路径>`，其后 `LF`（首行）、`LL`（末行）各一行，截到 300 字符；
  - `SIB <体量> <mtime> <路径>`；
  - `SKIPPATH <条数>`：因不合规被丢弃的路径数。
- 路径校验（PRB-39）：取自配置或命令行的路径必须匹配 `^/[A-Za-z0-9._/-]+$`（`include` 另允许 `*`），不含 `..` 段；相对路径按所在配置文件的目录补全后再校验。不合规的不进入任何命令，只计数。传给 `find`、`ls`、`stat`、`head`、`tail` 时一律写成以字面 `/` 开头的形式（PRB-23）。
- 新的发现代码：

| 代码 | 级别 | 条件 |
|---|---|---|
| `web.config` | info | 找到的配置文件数、来源、站点数 |
| `web.logs` | info | 日志文件数、总体量、最大的 5 个 |
| `web.log_outsized` | medium | 当前文件 ≥ 至少 3 个未压缩兄弟文件体量中位数的 10 倍 |
| `web.log_deleted_open` | high | Web 进程打开着已删除的日志文件 |
| `web.config_unresolved` | low | 有 Web 进程，但三个来源都没找到可读的配置 |

- 路径、站点名、首末行都是目标机数据，只进 `untrusted_text`。
- `next` 里给出取回最大那份日志的命令（`irkit pull … --analyze accesslog`）。

## 3. 错误处理与容错
- 配置文件不可读、`/proc/<pid>/fd` 不可读（非 root）：该来源输出 `SKIP` 行，结果 `partial`；不呈现为「没有站点」「没有日志」（SAF-21）。
- `include` 成环：靠深度和文件数上限终止，说明里写「配置展开被截断」。
- 首末行：`head -n 1`、`tail -n 1` 再截 300 字符；日志是单行超大文件时 `head` 的读入量由管道后的 `cut` 限不住，实现时改用 `head -c` 取前 4096 字节再取第一行。
- 兄弟文件里压缩的（`.gz`、`.xz`、`.bz2`、`.zst`）只列出，不参与比较；说明里写明「压缩文件未参与比较」。
- 资源：全段不遍历目录树（`web_recent` 沿用现有的 `find` 上限 200）；不读日志正文。

## 4. 实现风险
- 只读检查器只认很小的 shell 子集（没有 `case`、`sed`、命令替换受限）。`include` 的递归展开要用循环加 `awk` 写，可能写不漂亮；写不出来时降级为「只展开一层」，并在契约文字里如实写一层，不为此放宽检查器。
- Apache 的 `ServerRoot` 相对路径、Tomcat 的 XML 配置：本次只保证 nginx 系；其他进「未验证」。
