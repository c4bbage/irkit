# 契约：命令行

状态：草案（自 0.1）

## 全局参数

| 编号 | 承诺 |
|---|---|
| CLI-01 | 所有子命令接受 `--case <案件号或案件目录>`、`--format md\|json`（默认 `md`）、`--budget <字节>`（默认 8000，范围 1024 至 1048576）、`--lang en\|zh-CN`（默认 `en`，也可用环境变量 `IRKIT_LANG`）、`--tz <时区>`（IANA 名称或 `+08:00`，默认本机时区）。参数可以出现在命令行任意位置，`--` 之后不再解析参数 |
| CLI-02 | 当前案件的解析顺序：`--case`，环境变量 `IRKIT_CASE`，当前目录的 `.irkit-case` 文件。都没有时，需要案件的命令以退出码 2 结束。案件根目录：`--root`，其次环境变量 `IRKIT_ROOT`，其次当前目录下的 `irkit-cases/`。**自 0.2**：按名字给出案件、且没有 `--root` 和 `IRKIT_ROOT` 时，先在 `.irkit-case` 所指案件的上级目录下找，再在默认根目录下找；找不到时报出找过的位置。给了 `--root` 或 `IRKIT_ROOT` 时只在那里找 |
| CLI-03 | 子命令名、参数名是稳定接口，不随 `--lang` 变化 |

## 子命令

| 编号 | 命令 | 作用 |
|---|---|---|
| CLI-10 | `irkit case init <案件号> [--root <目录>] [--select \| --no-select]` | 建案件目录和库，写当前目录的 `.irkit-case`。**自 0.2（含义有变）**：当前目录的 `.irkit-case` 已指向别的案件时，不带参数则以退出码 2 结束，不建案件、不改指针；`--no-select` 建案件但不改指针；`--select` 建案件并改指针。并发执行时至多一个写成指针 |
| CLI-11 | `irkit case status` | 主机数、运行次数、证据数、发现数、IOC 数 |
| CLI-12 | `irkit case runs [--target <目标>]` | 列出历次运行和证据引用 |
| CLI-13 | `irkit host triage <目标> --via <传输>` | 跑 `triage` 探针（它的第一段就是 `identity`），落盘，出摘要 |
| CLI-14 | `irkit host probe <目标> --via <传输> --probe <名字> [--arg k=v ...]` | 跑一个专项探针 |
| CLI-15 | `irkit pull <目标> <远端路径> --via <传输> [--analyze <分析器>]` | 拉回文件、算哈希、登记，可选接着分析 |
| CLI-16 | `irkit analyze <分析器> <本地路径> [...]` | 离线分析，不需要主机连接。参数见 `analyzers.md` |
| CLI-17 | `irkit show <证据引用> [--lines a-b] [--grep <固定字符串>]` | 取原文片段，受限额约束 |
| CLI-18 | `irkit ioc add <类型> <值> [--note <说明>]`、`irkit ioc list` | 类型：`ip`、`domain`、`sha256`、`path`、`url` |
| CLI-19 | `irkit probes` | 列出内置探针和各自的参数 |
| CLI-20 | `irkit schema`、`irkit version`、`irkit help` | 输出结果信封的 JSON Schema、版本、帮助。这三个命令输出固定文本，不走信封；`schema` 在限额不够时以退出码 2 结束，不截断 |
| CLI-21 | `irkit case reindex` | 从各次运行的 `meta.json` 重建库里的运行和证据索引（见 EVD-22） |
| CLI-22 | `irkit collect [--probes a,b] [--out 目录]` | **在目标机上执行**：跑探针（默认 `triage`、`persistence`、`integrity`、`web`、`container`），把结果写成一个采集包。不需要案件。不支持需要参数的探针。参数不合规或输出目录不可用时以退出码 2 结束，且不运行任何探针 |
| CLI-23 | `irkit import <采集包> [--sha256 十六进制]` | 校验采集包并导入当前案件：包本身和每个探针的输出各成为一次运行，输出合并后的发现。任一探针不完整则结果为 `partial`。同一个采集包再次导入时不写任何东西，按已存的运行重新输出结果。**自 0.2**：合并按 ENV-22 |
| CLI-24 | （所有用到案件的命令） | **自 0.2**。结果带 `case` 和 `case_source`（`flag`、`env`、`pointer`），Markdown 头部同样写出；`case init` 的结果给出把会话固定到该案件的写法 |

## 参数校验

| 编号 | 承诺 |
|---|---|
| CLI-30 | `<目标>` 是 `local` 或 `[用户@]主机[:端口]`（IPv6 写成 `[地址]:端口`），只允许字母、数字和 `@._:-[]`，不能以 `-` 开头。远端路径必须是绝对路径且不含控制字符。不合规以退出码 2 结束，不发起任何连接 |
| CLI-31 | `<传输>` 是 `local`、`ssh` 或已安装的插件名。插件名只允许小写字母、数字和 `-`，最长 32 个字符 |
| CLI-32 | `--arg` 的值只允许 `[A-Za-z0-9._/-]`，并按探针声明的类型校验（`int` 只接受数字）。不合规、缺少必填参数、给了探针没有的参数，都以退出码 2 结束 |
| CLI-33 | 0.1 没有任何会写目标机的子命令或参数 |

## 退出码

| 编号 | 退出码 | `status` | 含义 |
|---|---|---|---|
| CLI-40 | 0 | `ok` | 完成。有没有发现都是 0 |
| CLI-41 | 2 | `usage` | 参数错误 |
| CLI-42 | 3 | `transport_error` | 连接或执行失败，没有拿到可用输出 |
| CLI-43 | 4 | `partial` | 拿到了输出，但被截断或探针没跑完。摘要照常给出，并标明缺了什么 |
| CLI-44 | 5 | `refused` | 被 irkit 自己的检查拒绝（目标正被占用、探针超过插件的脚本上限、证据目录权限过宽） |
| CLI-45 | 6 | `do_not_retry` | 传输层报告锁定或认证失败。调用方不应重试 |
| CLI-46 | 1 | `internal_error` | 其他 |
| CLI-47 | — | — | irkit 自己不做任何自动重试 |
