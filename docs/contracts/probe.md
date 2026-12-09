# 契约：探针

状态：草案（自 0.1）

探针是编进二进制的 POSIX shell 脚本，在目标机上执行，只读。每个探针由若干「段」拼成，一段一个文件（`probes/linux/parts/<段名>.sh`），探针清单在 `probes/linux/probes.txt`。

「只读」指不创建、不修改、不删除目标机上的任何文件和状态。读文件会更新访问时间，这一点避免不了。

## 格式

```
# irkit-probe: name=triage version=1 args=
=== SEC:identity ===
…
=== SEC:processes ===
…
=== END rc=0 ===
```

| 编号 | 承诺 |
|---|---|
| PRB-01 | 第一行声明 `name`、`version`、`args`；参数类型为 `int` 或 `path`，可带默认值 |
| PRB-02 | 输出按 `=== SEC:<段名> ===` 分段，段名只含小写字母、数字、下划线 |
| PRB-03 | 输出以 `=== END rc=<n> ===` 结尾。缺少这一行时结果为 `partial`（退出码 4），`data_quality.truncated=true` |
| PRB-04 | 段内第一行是 `SKIP <原因>` 时记入 `sections_skipped`，不算失败 |
| PRB-05 | 可选命令先用 `command -v` 判断，缺了就 `SKIP`；探针不依赖 python、perl |
| PRB-06 | 每个探针不超过 16 KiB |

## 执行环境

| 编号 | 承诺 |
|---|---|
| PRB-10 | 远端以 `LC_ALL=C HISTFILE=/dev/null sh -s` 执行，脚本从标准输入送入 |
| PRB-11 | 默认限制：单次执行 120 秒、输出 4 MiB；可用 `--timeout`、`--max-bytes` 调整 |
| PRB-12 | 参数由本地替换成变量赋值，值先过 CLI-32 的校验，不做字符串拼接 |

## 只读

| 编号 | 承诺 |
|---|---|
| PRB-20 | 内置探针里出现的每个命令词都在允许清单里；清单外的命令使测试失败。检查器只认一个很小的 shell 写法子集，认不出的写法一律判失败：不允许 `case`、here-document、反引号、后台任务、进程替换，命令位置不允许出现变量或命令替换 |
| PRB-21 | 另外禁止：`find` 的 `-delete`、`-exec` 等动作；`sed`、`eval`、`tee`、`xargs`、`sh`；除 `/dev/null`、`2>&1`、`>&2` 外的输出重定向；`sort -o`；`uniq` 带文件参数；`awk` 里的 `system`、管道和输出重定向；`docker` 除 `ps`、`inspect`、`diff`、`images`、`version`、`info` 外的子命令；`systemctl`、`ip`、`ss`、`journalctl`、`rpm`、`dpkg`、`date`、`hostname`、`crontab` 的改写类用法（`rpm` 只许查询和校验，`dpkg` 只许列出、查归属、查状态和校验）。**自 0.2**：允许 `modinfo`，且只允许 `modinfo -F <字面字段名> -- <模块名>` 这一种写法 |
| PRB-23 | 对有危险选项的命令，来自变量的参数只能出现在不会被当成选项的位置：以字面 `/` 开头、在 `--` 之后，或者是 irkit 校验过的 `ARG_` 参数 |
| PRB-22 | `local` 传输跑任一内置探针前后，目标的 shell 历史文件和临时目录内容不变。**已知例外**：`integrity` 探针在有 `rpm` 的目标上会查询包数据库，`rpm` 读库时会改写自己数据库目录里的锁文件和共享内存文件（包数据不变）；发生时结果的说明里写明 |

## 0.1 的探针

| 编号 | 探针 | 参数 | 段 |
|---|---|---|---|
| PRB-30 | `identity` | — | 主机名、machine-id、硬件 UUID、到目标地址的路由、内核与发行版 |
| PRB-31 | `triage` | — | `identity`、`uptime_time`、`logins`、`processes`（不含内核线程）、`proc_anomalies`、`listeners`、`connections`、`cron`、`systemd_units`、`startup_files`、`authorized_keys`、`tmp_dirs`、`recent_files`、`log_coverage`、`hidden_check`、`sys_context`（自 0.2）。**自 0.2**：`processes` 段的命令行保留到 2048 字符；`connections`、`recent_files` 的输出形式见 PRB-45、PRB-46 |
| PRB-32 | `process` | `pid` | 命令行、可执行文件及其 SHA-256、工作目录、环境变量名（不含值，`LD_PRELOAD` 等少数几项除外）、打开的文件和套接字、内存映射摘要、父进程链 |
| PRB-33 | `persistence` | — | cron（含 `cron.d`）、systemd、init、`rc.local`、profile、`ld.so.preload`、PAM、SUID、`authorized_keys`。**自 0.2**：内核模块部分见 PRB-43 |
| PRB-34 | `web` | `days`（默认 7） | 监听的 Web 服务、实际生效的站点根目录和日志路径、近期改动的脚本后缀文件。**自 0.2**：配置的来源见 PRB-39，日志清单见 PRB-40 |
| PRB-35 | `container` | — | 容器清单（含已停止）、特权和挂载、镜像、`diff` 摘要。不启动、不进入容器，不输出容器的环境变量 |
| PRB-36 | `triage` 的 `log_coverage` 段报告认证日志、系统日志、shell 历史的首尾时间和行数 | | |
| PRB-37 | `integrity` | — | 固定名单里的系统工具（`sshd`、`ssh`、`ps`、`ls`、`login`、`su`、shell 等）、`pam_unix.so` 和 libc：路径、真实路径、SHA-256、大小、修改和变更时间、所属软件包；再用 `rpm` 或 `dpkg` 校验这些包。摘要不符的非配置文件在 `bin`、`sbin`、`lib` 目录下为高危，其余为中危；有包管理器但不属于任何包的系统工具为中危；配置文件变化不出发现。没有 `rpm` 和 `dpkg` 时校验段报跳过，哈希照常输出 |
| PRB-38 | `triage` 的 `hidden_check` 段做三组比对：进程目录列表对逐个 PID 探测（线程不算）；`/proc/modules` 对 `/sys/module`；套接字工具的监听端口对 `/proc/net/tcp`。只出现在一边的对象各出一条高危发现。某一组做不了时，`data_quality.notes` 里写明几组没比对，不当成一致。PID 探测上限为 262144，小于 `pid_max` 时同样在说明里写明只覆盖了一部分 | | |
| PRB-39 | **自 0.2**。`web` 探针找配置的来源依次是：Web 进程命令行里的 `-c`、`-f`、`-p`，可执行文件所在前缀，固定的默认位置；再沿 `include` 展开，最多 4 层、200 个文件。**不执行目标机上的 Web 服务程序。**取自命令行和配置的路径只有是不含 `..` 的普通绝对路径时才使用，其余只计数并在说明里给出条数；配置文件存在但不可读、展开被截断时在说明里写明 | | |
| PRB-40 | **自 0.2**。`web` 的 `web_logs` 段列出配置里的日志和 Web 进程打开着的普通文件：体量、修改时间、首末行、同名前缀的轮转文件。当前文件不小于「至少 3 个未压缩轮转文件的中位数」的 10 倍时报 `web.log_outsized`；没有这样的基线时只报体量，不下增长结论。Web 进程打开着已删除的日志文件时报 `web.log_deleted_open` | | |
| PRB-41 | **自 0.2**。cron、systemd、启动脚本的可疑行带 `reason`（`tmp_path`、`download_exec`、`hidden_path`）。只命中 `hidden_path` 时级别不高于 `medium`。任何降级规则都不丢弃发现 | | |
| PRB-42 | **自 0.2**。可执行文件已删除的进程，同时满足「路径在系统目录、该路径上现在有文件、该文件的 ctime 晚于进程启动时间」的，合成一条 `proc.exe_replaced_on_disk`（`medium`，带个数），文字写明无法与程序被替换区分；采集数据里没有判断所需信息时不合成 | | |
| PRB-43 | **自 0.2**。`persistence` 的 `kernel_modules` 段给出：tainted 数值及解码（认不出的位按位号报出）、带污染标志的模块（最多 40 个）及其文件路径、签名者、版本、文件是否存在、已注册的探测点和函数钩子条数。树外或未签名模块为 `medium`，在本内核模块目录里找不到文件的为 `high`。任何一项没能检查时在说明里写明「未做」，不呈现为无异常。irkit 不判断模块是否合法 | | |
| PRB-44 | **自 0.2**。探针不挂载文件系统，不访问会触发自动挂载的路径；调试、跟踪类文件只在 `/proc/mounts` 里已有对应挂载时读取。跑探针前后挂载表不变 | | |
| PRB-45 | **自 0.2**。`connections` 段在目标机上按「状态、对端地址、对端端口、进程名」聚合计数，证据里没有逐条连接。给出套接字总数、组数、解析不了的行数；组数超过 300 时保留计数最高的 200 组和最低的 100 组，结果里给出没列出的组数和套接字数 | | |
| PRB-46 | **自 0.2**。`recent_files` 段里，同一目录下近期改动的文件超过 20 个时该目录合成一行（目录、个数）；`/etc` 和名字以 `bin` 结尾的目录不合并 | | |
| PRB-47 | **自 0.2**。`triage` 的 `sys_context` 段只读内存、套接字、文件句柄、负载的少量数值，输出不超过 30 行，只产出一条 `info` 发现，不作判断 | | |
