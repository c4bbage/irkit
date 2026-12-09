# 技术方案与架构设计

通用架构见 `docs/design.md`。这里只写增量。

## 1. 动哪些模块

| 位置 | 改动 |
|---|---|
| `probes/linux/parts/hidden_check.sh` | 新段，加入 `triage` |
| `probes/linux/parts/bin_hashes.sh`、`pkg_verify.sh` | 新段，组成新探针 `integrity` |
| `probes/linux/probes.txt` | 登记 `integrity`；`triage` 加一段 |
| `internal/summarize` | 三个新段的判读规则 |
| `internal/i18n` | 新发现代码的两种语言 |
| `internal/cli` | 主机结果加固定说明；`triage` 的 `next` 里提示 `integrity` |
| `internal/guard` | 预计不改。新段写不过检查器时改写法，不放宽检查器 |

## 2. 探针输出格式

**`hidden_check`**（每行一个事实，判读在本机做）：

```
SCAN<TAB>扫描上限<TAB>pid_max
HP<TAB>pid<TAB>exe 链接                 逐个探测存在、两次目录列表里都没有、且不是线程
MP<TAB>模块名                            只在 /proc/modules
MS<TAB>模块名                            只在 /sys/module（且有 initstate，即不是内建）
SS<TAB>本地地址:端口                     来自 ss（没有则 netstat）
PN<TAB>十六进制地址:端口                 来自 /proc/net/tcp、tcp6，状态为监听
SKIPPART<TAB>名字<TAB>原因               某一组比对做不了
```

- PID 扫描上限取 `pid_max` 和 262144 中较小的。上限小于 `pid_max` 时，本机在说明里写明只覆盖了一部分。
- 线程：`/proc/<tid>` 能直接访问但不在目录列表里，属正常。读 `status` 的 `Tgid`，不等于自身的跳过。
- 竞态：扫描前后各取一次目录列表；候选 PID 最后再确认一次仍然存在。
- 端口比对在本机做：两边都解析成端口号集合再比。

**`bin_hashes`**：

```
B<TAB>名字<TAB>路径<TAB>真实路径<TAB>sha256<TAB>大小<TAB>mtime<TAB>ctime<TAB>所属包
```

名单固定：`sshd ssh scp sftp ps top ls cat find stat awk grep netstat ss lsmod login su sudo passwd bash sh crontab curl wget`，加上 PAM 的 `pam_unix.so` 和 `sshd` 实际链接的 libc（按固定候选路径找，不执行 `ldd`）。找不到的不输出。

**`pkg_verify`**：对上面出现过的包去重后逐个校验。

```
PM<TAB>rpm|dpkg|none
V<TAB>包名<TAB>校验工具的原始输出行
```

`rpm -V`、`dpkg --verify` 的输出格式相同（九位标志、可选的 `c` 标记、路径）。

## 3. 判读规则

| 代码 | 严重度 | 条件 |
|---|---|---|
| `hide.pid` | 高 | 有 `HP` 行 |
| `hide.module` | 高 | 有 `MP` 或 `MS` 行 |
| `hide.listener` | 高 | 端口只出现在一种来源 |
| `integrity.pkg_file_modified` | 高 | 校验标志含 `5`（摘要不符），不是配置文件，路径在 `bin`、`sbin`、`lib` 目录下 |
| `integrity.pkg_file_modified` | 中 | 同上但路径在别处；或文件缺失 |
| `integrity.unowned_binary` | 中 | 有包管理器，但名单里的二进制不属于任何包 |
| `integrity.binaries` | 信息 | 汇总：几个二进制、几个包、校验工具；提示哈希在证据文件里 |

- 配置文件变化只计数，不出发现。
- Debian 合并 `/usr` 后，`dpkg -S /usr/bin/ls` 会查不到（包里登记的是 `/bin/ls`）。查归属时两种路径都试，避免误报。
- 发现的摘要用「不一致」「与包记录不符」这类措辞，不写「rootkit」「已被篡改」。

## 4. 固定说明（SAF-24）

所有 `host` 子命令的结果，`data_quality.notes` 的第一条固定为（英文，和其他说明一致）：

> collected with the target's own tools; a kernel- or libc-level rootkit can hide objects from every probe. Absence of findings is not evidence of absence.

`status` 不因此改变。占用约 170 字节限额。

## 5. 错误处理

- 没有 `rpm` 也没有 `dpkg`：`pkg_verify` 报 `SKIP`，`bin_hashes` 照常输出。
- 没有 `ss` 和 `netstat`，或读不了 `/proc/net/tcp`：该组比对报 `SKIPPART`，结果里注明这组没做，不当成「一致」。
- 包校验慢：只校验名单涉及的包（通常十个以内），仍受探针超时约束；超时按现有规则得到 `partial`。
- 读文件算哈希会更新访问时间，和现有探针一样。

## 6. 实现时和上文不同的地方

- **检查器改了一处**（上文写的是「预计不改」）：`dpkg` 允许在字面的 `--` 之后带变量参数，因为 `dpkg --verify` 只能按包名校验，没有按文件校验的写法。`--` 之前的规则不变，`dpkg --purge -- "$x"` 之类仍被拒绝，有测试。`rpm` 用 `-Vf <路径>`，不需要改。
- **校验输出在目标机上先过滤一类行**：`/usr/share`、`/run`、`/var` 下的「缺失」行不输出。精简过的镜像里这类行有几百条，会把 100 行上限占满。所以 `V` 行不是校验工具的完整原始输出。
- `pkg_verify` 多输出 `PKG<TAB>包名` 行，表示这个包被校验过（没有 `V` 行即工具没报差异）。
- 归属和哈希都按**真实路径**取（`awk` 之类经符号链接指向别处的工具，否则会被误报为不属于任何包）。
- 多一个信息级发现 `hide.check`：写明三组里比对了几组、PID 覆盖范围。
- 摘要不符但路径不在 `bin`、`sbin`、`lib` 下的文件为中危；缺失的文件只在这些目录下才报（中危）。
- **`rpm` 不是严格只读**：查询时 `rpm` 会改写自己数据库目录里的锁文件和共享内存文件（在 `rockylinux:9` 上实测，包数据文件哈希不变）。没有找到让 `rpm` 只读打开的写法。处理：保留 `rpm` 这条路，结果说明里写明，PRB-22 加「已知例外」。是否改成默认不调用 `rpm`，由人裁决。
- 「几组没比对」「PID 只覆盖一部分」写在 `data_quality.notes`，紧跟信任前提说明，不放在信息级发现里（那里在限额紧张时最先被丢）。
- 容器测试多加了 `rockylinux:9`，用来覆盖 `rpm` 这条路。
