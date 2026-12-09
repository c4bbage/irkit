# 技术方案与架构设计

只写增量。通用架构见 `docs/design.md`。

## 1. 架构总览
- 动的模块：
  - `internal/summarize`：`suspicious` 改为返回命中理由；`lRows`、`units` 按理由定级；`exeFinding`、`procAnomalies` 增加升级残留的合成。
  - `probes/linux/parts/proc_anomalies.sh`：对每个已删除可执行文件的进程，多输出进程启动时间和原路径上文件的状态。
  - `probes/linux/parts/processes.sh`：命令行截断长度 300 → 2048。
  - `internal/cli/collect.go` 的 `importBundle`：各探针的发现汇总后、渲染前做合并。
  - `internal/envelope`：发现增加 `seen_in` 字段；计数在合并之后。
  - `internal/i18n`：新代码 `proc.exe_replaced_on_disk` 的文字。
- 数据流：

```
各探针输出 ─► summarize（每个探针各自）─► 发现列表
                                             │
import：  拼接 ─► 合并（ENV-22）─► 排除采集器自身（SAF-25，已有）─► 计数 ─► 渲染
```

## 2. 接口与数据契约
- **合并键**：`code` + 清洗后的 `untrusted_text` 全文 + 结构化字段里的 `pid`（有的话）。三者都相同才合并。
- **合并结果**：级别取较高者；`evidence` 为各条证据引用的并集，顺序按探针在采集包清单里的顺序；新增 `seen_in: ["triage","persistence"]`。
- **`reason` 字段**（PRB-41）：`tmp_path`、`download_exec`、`hidden_path`，可多值。定级：含前两者之一为该规则原来的级别；只有 `hidden_path` 时不高于 `medium`。
- **升级残留**（PRB-42）：
  - 探针新行 `X <进程号> <进程启动时间> <原路径文件 ctime 或 -> <原路径>`；进程启动时间取 `/proc/<进程号>` 目录的时间戳，原路径取去掉 ` (deleted)` 后缀的链接目标，传给 `stat` 时写成以字面 `/` 开头的形式（PRB-23）。
  - 三个条件：原路径在系统目录（沿用 `sysExeRe`）、原路径文件存在、其 ctime 晚于进程启动时间。
  - 全部满足的进程合成一条 `proc.exe_replaced_on_disk`，`low`，字段 `count`，文本为前若干个进程名。
  - 没有 `X` 行的旧采集包：按现在的规则逐条报，不猜。
- 结果信封的 JSON Schema 随 `seen_in`、`reason` 更新（`irkit schema`）。

## 3. 错误处理与容错
- 合并只发生在 `import` 这一份输出内。已入库的各次运行、它们的 `meta.json` 和证据文件不变，重复导入（CLI-23）的结果与首次一致。
- 合并在排除采集器之前还是之后：之前。这样被排除的条数（SAF-25 要求写明）是合并后的条数，和使用者看到的口径一致；实现时确认这不改变现有测试对条数的断言，若改变，在验收记录里写明。
- 预算不够时的截断仍在计数之后（ENV-03 的现有行为）。
- `/proc/<进程号>` 目录时间戳作为启动时间的可靠性没有实测过（容器里、进程改名后）；实现时在三个镜像里对照 `ps -o lstart` 验证，不可靠则改读 `/proc/<进程号>/stat` 的第 22 字段配合开机时间。

## 4. 实现风险
- 级别调整会改变现有容器测试里预置项的级别。预置的恶意项都带临时目录或「下载后执行」，按新规则仍是 `high`；实现前先逐项核对。
- 命令行放长后，`processes` 段可能撞到该段的输出上限，使更多主机得到 `partial`。实现时用进程多的容器量一次。
