# 技术方案与架构设计

只写增量。通用架构见 `docs/design.md`。

## 1. 架构总览
- 动的模块：
  - `probes/linux/parts/kernel_modules.sh`：改写。
  - `internal/guard/lint.go`：`modinfo` 的策略（需批准）。
  - `internal/summarize`：`kernelModules` 处理函数；`internal/i18n`：新代码。
  - `scripts/container-test.sh`：前后比对加上 `/proc/mounts`。
- 数据来源和顺序（都只读）：

```
/proc/sys/kernel/tainted ──► 数值
/proc/modules            ──► 模块名、大小、引用、括号里的污染标志
/sys/module/<名>/taint   ──► 每个模块的标志（比 /proc/modules 更可靠地存在）
/sys/module/<名>/srcversion、version
modinfo -F filename|signer|sig_key|vermagic|version <名>   （仅带标志的模块，上限 40 个）
/proc/mounts ──► debugfs、tracefs 是否已挂载，挂在哪
   已挂载才读：<debugfs>/kprobes/list
              <tracefs>/enabled_functions
              <tracefs>/current_tracer
```

## 2. 接口与数据契约
- 探针输出的行类型（制表符分隔）：
  - `TAINT <数值>`；
  - `M <名> <污染标志或 -> <srcversion 或 ->`；
  - `MI <名> <字段> <值>`；`MF <名> <文件是否存在：yes|no|unknown>`；
  - `KP <条数>`，其后最多 50 行原文；`FT <条数>`，其后最多 50 行原文；`TRACER <值>`；
  - `SKIP <项> <原因>`。
- 新的发现代码：

| 代码 | 级别（待定） | 条件 |
|---|---|---|
| `kernel.tainted` | info | 数值非零；字段为解码后的标志名列表 |
| `kernel.module_untrusted` | medium | 模块带树外或未签名标志 |
| `kernel.module_no_file` | high | 模块已加载，但 `modinfo` 报找不到文件或文件不存在 |
| `kernel.hooks` | info | 探测点或函数钩子条数大于零；文本为前几项 |

- 模块名、签名者、路径、钩子原文都是目标机数据，只进 `untrusted_text`。
- 模块名传给 `modinfo` 前校验 `^[A-Za-z0-9_-]+$`，并放在 `--` 之后。

## 3. 错误处理与容错
- `modinfo` 不存在或失败：`SKIP modinfo …`，发现仍按 `/sys/module` 的标志产出，但不带签名者；结果 `partial`。
- 文件系统未挂载、无权限：`SKIP kprobes not-mounted` 等，结果 `partial`（SAF-21）。
- 容器里 `/sys/module` 反映的是宿主机内核：结果说明里写明「在容器内执行时看到的是宿主机的模块」。是否能可靠判断自己在容器里，实现时确认；不能就总是写这句。
- 上限：模块 300 个，`modinfo` 40 个，钩子各 50 行。

## 4. 实现风险
- tainted 各位的含义随内核版本增加。解码表按上游文档写，测试只断言老内核就有的那几位；3.10 这类老内核上位的含义与新内核是否一致，实现时核对，核对不了的进「未验证」。
- 反馈里的两台真实主机都是 3.10 内核；容器测试用的是本机虚拟机的新内核，覆盖不到。需要一台指定的老内核测试机，否则这一项只能标「未在老内核上验证」。
