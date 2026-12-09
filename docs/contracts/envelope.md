# 契约：输出

状态：草案（自 0.1）

## 大小

| 编号 | 承诺 |
|---|---|
| ENV-01 | 任何子命令的标准输出不超过 `--budget` 字节，与输入大小无关。`--budget` 小于 1024 时以退出码 2 结束。连最小形式都放不下时，输出 `internal_error` 并提示加大 `--budget`，退出码与输出的状态一致 |
| ENV-02 | 标准错误不超过 2000 字节，只含 irkit 自己生成的诊断文字，不含证据原文、远端输出、插件输出 |
| ENV-03 | 放不下时先丢 `lines`、`rows`，再按严重度从低到高丢弃 `findings`，分别在 `omitted` 里计数；`counts.findings` 始终是真实总数；`status`、`data_quality`、`counts` 和至少一条 `evidence` 永远保留 |

## JSON 信封（`--format json`）

```json
{
  "schema": "irkit.result/0.1",
  "command": "host triage",
  "status": "ok",
  "case": "CASE-0001",
  "run_id": "20261209T031500Z-a1b2",
  "target": "192.0.2.10",
  "started_at": "2026-12-09T03:15:00Z",
  "duration_ms": 4210,
  "data_quality": {
    "complete": true, "truncated": false,
    "sections_expected": 14, "sections_seen": 14,
    "sections_skipped": [{"name": "container_list", "untrusted_text": "docker not found"}],
    "coverage": null, "notes": []
  },
  "counts": {"findings": 3, "by_severity": {"high": 1, "medium": 2, "info": 0}},
  "findings": [{
    "code": "proc.exe_deleted", "severity": "high",
    "summary": "Process is running from a deleted executable",
    "fields": {"pid": 4321, "user": "www"},
    "untrusted_text": "/tmp/.x (deleted)",
    "evidence": {"ref": "e:20261209T031500Z-a1b2/raw.out", "lines": "120-126"}
  }],
  "omitted": {"findings": 0},
  "evidence": [{"ref": "e:20261209T031500Z-a1b2/raw.out", "sha256": "…", "bytes": 48213, "lines": 1422}],
  "rows": [],
  "lines": [],
  "next": ["irkit show e:20261209T031500Z-a1b2/raw.out --lines 120-126"]
}
```

| 编号 | 承诺 |
|---|---|
| ENV-10 | 标准输出是符合 `irkit schema` 的单个 JSON 对象。列表类命令（`case runs`、`ioc list`、`probes`）的条目在 `rows`，`show` 的原文在 `lines`（每条含行号 `n` 和 `untrusted_text`） |
| ENV-11 | 键名以及 `code`、`status`、`severity` 的取值是稳定接口，不随 `--lang` 变化；只有 `summary` 随语言变化 |
| ENV-12 | `severity` 取 `high`、`medium`、`info`，表示「值得先看」，不表示失陷定性 |
| ENV-13 | 每条发现带 `evidence.ref` 和 `evidence.lines`，用 `irkit show` 能取到，内容与原文一致 |
| ENV-14 | 时间字段一律 UTC、RFC 3339；`--tz` 只影响 Markdown 里给人看的时间 |
| ENV-15 | `status` 不是 `ok` 时，`data_quality.notes` 说明缺了什么 |

## 否定结论

| 编号 | 承诺 |
|---|---|
| ENV-20 | 分析器的 `data_quality.coverage` 含 `first`、`last`、`lines`、`unparsed_lines`、`source_tz`；日志时间不带年份时另有 `assumed_year` |
| ENV-21 | 没有发现时，Markdown 第一行写明覆盖范围（行数、首尾时间），输出里不出现 `clean`、`safe`、「安全」「无入侵」这类结论性词语 |

## 合并

| 编号 | 承诺 |
|---|---|
| ENV-22 | **自 0.2**。一份结果由多次运行合成时（`import`），代码、不可信文本、进程号都相同的发现合为一条：级别取较高者，保留每一条证据引用（`evidence` 加 `more_evidence`），`seen_in` 列出来源探针；`total` 和 `by_severity` 按合并后计数。各次运行自己的记录不变 |

## Markdown（`--format md`）

| 编号 | 承诺 |
|---|---|
| ENV-30 | 与 JSON 内容等价的渲染，同样受 ENV-01 约束 |
| ENV-31 | 引自证据的文本只出现在标注为 `untrusted` 的代码块里 |
