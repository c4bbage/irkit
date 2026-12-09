# 契约：案件与证据

状态：草案（自 0.1）

## 目录

```
<案件根>/<案件号>/
  case.db
  artifacts/<目标>/<运行号>/  raw.out  stderr.txt  script.sh  meta.json
  pulled/<目标>/<运行号>/<文件名>
  MANIFEST.sha256
```

| 编号 | 承诺 |
|---|---|
| EVD-01 | 目录权限 700，文件 600。已存在且权限更宽时拒绝写入（`refused`）并提示 |
| EVD-02 | 证据文件按原始字节保存，不转码、不打码、不截行 |
| EVD-03 | 已登记的证据文件不覆盖、不删除；运行号冲突即失败 |
| EVD-04 | `MANIFEST.sha256` 只追加，每行 `<sha256>  <相对路径>` |
| EVD-05 | 每次运行写 `meta.json`：命令、目标、传输、探针名和版本、脚本的 SHA-256、起止时间（UTC）、退出码、字节数、是否截断、传输是否在目标机落过文件 |
| EVD-06 | 实际执行的脚本原文存为 `script.sh` |

## 引用

| 编号 | 承诺 |
|---|---|
| EVD-10 | 证据引用的格式是 `e:<运行号>/<文件名>`，在一个案件内唯一 |
| EVD-11 | `irkit show` 只接受本案件内的证据引用，不接受任意文件路径 |
| EVD-12 | `irkit show --grep` 按固定字符串匹配，不解释正则 |
| EVD-13 | `irkit analyze` 的输入文件在案件目录之外时不复制，只登记路径和 SHA-256；`irkit show` 读取前重新核对哈希，不一致即以 `refused` 结束 |
| EVD-14 | 拉回的文件按规范化后的名字保存（只含 `[A-Za-z0-9._-]`）；原始远端路径记在 `meta.json` 的 `untrusted_original_name`，不进入证据引用和 `next` |
| EVD-15 | 采集包是 gzip 压缩的 tar，条目只能是 `manifest.json` 和 `<探针名>/raw.out`、`stderr.txt`、`script.sh`。导入前整包校验：给了 `--sha256` 而不符、条目名不在此列、不是普通文件、探针名本机不认识、条目重复、单条超过 64 MiB、总量超过 256 MiB、条目超过 64 个、输出与清单里的哈希不符、清单字段不合规，一律拒绝，案件里不留任何记录。没给 `--sha256` 时照常导入并在说明里写明没有核对 |

## 库

| 编号 | 承诺 |
|---|---|
| EVD-20 | `case.db` 是 SQLite，含 `runs`、`evidence`、`findings`、`hosts`、`iocs` |
| EVD-21 | 库里的时间一律 UTC；`--tz` 不改变存入的值 |
| EVD-22 | 库里的运行和证据索引可以由 `meta.json` 重建（`irkit case reindex`）：库损坏不丢证据。发现是派生数据，不重建 |
