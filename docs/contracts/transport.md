# 契约：传输

状态：草案（自 0.1）

传输只有两个动作：在目标上执行脚本、从目标拉文件。

## 通用

| 编号 | 承诺 |
|---|---|
| TRN-01 | 远端标准输出直接写入证据文件，不进 irkit 的标准输出 |
| TRN-02 | 远端和插件的标准错误写入证据目录的 `stderr.txt`，不透传 |
| TRN-03 | 超过时间或字节上限即断开，结果为 `partial` |
| TRN-04 | 同一案件里同一目标同一时间只允许一个调用；第二个调用以 `refused` 结束 |
| TRN-05 | irkit 不读取、不保存、不打印任何凭据，也不向插件传凭据 |

## 内置

| 编号 | 承诺 |
|---|---|
| TRN-10 | `local`：在本机执行，用于测试和对本机取证 |
| TRN-11 | `ssh`：调用系统的 `ssh`、`sftp`，带 `BatchMode=yes`，沿用使用者自己的 ssh 配置；目标放在 `--` 之后传入。ssh 以 255 退出且报认证失败时结果为 `do_not_retry`，其他 255 为 `transport_error` |
| TRN-12 | `local` 和 `ssh` 不在目标机上落任何文件 |

## 插件

可执行文件名 `irkit-transport-<名字>`，在 `PATH` 或 `~/.irkit/plugins/` 下查找。设置了环境变量 `IRKIT_PLUGIN_DIR` 时只在该目录查找。

| 编号 | 调用 | 行为 |
|---|---|---|
| TRN-20 | `… capabilities` | 标准输出一个 JSON：`{"protocol": 1, "exec": true, "pull": true, "max_script_bytes": n, "lands_file_on_target": false}` |
| TRN-21 | `… exec --target <目标> --timeout <秒> --max-bytes <n>` | 从标准输入读脚本并在目标上执行；远端标准输出原样写到自己的标准输出 |
| TRN-22 | `… pull --target <目标> --remote <路径> --local <路径>` | 把远端文件写到本地路径 |

| 编号 | 承诺 |
|---|---|
| TRN-30 | 插件退出码：`0` 成功；`3` 连接或执行失败；`6` 锁定或认证失败，irkit 透传为 `do_not_retry`；其他按 `3` 处理 |
| TRN-31 | 脚本超过插件的 `max_script_bytes` 时，irkit 不拆分、不压缩，以 `refused` 结束并给出字节数 |
| TRN-32 | 插件声明 `lands_file_on_target: true` 时，`meta.json` 和 `data_quality.notes` 写明本次执行在目标机落过临时文件 |
| TRN-33 | 插件是使用者自己安装的程序，irkit 不对它做只读检查；文档里要写明这一点 |
