# 验收记录（四栏证据）

实现于 2026-12-09，版本 0.2.0-dev。未提交。

## 1. 已跑检查
- `make accept`：通过（9 个包的单元测试、三个容器镜像、ssh 测试、契约编号检查 135/135）。
- 新测试：`TestCLI10_CaseInitNeverSilentlyRepoints`、`TestCLI10_ConcurrentInitOnlyOneSelects`、`TestCLI02_CaseByNameAfterCustomRoot`、`TestCLI02_ResolveByNameLooksNextToPointer`、`TestCLI10_SetPointerDoesNotReplaceUnlessAsked`。

## 2. 哪个测试在没有改动时会失败
植入缺陷逐个验证，全部被测试抓到：
- `case init` 悄悄改指针；
- `--no-select` 仍然改指针；
- 并发时后写的覆盖先写的；
- `--case <名字>` 不看指针所在的根目录（就是反馈里的那个缺陷）；
- 显式 `--root` 时仍去别处找；
- 结果里不带 `case_source`。

## 3. 真实使用验证
- 没有。两个真实并行会话的场景没有复现过，只有 8 个并发进程的测试。

## 4. 没试过什么
- Windows 上指针文件的改名替换。
- 指针文件内容被别的程序写坏的各种情形，只测了「指向别的案件」。
- **与规格不同**：规格写「`next` 里给出设置 `IRKIT_CASE` 的命令」。`next` 只允许 irkit 命令（SAF-04），所以改为：说明里给出 `export IRKIT_CASE=<案件目录>`，`next` 里给出带 `--case <案件目录>` 的命令。
- 并发时输的一方：案件已建但没选中，返回退出码 2 并说明；规格里没写这个中间状态。
