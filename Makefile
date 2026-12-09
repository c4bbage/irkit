.PHONY: accept test

# 统一验收入口。填入真实命令前故意失败：未配置的验收不允许通过，
# 自动化驱动器也会据此拒绝开工。技术栈确定后：把 ACCEPTANCE.md「项目命令」表里的命令按序接进来，并删除 exit 1。
accept:
	@echo "ACCEPTANCE 尚未配置：请在 Makefile 接入测试 / 静态检查 / 样本集命令。" >&2
	@exit 1

# 只跑测试（驱动器用它做「新测试在旧代码上必须失败」的回退检查）。
test:
	@echo "test 尚未配置" >&2
	@exit 1

include scripts/autodev.mk
