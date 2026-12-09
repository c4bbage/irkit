.PHONY: accept test build

# 统一验收入口（docs/releases/0.1.md 的 A1–A13）。
# 真实逻辑在 scripts/project-test.sh（受保护路径），不要放进 tests/。
accept:
	@bash scripts/project-test.sh accept

# 只跑测试（驱动器用它做「新测试在旧代码上必须失败」的回退检查）。
test:
	@bash scripts/project-test.sh test

build:
	@CGO_ENABLED=0 go build -trimpath -o dist/irkit ./cmd/irkit && echo dist/irkit

include scripts/autodev.mk
