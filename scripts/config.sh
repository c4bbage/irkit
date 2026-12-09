# config.sh — 项目级配置（seed：升级框架时不会被覆盖）。未设置的项用 lib.sh 默认值。
MAIN_BRANCH='main'

# 验收入口：必须能在干净 checkout 里返回 0/非 0。
ACCEPT_CMD='make accept'
# 只跑测试（用于「新测试在旧代码上必须失败」的回退检查）。
TEST_CMD='make test'

# 自动合并总开关（L3）。默认 off；除此之外还要求任务的 risk: low 由人设置。
AUTO_MERGE='off'
MAX_AUTO_LINES=200
# 每日自动合并上限（仅计 L3 自动合并；人工 approve 不受限）。到顶后 L3 停止开新任务、已就绪的留在 review。
MAX_MERGES_PER_DAY=5

# 每日花费预算（美元，0=不限）。成本未知的调用按 COST_NA_ASSUMED（默认 0.5）计入。
MAX_COST_PER_DAY=0

# 按技术栈补充实现者可用的命令，例如 Go：
# IMPL_TOOLS='Read,Grep,Glob,Edit,Write,Bash(git add:*),Bash(git commit:*),Bash(git status:*),Bash(git diff:*),Bash(git log:*),Bash(git show:*),Bash(make test:*),Bash(make accept:*),Bash(go test:*),Bash(go vet:*),Bash(gofmt:*)'
