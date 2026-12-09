# autodev.mk — 自动化开发闭环入口。在项目 Makefile 末尾 `include scripts/autodev.mk`。
.PHONY: next drain tasks new bundle ledger approve reject decide review freeze cost

cost:            ## 今日与历史花费（来自 .autodev/cost.csv）
	./scripts/report.sh cost

freeze:          ## v1 冻结清单的机械部分；通过后再开 L2
	./scripts/freeze-check.sh

next:            ## L1：跑队首一个任务（不合并）
	./scripts/run.sh

drain:           ## L2：最多清 N 个（默认 3），给 cron/launchd 用
	./scripts/run.sh --drain $(or $(N),3)

tasks:           ## 看队列
	./scripts/human.sh tasks

new:             ## make new TITLE="..." [SOURCE="Discord #123"]
	./scripts/human.sh new "$(TITLE)" "$(SOURCE)"

bundle:          ## 创建需求规格包（含方案/澄清/模型/任务/验收）：make bundle TITLE="..." [SOURCE="..."]
	./scripts/human.sh bundle "$(TITLE)" "$(SOURCE)"

ledger:          ## 编译生成需求进度台账 HTML：make ledger
	./scripts/ledger.sh

approve:         ## 人工批准并合并：make approve ID=0001
	./scripts/merge.sh $(ID)

reject:          ## 打回重做：make reject ID=0001 MSG="..."
	./scripts/human.sh reject $(ID) "$(MSG)"

decide:          ## 回答 needs-human：make decide ID=0001 MSG="..."
	./scripts/human.sh decide $(ID) "$(MSG)"

review:          ## 复盘，产出 review/<日期> 分支
	./scripts/review.sh
