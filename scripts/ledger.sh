#!/usr/bin/env bash
# ledger.sh — 自动扫描 docs/specs/*/task.md 及 tasks/，编译生成需求进度台账 HTML
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

OUT_DIR="$ROOT/docs/阶段成功报告"
mkdir -p "$OUT_DIR"
OUT_FILE="$OUT_DIR/需求进度台账-$(date +%Y-%m-%d).html"

python3 - "$ROOT" "$OUT_FILE" <<'PY'
import os, sys, glob, re, time

root, out_file = sys.argv[1:3]
specs_dir = os.path.join(root, "docs", "specs")
tasks_dir = os.path.join(root, "tasks")

def parse_task(path):
    real_path = os.path.realpath(path)
    bundle_dir = None
    if "docs/specs/" in real_path:
        bundle_dir = os.path.dirname(real_path)
    elif "docs/specs/" in path:
        bundle_dir = os.path.dirname(path)

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    meta = {}
    m = re.match(r"^---\n(.*?)\n---", content, re.DOTALL)
    if m:
        for line in m.group(1).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()

    target_match = re.search(r"##\s*目标\s*\n(.*?)(?=\n##|\Z)", content, re.DOTALL)
    target = target_match.group(1).strip() if target_match else meta.get("title", "")

    rel_bundle = os.path.relpath(bundle_dir, root) if bundle_dir else ""
    rel_task = os.path.relpath(path, root)

    return {
        "id": meta.get("id", "0000"),
        "title": meta.get("title", os.path.basename(path)),
        "status": meta.get("status", "todo"),
        "risk": meta.get("risk", "high"),
        "source": meta.get("source", ""),
        "bundle": rel_bundle,
        "task_path": rel_task,
        "target": target
    }

seen_ids = set()
tasks = []

# 优先从 docs/specs/*/task.md 扫描规格包
if os.path.exists(specs_dir):
    for b in sorted(glob.glob(os.path.join(specs_dir, "*", "task.md"))):
        t = parse_task(b)
        if t and t["id"] not in seen_ids:
            seen_ids.add(t["id"])
            tasks.append(t)

# 兼容扫描 tasks/*.md
if os.path.exists(tasks_dir):
    for p in sorted(glob.glob(os.path.join(tasks_dir, "[0-9]*.md"))):
        t = parse_task(p)
        if t and t["id"] not in seen_ids:
            seen_ids.add(t["id"])
            tasks.append(t)

tasks.sort(key=lambda x: x["id"])

total = len(tasks)
done_count = sum(1 for t in tasks if t["status"] == "done")
doing_count = sum(1 for t in tasks if t["status"] in ("doing", "review"))
todo_count = sum(1 for t in tasks if t["status"] in ("todo", "needs-human", "排期中", "进行中"))

status_map = {
    "done": ("已完成", "c-done"),
    "review": ("待审查", "c-part"),
    "doing": ("进行中", "c-part"),
    "todo": ("待开始", "c-todo"),
    "needs-human": ("待裁决", "c-todo"),
}

html_rows = []
for t in tasks:
    status_label, status_cls = status_map.get(t["status"], (t["status"], "c-todo"))

    title_html = t['title']
    if t["bundle"]:
        readme_path = f"../../{t['bundle']}/README.md"
        title_html = f'<a href="{readme_path}" target="_blank" style="color:#0969da; text-decoration:none; font-weight:600;">{t["title"]}</a>'

    doc_links = []
    if t["bundle"]:
        doc_links.append(f'<a href="../../{t["bundle"]}/clarification.md" target="_blank">澄清与不做</a>')
        doc_links.append(f'<a href="../../{t["bundle"]}/README.md" target="_blank">架构方案</a>')
        doc_links.append(f'<a href="../../{t["bundle"]}/model.md" target="_blank">模型设计</a>')
        doc_links.append(f'<a href="../../{t["bundle"]}/task.md" target="_blank">任务卡</a>')
        doc_links.append(f'<a href="../../{t["bundle"]}/acceptance.md" target="_blank">四栏验收</a>')
    links_html = " &nbsp;|&nbsp; ".join(doc_links) if doc_links else f"<code>{t['task_path']}</code>"

    row = f"""<tr>
  <td class="c">{t['id']}</td>
  <td><b>{title_html}</b><div style="font-size:12px;color:#555;margin-top:4px;">{t['target']}</div></td>
  <td class="c">{t['risk']}</td>
  <td class="c">{status_label}</td>
  <td style="font-size:12px;">{links_html}</td>
</tr>"""
    html_rows.append(row)

html_content = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>需求进度台账 ({time.strftime('%Y-%m-%d')})</title>
<style>
  body {{ font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; margin: 24px; color: #1a1a1a; background: #fff; }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  .note {{ font-size: 12px; color: #666; line-height: 1.7; margin: 0 0 16px; }}
  table {{ border-collapse: collapse; font-size: 13px; width: 100%; background: #fff; }}
  th, td {{ border: 1px solid #c0c0c0; padding: 7px 10px; vertical-align: top; background: #fff; }}
  th {{ background: #f2f2f2; font-weight: 600; text-align: left; white-space: nowrap; }}
  td.c {{ text-align: center; white-space: nowrap; }}
  .stats-box {{ display: flex; gap: 16px; margin-bottom: 16px; }}
  .stat-card {{ border: 1px solid #d0d0d0; padding: 10px 16px; border-radius: 4px; background: #fafafa; }}
  .stat-card b {{ font-size: 18px; color: #111; }}
</style>
</head>
<body>

<h1>需求与工程任务进度台账</h1>
<p class="note">
  生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')} ｜ 驱动机制：Ratchet 棘轮工程规范<br>
  规则：任何声明「已完成」的改动必须携带不可伪造的验收四栏证据；点击需求名称可直达底层架构方案与设计包。
</p>

<div class="stats-box">
  <div class="stat-card">总需求任务数：<b>{total}</b></div>
  <div class="stat-card">已完成 (Done)：<b style="color:#1a7f37;">{done_count}</b></div>
  <div class="stat-card">进行中 / 待审：<b style="color:#9a6700;">{doing_count}</b></div>
  <div class="stat-card">待开始 (Todo)：<b>{todo_count}</b></div>
</div>

<table border="1" cellspacing="0" cellpadding="6">
<thead>
<tr>
  <th style="width:60px;">ID</th>
  <th>需求标题与目标</th>
  <th style="width:60px;">风险</th>
  <th style="width:80px;">状态</th>
  <th>关联需求规格包（Spec Bundle 文档）</th>
</tr>
</thead>
<tbody>
{chr(10).join(html_rows)}
</tbody>
</table>

</body>
</html>
"""

with open(out_file, "w", encoding="utf-8") as f:
    f.write(html_content)

print(f"台账已生成: {out_file} (共 {total} 条任务)")
PY
