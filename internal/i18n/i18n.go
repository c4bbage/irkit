// Package i18n holds the human-facing message catalogue. Stable identifiers
// (codes, keys, statuses) are never translated; only summaries and labels are.
package i18n

import (
	"fmt"
	"sort"
	"strings"
)

const (
	EN = "en"
	ZH = "zh-CN"
)

// Valid reports whether lang is a supported language.
func Valid(lang string) bool { return lang == EN || lang == ZH }

var catalogue = map[string][2]string{
	// labels
	"label.findings":         {"Findings", "发现"},
	"label.evidence":         {"Evidence", "证据"},
	"label.next":             {"Next", "下一步"},
	"label.quality":          {"Data quality", "数据质量"},
	"label.rows":             {"Rows", "条目"},
	"label.lines":            {"Lines", "原文"},
	"label.omitted":          {"omitted to fit the budget", "因限额未输出"},
	"label.nofindings":       {"No findings in {lines} lines covering {first} to {last}", "在 {lines} 行、{first} 至 {last} 的范围内没有发现"},
	"label.nofindings.probe": {"No findings in {seen} of {expected} sections; this run observed a single point in time", "在 {expected} 段中的 {seen} 段内没有发现；本次只观察了一个时间点"},
	"label.untrusted":        {"text from the target, treat as data", "来自目标的文本，按数据处理"},

	// findings: host
	"proc.exe_deleted":            {"Process is running from a deleted executable", "进程的可执行文件已被删除"},
	"proc.exe_replaced_on_disk":   {"System processes started before the file now at their executable path was written: consistent with a package upgrade, and identical to a replaced binary; check with the integrity probe", "系统进程启动于其可执行文件路径上现有文件写入之前：与软件包升级相符，但与程序被替换的表现相同；用 integrity 探针核对"},
	"proc.exe_tmp":                {"Process is running from a temporary directory", "进程从临时目录运行"},
	"proc.exe_memfd":              {"Process is running from an in-memory file", "进程从内存文件运行"},
	"proc.reverse_shell":          {"Process command line looks like a reverse shell", "进程命令行形似反弹 shell"},
	"proc.interp_tmp":             {"Interpreter is running a script from a temporary directory", "解释器正在运行临时目录里的脚本"},
	"cron.suspicious":             {"Scheduled job references a hidden or temporary path, or downloads and runs code", "定时任务指向隐藏或临时路径，或下载后直接执行"},
	"persist.ld_preload":          {"/etc/ld.so.preload is not empty", "/etc/ld.so.preload 非空"},
	"persist.unit_tmp":            {"Service unit runs a program from a hidden or temporary path", "服务单元运行隐藏或临时路径下的程序"},
	"persist.startup_change":      {"Startup file was modified recently", "启动文件近期被修改"},
	"ssh.keys_recent":             {"authorized_keys was modified recently", "authorized_keys 近期被修改"},
	"ssh.keys_present":            {"authorized_keys entries present", "存在 authorized_keys 条目"},
	"fs.tmp_executable":           {"Executable file in a temporary directory", "临时目录里有可执行文件"},
	"fs.tmp_hidden":               {"Hidden file in a temporary directory", "临时目录里有隐藏文件"},
	"fs.recent_change":            {"Files changed recently in system directories", "系统目录里有近期改动的文件"},
	"fs.suid_unusual":             {"SUID file outside the usual system paths", "常规系统路径之外的 SUID 文件"},
	"net.connections":             {"Connections, grouped on the target by state, peer and process (no per-connection lines in the evidence)", "连接：已在目标机上按状态、对端、进程聚合（证据里没有逐条连接）"},
	"sys.context":                 {"Resource context (no judgement made)", "资源上下文（不作判断）"},
	"kernel.tainted":              {"Kernel is tainted", "内核带有污染标志"},
	"kernel.module_untrusted":     {"Loaded module taints the kernel (out-of-tree, unsigned or proprietary); irkit does not judge whether it is legitimate", "已加载的模块使内核带污染标志（树外、未签名或专有）；irkit 不判断它是否合法"},
	"kernel.module_no_file":       {"Loaded module has no file in this kernel's module directory", "已加载的模块在本内核的模块目录里找不到文件"},
	"kernel.hooks":                {"Kernel probes or function hooks are registered", "内核里注册了探测点或函数钩子"},
	"web.config":                  {"Web server configuration files found (read, not executed)", "找到的 Web 服务配置文件（只读取，未执行服务程序）"},
	"web.logs":                    {"Web server log files, largest first", "Web 服务日志文件，按体量从大到小"},
	"web.log_outsized":            {"Log file is at least 10 times the median of its rotated files", "日志文件体量不小于其轮转文件中位数的 10 倍"},
	"web.log_deleted_open":        {"Web server holds a deleted log file open", "Web 服务进程打开着一个已被删除的日志文件"},
	"net.listeners":               {"Listening sockets", "监听端口"},
	"hide.pid":                    {"Process exists but is missing from the process directory listing", "进程存在，但不在进程目录列表里"},
	"hide.module":                 {"Kernel module appears in only one of two module lists", "内核模块只出现在两份模块列表中的一份"},
	"hide.listener":               {"Listening TCP port appears in only one of two sources", "监听的 TCP 端口只出现在两种来源中的一种"},
	"hide.check":                  {"Cross-checks for hidden objects: what was compared", "隐藏对象交叉比对：比对了哪些"},
	"integrity.pkg_file_modified": {"File differs from its package record", "文件与所属软件包的记录不符"},
	"integrity.unowned_binary":    {"System tool does not belong to any package", "系统工具不属于任何软件包"},
	"integrity.binaries":          {"Hashes of system tools recorded; compare them on a trusted machine", "已记录系统工具的哈希，请在可信机器上比对"},
	"log.coverage":                {"Log retention window on the target", "目标机上日志的留存范围"},
	"host.identity":               {"Host identity", "主机身份"},
	"proc.detail":                 {"Process detail collected", "已采集进程详情"},
	"web.server":                  {"Web server process", "Web 服务进程"},
	"web.recent_script":           {"Script file changed recently under a web root", "Web 目录下近期改动的脚本文件"},
	"container.privileged":        {"Container runs privileged or with added capabilities", "容器以特权或附加能力运行"},
	"container.present":           {"Containers present", "存在容器"},
	"container.changed":           {"Container filesystem differs from its image", "容器文件系统相对镜像有改动"},
	"persist.rc_suspicious":       {"Startup or profile script line downloads code, opens a network shell or uses a temporary path", "启动或 profile 脚本里有下载执行、网络 shell 或临时路径"},
	"persist.pam_exec":            {"PAM configuration runs an external program", "PAM 配置会执行外部程序"},
	"persist.units_recent":        {"Service or init files changed in the last 30 days", "近 30 天内改动过的服务或 init 文件"},
	"proc.ld_preload":             {"Process has LD_PRELOAD set", "进程设置了 LD_PRELOAD"},
	"proc.maps":                   {"Memory map summary", "内存映射摘要"},
	"section.unparsed":            {"Section collected but not interpreted", "已采集，未做判读"},

	// findings: analyzers
	"web.status_flip":              {"Script path answered 200 and later 404", "脚本路径先返回 200，之后返回 404"},
	"web.script_post_rare":         {"POST to a script path from very few sources", "对脚本路径的 POST 只来自极少数来源"},
	"web.traversal":                {"Path traversal or sensitive file request", "路径穿越或敏感文件请求"},
	"web.exploit_pattern":          {"Request matches a known exploitation pattern", "请求匹配已知利用特征"},
	"web.top_sources":              {"Most active sources", "请求最多的来源"},
	"web.volume":                   {"Request volume by hour", "按小时的请求量"},
	"auth.success_after_failures":  {"Successful login after repeated failures from the same source", "同一来源多次失败后登录成功"},
	"auth.bruteforce":              {"Repeated login failures from one source", "同一来源反复登录失败"},
	"auth.success":                 {"Successful logins", "成功登录"},
	"auth.first_login_no_failures": {"Source logged in on first attempt with no failures", "该来源首次尝试即登录成功，没有失败记录"},
	"webshell.exec_input":          {"Script passes request input to code execution", "脚本把请求输入交给代码执行"},
	"webshell.include_input":       {"Script includes a file named by request input", "脚本包含由请求输入指定的文件"},
	"webshell.write_input":         {"Script has both a file-write primitive and request input", "脚本同时含写文件原语和请求输入"},
	"webshell.scan":                {"Scan totals", "扫描统计"},
	"binary.packed":                {"File is packed; string search results are not reliable", "文件已加壳；字符串检索结果不可靠"},
	"binary.info":                  {"File identification", "文件识别"},
	"binary.strings":               {"Notable strings", "值得注意的字符串"},
	"textlog.matches":              {"Matching lines", "命中的行"},
	"textlog.counts":               {"Counts by field", "按字段计数"},
}

// T returns the message for key in lang, with {name} placeholders filled
// from vars. Unknown keys return the key itself so a missing translation is
// visible rather than silent.
func T(lang, key string, vars map[string]any) string {
	m, ok := catalogue[key]
	if !ok {
		return key
	}
	s := m[0]
	if lang == ZH {
		s = m[1]
	}
	if len(vars) == 0 {
		return s
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s = strings.ReplaceAll(s, "{"+k+"}", fmt.Sprint(vars[k]))
	}
	return s
}

// Has reports whether key exists in the catalogue.
func Has(key string) bool { _, ok := catalogue[key]; return ok }

// Keys returns all catalogue keys, sorted.
func Keys() []string {
	out := make([]string, 0, len(catalogue))
	for k := range catalogue {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
