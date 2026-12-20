package main

import (
	"fmt"
	"regexp"
	"strings"
)

// humanizeSyslog 把常见的 syslog 英文报文转写成人类可读的中文短句。
// 只改 Msg，原文保留在 Raw（前端「展开」里可查看），不丢信息。
// 覆盖家用/小团队最常见的 PVE、OpenWrt/iStoreOS、systemd、SSH、DHCP 等；
// 未收录的报文保持原样。
func humanizeSyslog(e *Entry) {
	if e == nil || e.Msg == "" {
		return
	}
	// 自定义规则优先：命中即采用，不再走内置/后续规则。
	if s, ok := applyHumanRules(e.App, e.Msg, getCfg().HumanRules); ok {
		e.Msg = s
		return
	}
	app := strings.ToLower(e.App)
	s := strings.TrimSpace(e.Msg)

	// 去掉内核时间戳前缀：[4116185.736889] xxx
	if m := reKernelTs.FindStringSubmatch(s); len(m) > 0 {
		s = strings.TrimSpace(m[1])
	}

	out := ""
	switch {
	case app == "cron" || strings.HasPrefix(s, "pam_unix(cron:session)") || strings.HasPrefix(s, "(root) CMD"):
		out = humanCron(s)
	case strings.HasPrefix(s, "DHCPACK") || strings.HasPrefix(s, "DHCPREQUEST") ||
		strings.HasPrefix(s, "DHCPOFFER") || strings.HasPrefix(s, "DHCPDISCOVER") ||
		strings.HasPrefix(s, "DHCPNAK") || strings.HasPrefix(s, "DHCPRELEASE"):
		out = humanDHCP(s)
	case app == "smartd":
		out = humanSmart(s)
	case strings.Contains(s, "Link is Up") || strings.Contains(s, "Link is Down") ||
		(strings.Contains(s, "entered") && strings.Contains(s, "state") && strings.Contains(s, "port")):
		out = humanNetlink(s)
	case strings.HasPrefix(s, "Stopped ") || strings.HasPrefix(s, "Started ") ||
		strings.HasPrefix(s, "Removed slice") || strings.Contains(s, "Consumed ") && strings.Contains(s, "CPU time") ||
		strings.HasSuffix(s, "Deactivated successfully.") || s == "Reloading...":
		out = humanSystemd(s)
	case strings.Contains(s, "authentication failure") || strings.Contains(s, "successful auth") ||
		strings.Contains(s, "Failed password") || strings.Contains(s, "Invalid user") ||
		strings.Contains(s, "invalid user") || strings.Contains(s, "failed to authenticate") ||
		strings.Contains(s, "Password auth succeeded") || strings.Contains(s, "session opened for user") ||
		strings.Contains(s, "session closed for user") || strings.Contains(s, "accepted login") ||
		strings.Contains(s, "Connection closed by") || strings.Contains(s, "Child connection from"):
		out = humanAuth(s)
	case strings.HasPrefix(s, "Interface '") || strings.HasPrefix(s, "Network device '") ||
		strings.HasPrefix(s, "Reloading firewall"):
		out = humanIfFirewall(s)
	case strings.Contains(s, "DDNS provider failed") || strings.Contains(s, "Updating IP at DDNS"):
		out = humanDDNS(s)
	case strings.Contains(s, "auth key pair too old") || strings.Contains(s, "rotating"):
		out = "认证密钥老化，正在轮换"
	case strings.HasPrefix(s, "worker ") && (strings.HasSuffix(s, "finished") || strings.HasSuffix(s, "started") || s == "worker exit"):
		out = humanWorker(s)
	}
	if out != "" {
		e.Msg = out
	}
}

var reKernelTs = regexp.MustCompile(`^\[[\d.]+\]\s+(.+)$`)

func humanCron(s string) string {
	if strings.HasPrefix(s, "pam_unix(cron:session): session opened") {
		return "定时任务会话创建（root）"
	}
	if strings.HasPrefix(s, "pam_unix(cron:session): session closed") {
		return "定时任务会话结束（root）"
	}
	if m := reCronCMD.FindStringSubmatch(s); len(m) > 1 {
		cmd := strings.TrimSpace(m[1])
		return "执行定时任务：" + shortCmd(cmd)
	}
	return ""
}

var reCronCMD = regexp.MustCompile(`^\([^)]*\)\s+CMD\s+\((.*)\)$`)

// shortCmd 把常见定时任务脚本名换成中文，其余只取脚本名避免长串刷屏。
func shortCmd(cmd string) string {
	known := map[string]string{
		"/usr/local/bin/disk-idle-sleep.sh":                    "硬盘空闲休眠检查",
		"command -v debian-sa1 > /dev/null && debian-sa1 1 1":  "系统活动数据采样",
		"command -v debian-sa1 > /dev/null && debian-sa1 60 2": "系统活动数据采样",
		"cd / && run-parts --report /etc/cron.hourly":          "每小时定时任务",
		"cd / && run-parts --report /etc/cron.daily":           "每日定时任务",
	}
	if v, ok := known[cmd]; ok {
		return v
	}
	// 取路径最后一段或命令首词
	if i := strings.LastIndexByte(cmd, '/'); i >= 0 && i < len(cmd)-1 {
		return cmd[i+1:]
	}
	if i := strings.IndexByte(cmd, ' '); i > 0 {
		return cmd[:i]
	}
	return cmd
}

// DHCP 报文字段顺序因事件而异：DISCOVER 只有 MAC，ACK/REQUEST 是 MAC + IP + 可选主机名。
// 组3=MAC，组4=IP 或主机名（可选），组5=主机名（可选）。
var reDHCP = regexp.MustCompile(`^(DHCP[A-Z]+)(?:\(([^)]+)\))?\s+(\S+)(?:\s+(\S+))?(?:\s+(.+))?$`)

// isMACAddr 判断是否为 6 组十六进制的 MAC（aa:bb:cc:dd:ee:ff）。
func isMACAddr(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 {
			return false
		}
		for _, c := range p {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func humanDHCP(s string) string {
	m := reDHCP.FindStringSubmatch(s)
	if len(m) == 0 {
		return ""
	}
	kind, iface, mac := m[1], m[2], m[3]
	third, fourth := strings.TrimSpace(m[4]), strings.TrimSpace(m[5])
	// dnsmasq: DISCOVER 只有 MAC；ACK/REQUEST 为 MAC IP [hostname]。
	ip, name := "", ""
	if third != "" && !isMACAddr(third) {
		// 组4 不是 MAC → 是 IP（兼容旧格式 "IP MAC" 里 IP 在前的情况）
		ip = third
		if fourth != "" {
			name = fourth
		}
	} else if isMACAddr(third) && fourth != "" {
		if isMACAddr(fourth) {
			// 组4 还是 MAC → 旧格式 "IP MAC"，这里 fourth 当 MAC，third 才是 IP（已处理）
			mac = fourth
		} else if strings.Contains(fourth, ".") || strings.Contains(fourth, ":") {
			ip = fourth // MAC IP
		} else {
			name = fourth // MAC hostname
		}
	}
	verb := map[string]string{
		"DHCPDISCOVER": "发现设备",
		"DHCPOFFER":    "为设备保留地址",
		"DHCPREQUEST":  "设备请求地址",
		"DHCPACK":      "确认地址给",
		"DHCPNAK":      "拒绝地址给",
		"DHCPRELEASE":  "设备释放地址",
	}[kind]
	if verb == "" {
		verb = kind
	}
	net := ""
	if iface != "" {
		net = "（" + iface + "）"
	}
	// 有 IP 时显示 IP（主机名有就带上）；无 IP 时（DISCOVER）显示 MAC。
	if ip == "" {
		if name != "" {
			return fmt.Sprintf("%s %s：%s%s", verb, name, mac, net)
		}
		return fmt.Sprintf("%s %s%s", verb, mac, net)
	}
	if name != "" {
		return fmt.Sprintf("%s %s：%s%s", verb, name, ip, net)
	}
	return fmt.Sprintf("%s：%s%s", verb, ip, net)
}

func humanSmart(s string) string {
	if strings.Contains(s, "Temperature_Celsius changed from") {
		if m := reSmartTemp.FindStringSubmatch(s); len(m) > 2 {
			return fmt.Sprintf("硬盘温度变化：%s°C → %s°C", m[1], m[2])
		}
	}
	if strings.Contains(s, "STANDBY mode, suspending checks") {
		return "硬盘进入待机，暂停 SMART 检查"
	}
	if strings.Contains(s, "back in ACTIVE or IDLE mode") {
		return "硬盘恢复活动，继续 SMART 检查"
	}
	return ""
}

var reSmartTemp = regexp.MustCompile(`changed from (\d+) to (\d+)`)

func humanNetlink(s string) string {
	if strings.Contains(s, "Link is Up") {
		if m := reIface.FindStringSubmatch(s); len(m) > 1 {
			return "网口已连接：" + m[1]
		}
		return "网口已连接"
	}
	if strings.Contains(s, "Link is Down") {
		if m := reIface.FindStringSubmatch(s); len(m) > 1 {
			return "网口已断开：" + m[1]
		}
		return "网口已断开"
	}
	if m := reBridge.FindStringSubmatch(s); len(m) > 4 {
		state := map[string]string{
			"forwarding": "进入转发状态", "blocking": "进入阻塞状态", "disabled": "已禁用",
		}[m[4]]
		if state == "" {
			state = m[4]
		}
		return fmt.Sprintf("网桥 %s 端口 %s(%s) %s", m[1], m[2], m[3], state)
	}
	if strings.Contains(s, "adding VLAN 0") {
		return "网卡加入 VLAN"
	}
	return ""
}

var reIface = regexp.MustCompile(`^(\S+):\s+Link is`)
var reBridge = regexp.MustCompile(`^(\S+): port (\d+)\((\S+)\) entered (\w+) state`)

func humanSystemd(s string) string {
	if m := reSystemdStop.FindStringSubmatch(s); len(m) > 1 {
		return "已停止服务：" + m[1]
	}
	if m := reSystemdStart.FindStringSubmatch(s); len(m) > 1 {
		return "已启动服务：" + m[1]
	}
	if strings.HasPrefix(s, "Removed slice") {
		return "已移除用户会话组"
	}
	if m := reDeactivated.FindStringSubmatch(s); len(m) > 1 {
		return "服务已停止：" + m[1]
	}
	if s == "Reloading..." {
		return "服务配置重载中"
	}
	if strings.Contains(s, "Consumed ") && strings.Contains(s, "CPU time") {
		return "会话资源回收（CPU/内存统计）"
	}
	return ""
}

var reSystemdStop = regexp.MustCompile(`^Stopped\s+(.+?)(?:\s+-\s+.+)?$`)
var reSystemdStart = regexp.MustCompile(`^Started\s+(.+?)(?:\s+-\s+.+)?$`)
var reDeactivated = regexp.MustCompile(`^(\S+):\s+Deactivated successfully\.`)

func humanWorker(s string) string {
	if s == "worker exit" {
		return "Web 服务进程已退出"
	}
	if m := reWorkerNum.FindStringSubmatch(s); len(m) > 1 {
		if strings.HasSuffix(s, "started") {
			return "Web 服务进程已启动（" + m[1] + "）"
		}
		return "Web 服务进程已结束（" + m[1] + "）"
	}
	return ""
}

var reWorkerNum = regexp.MustCompile(`^worker\s+(\S+)`)

func humanAuth(s string) string {
	if strings.Contains(s, "Failed password") || strings.Contains(s, "Invalid user") ||
		strings.Contains(s, "invalid user") || strings.Contains(s, "failed to authenticate") {
		if m := reSSHFailed.FindStringSubmatch(s); len(m) > 1 {
			user := m[1]
			if strings.Contains(strings.ToLower(user), "invalid user ") {
				user = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(user), "invalid user "))
			}
			where := ""
			if len(m) > 2 && m[2] != "" {
				where = " 从 " + m[2]
			}
			return "SSH 登录失败：用户 " + user + where
		}
		return "SSH 登录失败"
	}
	if strings.Contains(s, "authentication failure") {
		if m := reAuthFail.FindStringSubmatch(s); len(m) > 2 {
			return fmt.Sprintf("登录验证失败：%s 从 %s", m[2], m[1])
		}
		return "登录验证失败"
	}
	if strings.Contains(s, "successful auth") {
		return "登录验证成功（root@pam）"
	}
	if strings.Contains(s, "Password auth succeeded") {
		if m := reDropbearAuth.FindStringSubmatch(s); len(m) > 2 {
			return fmt.Sprintf("SSH 登录成功：%s 从 %s", m[1], m[2])
		}
		return "SSH 登录成功"
	}
	if strings.Contains(s, "accepted login") {
		if m := reUhttpd.FindStringSubmatch(s); len(m) > 2 {
			return fmt.Sprintf("管理页面登录：%s 从 %s", m[1], m[2])
		}
		return "管理页面登录成功"
	}
	if strings.Contains(s, "session opened for user") {
		if m := reSessionOpen.FindStringSubmatch(s); len(m) > 1 {
			return "会话建立：" + m[1]
		}
		return "会话建立"
	}
	if strings.Contains(s, "session closed for user") {
		return "会话结束"
	}
	if strings.Contains(s, "Connection closed by") {
		if m := reConnClosed.FindStringSubmatch(s); len(m) > 1 {
			return "SSH 连接断开：" + m[1]
		}
		return "SSH 连接断开"
	}
	if strings.Contains(s, "Child connection from") {
		return "SSH 连接建立"
	}
	return ""
}

var reAuthFail = regexp.MustCompile(`rhost=(?:::ffff:)?(\S+)\s+user=(\S+)`)
var reSSHFailed = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+)(?:\s+from\s+(\S+))?`)
var reDropbearAuth = regexp.MustCompile(`Password auth succeeded for '([^']+)' from (\S+)`)
var reUhttpd = regexp.MustCompile(`accepted login on \S+ for (\S+) from (\S+)`)
var reSessionOpen = regexp.MustCompile(`session opened for user (\S+)`)
var reConnClosed = regexp.MustCompile(`Connection closed by (\S+)`)

func humanIfFirewall(s string) string {
	if m := reIfaceUp.FindStringSubmatch(s); len(m) > 1 {
		return "网络接口已连接：" + m[1]
	}
	if m := reDevUp.FindStringSubmatch(s); len(m) > 1 {
		return "网络设备已连接：" + m[1]
	}
	if m := reDevDown.FindStringSubmatch(s); len(m) > 1 {
		return "网络设备已断开：" + m[1]
	}
	if m := reFwReload.FindStringSubmatch(s); len(m) > 1 {
		return "防火墙已重载（" + m[1] + " 网络变化）"
	}
	return ""
}

var reIfaceUp = regexp.MustCompile(`^Interface '([^']+)' is now up$`)
var reDevUp = regexp.MustCompile(`^Network device '([^']+)' link is up$`)
var reDevDown = regexp.MustCompile(`^Network device '([^']+)' link is down$`)
var reFwReload = regexp.MustCompile(`^Reloading firewall due to ifup of (\S+)`)

func humanDDNS(s string) string {
	if strings.Contains(s, "failed") {
		if m := reDDNS.FindStringSubmatch(s); len(m) > 1 {
			return fmt.Sprintf("动态域名更新失败：%s（重试）", m[1])
		}
		return "动态域名更新失败"
	}
	return ""
}

var reDDNS = regexp.MustCompile(`^(\S+):\s+Updating IP at DDNS provider failed`)

// ---- 自定义语义转写规则 ----

// 简单模式支持的占位符 → 正则片段（用于从日志里提取变量）。
var containsVars = map[string]string{
	"<MAC>": `((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})`,
	"<IP>":  `(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`,
	"<数字>":  `(\d+)`,
	"<整数>":  `(\d+)`,
	"<用户>":  `([\w.\-]+)`,
	"<词>":   `(\S+)`,
	"<任意>":  `(.+?)`,
}

// varPlaceholderRE 匹配包含词里的占位符。
var varPlaceholderRE = regexp.MustCompile(`<[^<>]+>`)

// applyContainsWithVars 简单模式匹配：
//   - 含占位符：把占位符转成捕获组做正则匹配，提取到的值替换 Replace 里的同名占位符；
//   - 无占位符：退化为「空格分词、全部包含」的字面匹配，Replace 原样输出。
func applyContainsWithVars(pattern, replace, msg string) (string, bool) {
	if !varPlaceholderRE.MatchString(pattern) {
		// 无占位符：原来的字面「全部包含」。
		all := true
		for _, t := range splitTerms(pattern) {
			if !strings.Contains(strings.ToLower(msg), strings.ToLower(t)) {
				all = false
				break
			}
		}
		if all {
			return replace, true
		}
		return "", false
	}
	// 有占位符：构造正则，记录每个占位符对应的捕获组序号。
	var b strings.Builder
	b.WriteString("(?is)") // 忽略大小写 + . 匹配换行
	names := []string{}
	last := 0
	for _, loc := range varPlaceholderRE.FindAllStringIndex(pattern, -1) {
		b.WriteString(regexp.QuoteMeta(pattern[last:loc[0]]))
		ph := pattern[loc[0]:loc[1]]
		frag, ok := containsVars[ph]
		if !ok {
			// 未知占位符当字面文本处理
			b.WriteString(regexp.QuoteMeta(ph))
		} else {
			b.WriteString(frag)
			names = append(names, ph)
		}
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(pattern[last:]))
	re, err := regexp.Compile(b.String())
	if err != nil {
		return "", false
	}
	m := re.FindStringSubmatch(msg)
	if m == nil {
		return "", false
	}
	out := replace
	for i, name := range names {
		if i+1 < len(m) {
			out = strings.ReplaceAll(out, name, m[i+1])
		}
	}
	return out, true
}

// applyHumanRules 依次尝试启用的自定义规则，命中第一条即返回替换结果。
// 简单模式（contains）：空格分词全部命中；支持 <MAC>/<IP>/<数字>/<用户> 等占位符提取变量；
// 正则模式（regex）：Pattern 是正则，Replace 支持 $1/$2 捕获组。
func applyHumanRules(app, msg string, rules []HumanRule) (string, bool) {
	for _, r := range rules {
		if !r.Enabled || r.Pattern == "" {
			continue
		}
		if r.App != "" && !strings.EqualFold(strings.TrimSpace(r.App), app) {
			continue
		}
		if r.Mode != "regex" {
			// 简单模式：支持占位符变量；无占位符时退化为纯字面「全部包含」。
			if out, ok := applyContainsWithVars(r.Pattern, r.Replace, msg); ok {
				return out, true
			}
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue
		}
		if !re.MatchString(msg) {
			continue
		}
		out := re.ReplaceAllString(msg, r.Replace)
		if out == "" {
			out = r.Replace
		}
		return out, true
	}
	return "", false
}

// HumanizeEntry 供「语义转写对照表」对话框实时测试：对一条 (app, msg) 返回转写结果与来源。
func HumanizeEntry(app, msg string, useBuiltin bool, rules []HumanRule) (out, source string) {
	if s, ok := applyHumanRules(app, msg, rules); ok {
		return s, "自定义规则"
	}
	if useBuiltin {
		e := &Entry{App: app, Msg: msg}
		humanizeSyslogForTest(e)
		if e.Msg != msg {
			return e.Msg, "内置对照表"
		}
	}
	return msg, "未命中（保持原文）"
}

// humanizeSyslogForTest 与 emit 用的 humanizeSyslog 同源。
func humanizeSyslogForTest(e *Entry) {
	app := strings.ToLower(e.App)
	s := strings.TrimSpace(e.Msg)
	if m := reKernelTs.FindStringSubmatch(s); len(m) > 0 {
		s = strings.TrimSpace(m[1])
	}
	out := ""
	switch {
	case app == "cron" || strings.HasPrefix(s, "pam_unix(cron:session)") || strings.HasPrefix(s, "(root) CMD"):
		out = humanCron(s)
	case strings.HasPrefix(s, "DHCPACK") || strings.HasPrefix(s, "DHCPREQUEST") ||
		strings.HasPrefix(s, "DHCPOFFER") || strings.HasPrefix(s, "DHCPDISCOVER") ||
		strings.HasPrefix(s, "DHCPNAK") || strings.HasPrefix(s, "DHCPRELEASE"):
		out = humanDHCP(s)
	case app == "smartd":
		out = humanSmart(s)
	case strings.Contains(s, "Link is Up") || strings.Contains(s, "Link is Down") ||
		(strings.Contains(s, "entered") && strings.Contains(s, "state") && strings.Contains(s, "port")):
		out = humanNetlink(s)
	case strings.HasPrefix(s, "Stopped ") || strings.HasPrefix(s, "Started ") ||
		strings.HasPrefix(s, "Removed slice") || strings.Contains(s, "Consumed ") && strings.Contains(s, "CPU time") ||
		strings.HasSuffix(s, "Deactivated successfully.") || s == "Reloading...":
		out = humanSystemd(s)
	case strings.Contains(s, "authentication failure") || strings.Contains(s, "successful auth") ||
		strings.Contains(s, "Failed password") || strings.Contains(s, "Invalid user") ||
		strings.Contains(s, "invalid user") || strings.Contains(s, "failed to authenticate") ||
		strings.Contains(s, "Password auth succeeded") || strings.Contains(s, "session opened for user") ||
		strings.Contains(s, "session closed for user") || strings.Contains(s, "accepted login") ||
		strings.Contains(s, "Connection closed by") || strings.Contains(s, "Child connection from"):
		out = humanAuth(s)
	case strings.HasPrefix(s, "Interface '") || strings.HasPrefix(s, "Network device '") ||
		strings.HasPrefix(s, "Reloading firewall"):
		out = humanIfFirewall(s)
	case strings.Contains(s, "DDNS provider failed") || strings.Contains(s, "Updating IP at DDNS"):
		out = humanDDNS(s)
	case strings.Contains(s, "auth key pair too old") || strings.Contains(s, "rotating"):
		out = "认证密钥老化，正在轮换"
	case strings.HasPrefix(s, "worker ") && (strings.HasSuffix(s, "finished") || strings.HasSuffix(s, "started") || s == "worker exit"):
		out = humanWorker(s)
	}
	if out != "" {
		e.Msg = out
	}
}

// BuiltinHumanRule 内置对照表条目（只读展示用）。
type BuiltinHumanRule struct {
	Group   string `json:"group"`
	Pattern string `json:"pattern"`
	Output  string `json:"output"`
}

func builtinHumanRules() []BuiltinHumanRule {
	return []BuiltinHumanRule{
		{"定时任务", "pam_unix(cron:session): session opened/closed for user ...", "定时任务会话创建/结束（root）"},
		{"定时任务", "(root) CMD (/usr/local/bin/disk-idle-sleep.sh)", "执行定时任务：硬盘空闲休眠检查"},
		{"定时任务", "(root) CMD (... run-parts ...)", "执行定时任务：每小时/每日任务"},
		{"DHCP", "DHCPDISCOVER(br-lan) <MAC>", "发现设备 <MAC>（br-lan）"},
		{"DHCP", "DHCPACK(br-lan) <MAC> <IP> <设备名>", "确认地址给 <设备名>：<IP>（br-lan）"},
		{"DHCP", "DHCPREQUEST(br-lan) <MAC> <IP>", "设备请求地址：<IP>（br-lan）"},
		{"DHCP", "DHCPOFFER/DISCOVER/NAK/RELEASE", "保留地址 / 发现设备 / 拒绝 / 释放"},
		{"网络", "Network device '<设备>' link is up/down", "网络设备已连接/断开：<设备>"},
		{"网络", "Interface '<接口>' is now up", "网络接口已连接：<接口>"},
		{"网络", "vmbr0: port 1(nic1) entered forwarding/blocking/disabled state", "网桥 <桥> 端口 <N>(<口>) 进入转发/阻塞/禁用"},
		{"网络", "r8169 ... Link is Up - 1Gbps/Full", "网口已连接：<接口>"},
		{"网络", "Reloading firewall due to ifup of wan (pppoe-wan)", "防火墙已重载（wan 网络变化）"},
		{"登录认证", "<root@pam> successful auth for user 'root@pam'", "登录验证成功（root@pam）"},
		{"登录认证", "authentication failure; rhost=<IP> user=<用户>", "登录验证失败：<用户> 从 <IP>"},
		{"登录认证", "Failed password for invalid user <用户> from <IP> port <N> ssh2", "SSH 登录失败：用户 <用户> 从 <IP>"},
		{"登录认证", "Failed password for root from <IP> port <N> ssh2", "SSH 登录失败：用户 root 从 <IP>"},
		{"登录认证", "Password auth succeeded for 'root' from <IP>:<端口>", "SSH 登录成功：root 从 <IP>:<端口>"},
		{"登录认证", "luci: accepted login on / for root from <IP>", "管理页面登录：root 从 <IP>"},
		{"登录认证", "pam_unix(sshd:session): session opened/closed", "会话建立/结束：<用户>"},
		{"登录认证", "Connection closed by <IP> port <N>", "SSH 连接断开：<IP>"},
		{"系统服务", "Stopped/Started <服务> - 说明", "已停止/启动服务：<服务>"},
		{"系统服务", "<服务>: Deactivated successfully.", "服务已停止：<服务>"},
		{"系统服务", "Reloading... / Removed slice / Consumed ... CPU time", "配置重载 / 会话组移除 / 资源回收"},
		{"系统服务", "worker 12345 finished / started / worker exit", "Web 服务进程已结束/启动/退出"},
		{"系统服务", "auth key pair too old, rotating..", "认证密钥老化，正在轮换"},
		{"硬盘", "SMART ... Temperature_Celsius changed from 96 to 95", "硬盘温度变化：96°C → 95°C"},
		{"硬盘", "is in STANDBY mode, suspending checks", "硬盘进入待机，暂停 SMART 检查"},
		{"硬盘", "back in ACTIVE or IDLE mode", "硬盘恢复活动，继续 SMART 检查"},
		{"动态域名", "oray: Updating IP at DDNS provider failed", "动态域名更新失败：oray（重试）"},
	}
}
