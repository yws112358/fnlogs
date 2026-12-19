package main

import (
	"context"
	"fmt"
	"net"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func compileRegex(p string) (*regexp.Regexp, error) {
	if !strings.HasPrefix(p, "(?") {
		p = "(?i)" + p
	}
	return regexp.Compile(p)
}

// Rule 是一条告警规则：命中关键词（可选设备/级别过滤）即推送。
// 同一关键词在 window_sec 内的多次命中合并成一条；冷却期内不重复打扰。
// 发送频率另由全局最小间隔控制，避免触发推送平台限流。
type Rule struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Host      string `json:"host"`
	SevMax    int    `json:"sev_max"`
	Keyword   string `json:"keyword"`
	Exclude   string `json:"exclude"`
	WindowSec int    `json:"window_sec"`
	Threshold int    `json:"threshold"`
	Cooldown  int    `json:"cooldown"`
	Channel   string `json:"channel"`
	Target    string `json:"target"`
	LastFire  int64  `json:"last_fire"`
	LastCount int64  `json:"last_count"`
	LastID    int64  `json:"last_id"`
	Fired     int64  `json:"fired"`
}

type Alert struct {
	ID      int64  `json:"id"`
	RuleID  int64  `json:"rule_id"`
	TS      int64  `json:"ts"`
	Name    string `json:"name"`
	Count   int64  `json:"count"`
	Message string `json:"message"`
	OK      bool   `json:"ok"`
}

func (s *Store) Rules() ([]Rule, error) {
	rows, err := s.db.Query(`SELECT id,name,enabled,host,sev_max,keyword,exclude,window_sec,threshold,cooldown,channel,target,last_fire,last_count,last_id,fired
		FROM rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		var en int
		if err := rows.Scan(&r.ID, &r.Name, &en, &r.Host, &r.SevMax, &r.Keyword, &r.Exclude, &r.WindowSec, &r.Threshold,
			&r.Cooldown, &r.Channel, &r.Target, &r.LastFire, &r.LastCount, &r.LastID, &r.Fired); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SaveRule(r Rule) (int64, error) {
	if r.Name == "" {
		r.Name = "未命名规则"
	}
	if r.WindowSec <= 0 {
		r.WindowSec = 60 // 合并窗口：同一关键词 60 秒内的命中合并成一条
	}
	if r.Threshold <= 0 {
		r.Threshold = 1
	}
	if r.Cooldown <= 0 {
		r.Cooldown = 300
	}
	if r.SevMax < 0 || r.SevMax > 7 {
		r.SevMax = 3
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	if r.Channel == "" {
		r.Channel = "webhook"
	}
	if r.ID > 0 {
		_, err := s.db.Exec(`UPDATE rules SET name=?,enabled=?,host=?,sev_max=?,keyword=?,exclude=?,window_sec=?,threshold=?,
			cooldown=?,channel=?,target=? WHERE id=?`,
			r.Name, en, r.Host, r.SevMax, r.Keyword, r.Exclude, r.WindowSec, r.Threshold, r.Cooldown, r.Channel, r.Target, r.ID)
		return r.ID, err
	}
	// 新规则从当前库尾开始，只接之后的新日志，不回溯历史。
	var maxID int64
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM logs`).Scan(&maxID)
	res, err := s.db.Exec(`INSERT INTO rules(name,enabled,host,sev_max,keyword,exclude,window_sec,threshold,cooldown,channel,target,last_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Name, en, r.Host, r.SevMax, r.Keyword, r.Exclude, r.WindowSec, r.Threshold, r.Cooldown, r.Channel, r.Target, maxID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM rules WHERE id=?`, id)
	return err
}

func (s *Store) Alerts(limit int) ([]Alert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id,rule_id,ts,name,count,message,ok FROM alerts ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		var ok int
		if err := rows.Scan(&a.ID, &a.RuleID, &a.TS, &a.Name, &a.Count, &a.Message, &ok); err != nil {
			return nil, err
		}
		a.OK = ok != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ClearAlerts() error {
	_, err := s.db.Exec(`DELETE FROM alerts`)
	return err
}

// ---------- 告警引擎 ----------

type AlertEngine struct {
	store *Store
}

func (e *AlertEngine) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.tick()
			}
		}
	}()
}

func (e *AlertEngine) tick() {
	rules, err := e.store.Rules()
	if err != nil {
		return
	}
	now := time.Now()
	minInterval := e.notifyMinInterval()
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		// 1) 找这条规则上次游标之后的新命中日志
		mi, err := e.findMatches(r)
		if err != nil || mi.count == 0 {
			continue
		}
		// 推进游标，避免这些日志被反复处理
		if mi.maxID > r.LastID {
			_, _ = e.store.db.Exec(`UPDATE rules SET last_id=? WHERE id=?`, mi.maxID, r.ID)
		}

		// 2) 合并：距上次推送在冷却期内 → 累加待发送计数，暂不推送
		pending := e.pendingCount(r.ID)
		if r.LastFire > 0 && now.UnixMilli()-r.LastFire < int64(r.Cooldown)*1000 {
			_, _ = e.store.db.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
				pendingKey(r.ID), strconv.FormatInt(pending+mi.count, 10))
			continue
		}

		// 3) 全局最小发送间隔：不够就把这次命中暂存，等下轮再发
		if gap := now.UnixMilli() - e.globalLastSend(); gap < int64(minInterval)*1000 {
			_, _ = e.store.db.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
				pendingKey(r.ID), strconv.FormatInt(pending+mi.count, 10))
			continue
		}

		// 4) 推送（带上冷却期内合并的条数）
		total := pending + mi.count
		notif := buildAlertNotification(r, total, mi.sample, mi.hosts, now)
		if mi.isCPU {
			notif.TopCPU = sampleTopCPU(3)
		}
		ok := true
		if err := e.notify(r, notif); err != nil {
			ok = false
			notif.Note += "\n通知失败：" + err.Error()
		}
		_, _ = e.store.db.Exec(`INSERT INTO alerts(rule_id,ts,name,count,message,ok) VALUES(?,?,?,?,?,?)`,
			r.ID, now.UnixMilli(), r.Name, total, notif.Text(), boolInt(ok))
		_, _ = e.store.db.Exec(`UPDATE rules SET last_fire=?, last_count=?, fired=fired+1 WHERE id=?`,
			now.UnixMilli(), total, r.ID)
		e.setGlobalLastSend(now.UnixMilli())
		_, _ = e.store.db.Exec(`DELETE FROM meta WHERE k=?`, pendingKey(r.ID))
	}
}

// appendKeywordWhere 把关键词条件追加到查询：多个词是「且」关系，
// 一条日志必须同时包含所有词才算匹配（>=3 字符走 FTS5，短词走 LIKE）。
// 例如「ssh 失败」只命中同时含 ssh 和 失败 的日志，用于精确定位某一行为。
func appendKeywordWhere(q string, args []any, keyword string) (string, []any) {
	terms := splitTerms(keyword)
	if len(terms) == 0 {
		return q, args
	}
	ands := make([]string, 0, len(terms))
	for _, t := range terms {
		if len([]rune(t)) >= 3 {
			ands = append(ands, `id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?)`)
			args = append(args, quoteFTS(t))
		} else {
			ands = append(ands, `msg LIKE ?`)
			args = append(args, "%"+t+"%")
		}
	}
	return q + ` AND (` + strings.Join(ands, ` AND `) + `)`, args
}

// appendExcludeWhere 追加「排除关键词」：排除词按空格分词，
// 日志一旦包含其中任意一个词就被排除（用来把某类行为从规则里剔除，
// 例如普通登录规则排除 SSH）。用 NOT LIKE，大小写不敏感，中文同样适用。
func appendExcludeWhere(q string, args []any, exclude string) (string, []any) {
	terms := splitTerms(exclude)
	if len(terms) == 0 {
		return q, args
	}
	for _, t := range terms {
		q += ` AND msg NOT LIKE ?`
		args = append(args, "%"+t+"%")
	}
	return q, args
}

// matchInfo 是一次匹配的结果：命中条数、样例日志、最大 id、涉及的来源设备。
type matchInfo struct {
	count  int64
	sample string
	maxID  int64
	hosts  []string // 命中的来源设备（去重，按出现顺序）
	isCPU  bool     // 命中日志里是否含 CPU 使用率告警事件
}

// findMatches 查规则游标之后的新命中日志：返回条数、最新一条原文、最大日志 id、来源设备。
func (e *AlertEngine) findMatches(r Rule) (matchInfo, error) {
	q := `SELECT id,msg,host FROM logs WHERE id>? AND severity<=?`
	args := []any{r.LastID, r.SevMax}
	if r.Host != "" {
		q += ` AND (host GLOB ? OR ip GLOB ?)`
		args = append(args, r.Host, r.Host)
	}
	if r.Keyword != "" {
		q, args = appendKeywordWhere(q, args, r.Keyword)
	}
	if r.Exclude != "" {
		q, args = appendExcludeWhere(q, args, r.Exclude)
	}
	q += ` ORDER BY id ASC LIMIT 500`
	rows, err := e.store.db.Query(q, args...)
	if err != nil {
		return matchInfo{}, err
	}
	defer rows.Close()
	var mi matchInfo
	seen := map[string]bool{}
	for rows.Next() {
		var id int64
		var msg, host string
		if err := rows.Scan(&id, &msg, &host); err != nil {
			continue
		}
		mi.count++
		mi.maxID = id
		mi.sample = msg
		if strings.Contains(msg, "CPU 使用率告警") {
			mi.isCPU = true
		}
		if host != "" && !seen[host] {
			seen[host] = true
			mi.hosts = append(mi.hosts, host)
		}
	}
	return mi, rows.Err()
}

func (e *AlertEngine) pendingCount(ruleID int64) int64 {
	var v string
	if err := e.store.db.QueryRow(`SELECT v FROM meta WHERE k=?`, pendingKey(ruleID)).Scan(&v); err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func pendingKey(ruleID int64) string { return fmt.Sprintf("alert_pending_%d", ruleID) }

func (e *AlertEngine) globalLastSend() int64 {
	var v string
	if err := e.store.db.QueryRow(`SELECT v FROM meta WHERE k='notify_last_send'`).Scan(&v); err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func (e *AlertEngine) setGlobalLastSend(ms int64) {
	_, _ = e.store.db.Exec(`INSERT INTO meta(k,v) VALUES('notify_last_send',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		strconv.FormatInt(ms, 10))
}

// notifyMinInterval 全局最小发送间隔（秒），来自设置页，默认 5 秒。
func (e *AlertEngine) notifyMinInterval() int64 {
	v := getCfg().NotifyMinInterval
	if v <= 0 {
		return 5
	}
	return int64(v)
}

// countInWindow 统计规则匹配条件在最近 window 秒内的命中数，供「测试规则」用。
func (e *AlertEngine) countInWindow(r Rule) (matchInfo, error) {
	from := time.Now().Add(-time.Duration(r.WindowSec) * time.Second).UnixMilli()
	q := `SELECT id,msg,host FROM logs WHERE ts>=? AND severity<=?`
	args := []any{from, r.SevMax}
	if r.Host != "" {
		q += ` AND (host GLOB ? OR ip GLOB ?)`
		args = append(args, r.Host, r.Host)
	}
	if r.Keyword != "" {
		q, args = appendKeywordWhere(q, args, r.Keyword)
	}
	if r.Exclude != "" {
		q, args = appendExcludeWhere(q, args, r.Exclude)
	}
	q += ` ORDER BY id DESC LIMIT 500`
	rows, err := e.store.db.Query(q, args...)
	if err != nil {
		return matchInfo{}, err
	}
	defer rows.Close()
	var mi matchInfo
	seen := map[string]bool{}
	for rows.Next() {
		var id int64
		var msg, host string
		if err := rows.Scan(&id, &msg, &host); err == nil {
			mi.count++
			if mi.sample == "" {
				mi.sample = msg
			}
			if strings.Contains(msg, "CPU 使用率告警") {
				mi.isCPU = true
			}
			if host != "" && !seen[host] {
				seen[host] = true
				mi.hosts = append(mi.hosts, host)
			}
		}
	}
	return mi, rows.Err()
}

func (e *AlertEngine) notify(r Rule, notif Notification) error {
	return sendNotification(getCfg(), r.Channel, r.Target, notif)
}

func sendMail(cfg Config, to, subject, body string) error {
	if cfg.SMTPHost == "" || to == "" {
		return fmt.Errorf("未配置 SMTP 或收件人")
	}
	port := cfg.SMTPPort
	if port == 0 {
		port = 465
	}
	from := cfg.SMTPFrom
	if from == "" {
		from = cfg.SMTPUser
	}
	if from == "" {
		from = "fnlogs@localhost"
	}
	var auth smtp.Auth
	if cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPass, cfg.SMTPHost)
	}
	msg := []byte("To: " + to + "\r\nFrom: " + from + "\r\nSubject: " + mimeHeader(subject) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body + "\r\n")
	addr := net.JoinHostPort(cfg.SMTPHost, fmt.Sprint(port))
	if port == 465 {
		return smtpSendTLS(addr, cfg.SMTPHost, auth, from, []string{to}, msg)
	}
	return smtp.SendMail(addr, auth, from, []string{to}, msg)
}

func mimeHeader(s string) string {
	return "=?UTF-8?B?" + base64Std(s) + "?="
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
