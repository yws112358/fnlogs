package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Ingestor 管理所有采集通道：syslog UDP / syslog TCP / HTTP 写入 / 日志文件 tail。
// 配置变更时整体重建监听，失败不会影响其它通道。
type Ingestor struct {
	store *Store
	hub   *Hub
	dns   *dnsCache

	mu       sync.Mutex
	closers  []io.Closer
	status   map[string]string
	stopTail chan struct{}
	tailWG   sync.WaitGroup
	stopFNOS chan struct{}
	fnosWG   sync.WaitGroup
}

func NewIngestor(s *Store, h *Hub) *Ingestor {
	return &Ingestor{store: s, hub: h, dns: newDNSCache(), status: map[string]string{}}
}

// Apply 按配置重建所有监听。
func (in *Ingestor) Apply(cfg Config) {
	in.mu.Lock()
	defer in.mu.Unlock()

	for _, c := range in.closers {
		_ = c.Close()
	}
	in.closers = nil
	in.status = map[string]string{}
	if in.stopTail != nil {
		close(in.stopTail)
		in.tailWG.Wait()
		in.stopTail = nil
	}
	if in.stopFNOS != nil {
		close(in.stopFNOS)
		in.fnosWG.Wait()
		in.stopFNOS = nil
	}

	ports := []int{}
	if cfg.SyslogPort > 0 {
		ports = append(ports, cfg.SyslogPort)
	}
	for _, p := range cfg.ExtraPorts {
		if p > 0 && p != cfg.SyslogPort {
			ports = append(ports, p)
		}
	}

	for _, port := range ports {
		if cfg.SyslogUDP {
			in.startUDP(port)
		}
		if cfg.SyslogTCP {
			in.startTCP(port)
		}
	}

	if len(cfg.TailPaths) > 0 {
		stop := make(chan struct{})
		in.stopTail = stop
		in.tailWG.Add(1)
		go in.tailLoop(cfg, stop)
		in.status["file"] = "监听中"
	}
	if cfg.FnosLocalLog {
		stop := make(chan struct{})
		in.stopFNOS = stop
		in.fnosWG.Add(1)
		in.status["fnos_local"] = "监听中"
		go in.fnosLoop(stop)
	}
}

func (in *Ingestor) Status() map[string]string {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := map[string]string{}
	for k, v := range in.status {
		out[k] = v
	}
	return out
}

func (in *Ingestor) startUDP(port int) {
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		in.status[fmt.Sprintf("udp/%d", port)] = "启动失败：" + err.Error()
		log.Printf("UDP %s 监听失败: %v", addr, err)
		return
	}
	in.closers = append(in.closers, conn)
	in.status[fmt.Sprintf("udp/%d", port)] = "监听中"

	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			in.handlePacket(buf[:n], raddr, "udp")
		}
	}()
}

func (in *Ingestor) startTCP(port int) {
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		in.status[fmt.Sprintf("tcp/%d", port)] = "启动失败：" + err.Error()
		log.Printf("TCP %s 监听失败: %v", addr, err)
		return
	}
	in.closers = append(in.closers, ln)
	in.status[fmt.Sprintf("tcp/%d", port)] = "监听中"

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go in.handleTCPConn(c)
		}
	}()
}

func (in *Ingestor) handlePacket(b []byte, raddr net.Addr, proto string) {
	now := time.Now()
	ip := ""
	if raddr != nil {
		if ap, ok := raddr.(*net.UDPAddr); ok && ap != nil {
			ip = ap.IP.String()
		}
	}
	// 一个 UDP 包可能塞了多条（换行分隔），逐行拆开
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		in.emit(ParseSyslog(line, now), ip, proto)
	}
}

func (in *Ingestor) emit(e Entry, ip, proto string) {
	if e.IP == "" {
		e.IP = ip
	}
	e.Proto = proto
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	e.TSMs = e.TS.UnixMilli()
	if e.Host == "" {
		e.Host = ip
	}
	if in.store.IsMuted(e.Host, e.IP) {
		return // 用户把这台设备（含 IP）设为静音：不落盘也不推送
	}
	cfg := getCfg()
	if cfg.ReverseDNS && ip != "" {
		if name := in.dns.lookup(ip); name != "" {
			e.Host = name
		}
	}
	// syslog/文件通道把英文报文转写成中文短句；fnos_local 已有中文文案，跳过。
	// 原文始终保留在 Raw，前端「展开」可查看。
	if cfg.Humanize && proto != "fnos_local" {
		humanizeSyslog(&e)
	}
	in.store.Add(e)
	in.hub.Publish(e)
}

func (in *Ingestor) handleTCPConn(c net.Conn) {
	defer c.Close()
	ip := ""
	if ap, ok := c.RemoteAddr().(*net.TCPAddr); ok && ap != nil {
		ip = ap.IP.String()
	}
	r := bufio.NewReaderSize(c, 64*1024)
	emit := func(b []byte) {
		in.emit(ParseSyslog(b, time.Now()), ip, "tcp")
	}
	_ = readSyslogStream(r, emit)
}

// readSyslogStream 兼容两种 TCP 分帧：
//   - RFC 6587 octet-counting：`<长度> <报文>`
//   - 非透明分帧（换行）：`<报文>\n`
//
// 首个字节是数字时按 octet-counting 解析（与 rsyslog 的自动探测一致）。
func readSyslogStream(r *bufio.Reader, emit func([]byte)) error {
	head, err := r.Peek(1)
	if err != nil {
		return err
	}
	if head[0] >= '1' && head[0] <= '9' {
		for {
			prefix, err := r.Peek(11)
			if err != nil && len(prefix) == 0 {
				return err
			}
			sp := bytes.IndexByte(prefix, ' ')
			if sp <= 0 || sp > 10 {
				// 不是长度前缀，退化成按行读
				line, err := r.ReadBytes('\n')
				if len(line) > 0 {
					emit(bytes.TrimRight(line, "\r\n"))
				}
				if err != nil {
					return err
				}
				continue
			}
			n, convErr := strconv.Atoi(string(prefix[:sp]))
			if convErr != nil || n <= 0 || n > 1<<20 {
				line, err := r.ReadBytes('\n')
				if len(line) > 0 {
					emit(bytes.TrimRight(line, "\r\n"))
				}
				if err != nil {
					return err
				}
				continue
			}
			if _, err := r.Discard(sp + 1); err != nil {
				return err
			}
			msg := make([]byte, n)
			if _, err := io.ReadFull(r, msg); err != nil {
				return err
			}
			emit(bytes.TrimRight(msg, "\n\r"))
		}
	}
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimRight(line, "\r\n")
			if len(trimmed) > 0 {
				emit(trimmed)
			}
		}
		if err != nil {
			return err
		}
	}
}

// ---------- HTTP 写入 ----------

type ingestPayload struct {
	TS       any    `json:"ts"`
	Host     string `json:"host"`
	App      string `json:"app"`
	Msg      string `json:"msg"`
	Severity any    `json:"severity"`
	Facility any    `json:"facility"`
}

func (in *Ingestor) HandleHTTPIngest(w http.ResponseWriter, r *http.Request) {
	cfg := getCfg()
	if !cfg.HTTPIngest {
		http.Error(w, "HTTP 写入已关闭", http.StatusForbidden)
		return
	}
	if !cfg.AnonIngest {
		token := r.Header.Get("X-Ingest-Token")
		if token == "" {
			token = r.URL.Query().Get("token")
		}
		if token != cfg.IngestToken {
			http.Error(w, "token 无效", http.StatusUnauthorized)
			return
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "读取请求体失败", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	now := time.Now()
	ip := clientIP(r)

	// 1) 纯文本 / GET：一行一条
	ctype := r.Header.Get("Content-Type")
	if r.Method == http.MethodGet || !strings.Contains(ctype, "json") {
		text := string(body)
		if text == "" {
			text = q.Get("msg")
		}
		if text == "" {
			http.Error(w, "缺少日志内容", http.StatusBadRequest)
			return
		}
		count := 0
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			e := Entry{TS: now, Host: q.Get("host"), App: q.Get("app"), Facility: 1, Severity: atoiDef(q.Get("severity"), 6), Msg: line}
			in.emit(e, ip, "http")
			count++
		}
		writeJSON(w, map[string]any{"ok": true, "count": count})
		return
	}

	// 2) JSON：对象或数组
	var raw json.RawMessage = body
	items := []json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '[' {
		if err := json.Unmarshal(raw, &items); err != nil {
			http.Error(w, "JSON 解析失败", http.StatusBadRequest)
			return
		}
	} else {
		items = append(items, raw)
	}

	count := 0
	for _, it := range items {
		var p ingestPayload
		if err := json.Unmarshal(it, &p); err != nil {
			continue
		}
		e := Entry{
			TS:       parseAnyTime(p.TS, now),
			Host:     firstNonEmpty(p.Host, q.Get("host")),
			IP:       ip,
			App:      firstNonEmpty(p.App, q.Get("app")),
			Facility: int(toFloat(p.Facility, 1)),
			Severity: int(toFloat(p.Severity, float64(atoiDef(q.Get("severity"), 6)))),
			Msg:      p.Msg,
		}
		if e.Msg == "" {
			continue
		}
		in.emit(e, ip, "http")
		count++
	}
	writeJSON(w, map[string]any{"ok": true, "count": count})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func toFloat(v any, def float64) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			return f
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return f
		}
	}
	return def
}

func parseAnyTime(v any, def time.Time) time.Time {
	switch t := v.(type) {
	case float64:
		return unixToTime(int64(t))
	case string:
		if t == "" {
			return def
		}
		if f, err := strconv.ParseInt(t, 10, 64); err == nil {
			return unixToTime(f)
		}
		for _, l := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if tt, err := time.ParseInLocation(l, t, time.Local); err == nil {
				return tt
			}
		}
	}
	return def
}

func unixToTime(v int64) time.Time {
	if v > 1e17 {
		return time.Unix(0, v)
	}
	if v > 1e14 {
		return time.UnixMicro(v)
	}
	if v > 1e11 {
		return time.UnixMilli(v)
	}
	return time.Unix(v, 0)
}

func atoiDef(s string, def int) int {
	if s == "" {
		return def
	}
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

// ---------- 飞牛OS 本地日志 ----------

const (
	fnosDBPath     = "/usr/trim/var/eventlogger_service/logger_data.db3"
	fnosCursorKey  = "fnos_local_cursor"
	fnosSkewKey    = "fnos_local_skew"
	fnosBatchLimit = 500
)

// fnosCursor 记录上次同步到的 log.id。首次启用从库尾开始，只接新事件；
// 用户可在 config.json 里删掉该 key 让下次启动重新取 MAX(id)。
// 参考 FNMessageBots：log 表 id 为自增主键，增量读取用 WHERE id > ?。
type fnosCursor struct {
	LastID int64 `json:"last_id"`
	Inited bool  `json:"inited"`
}

// fnosLogRow 是 logger_data.db3 log 表的实际列。
// 实机库里 uid 有 99% 为 NULL、uname 也有 NULL，必须用 sql.Null* 扫描，
// 否则 rows.Scan 直接失败、一条日志都读不到。
type fnosLogRow struct {
	ID        int64
	ServiceID sql.NullString
	UID       sql.NullInt64
	UName     sql.NullString
	LogTime   int64
	LogLevel  int
	EventID   sql.NullString
	Parameter sql.NullString
	Category  int
}

func (in *Ingestor) fnosLoop(stop chan struct{}) {
	defer in.fnosWG.Done()
	first := true
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			in.fnosPoll(first)
			first = false
		}
	}
}

func (in *Ingestor) fnosPoll(first bool) {
	db, err := openFNOSDB()
	if err != nil {
		in.setFNOSStatus("启动失败：" + err.Error())
		log.Printf("飞牛OS本地日志打开失败: %v", err)
		return
	}
	defer db.Close()

	cur := in.loadFNOSCursor()
	// 每次都读一次 MAX(id)：首启用它做起点；若系统重建了 logger_data.db3
	// （官方修复会删库重建，id 回到 1），游标比库尾还大，重置避免永远读不到新日志。
	mx, maxErr := fnosMaxID(db)
	if maxErr != nil {
		in.setFNOSStatus("读取失败：" + maxErr.Error())
		log.Printf("飞牛OS本地日志读取最大 ID 失败: %v", maxErr)
		return
	}
	if first && !cur.Inited {
		// 首次启用从当前最大 id 开始，只接此后的新事件，避免历史库灌爆。
		cur = fnosCursor{LastID: mx, Inited: true}
		in.saveFNOSCursor(cur)
		// 启动时先学偏移：新事件未必带 datetime，若不预学时间会差 8 小时。
		if in.fnosSkew() == 0 {
			if d := seedFNOSSkew(db); d != 0 {
				in.saveFNOSSkew(d)
			}
		}
	} else if cur.Inited && cur.LastID > mx {
		cur = fnosCursor{LastID: mx, Inited: true}
		in.saveFNOSCursor(cur)
	}

	rows, err := db.Query(`SELECT id,serviceId,uid,uname,logtime,loglevel,eventId,parameter,category `+
		`FROM log WHERE id>? ORDER BY id ASC LIMIT ?`, cur.LastID, fnosBatchLimit)
	if err != nil {
		in.setFNOSStatus("读取失败：" + err.Error())
		log.Printf("飞牛OS本地日志查询失败: %v", err)
		return
	}
	defer rows.Close()

	n := 0
	lastID := cur.LastID
	// 偏移：parameter.datetime - logtime。实机为 +28800（logtime 是 UTC）。
	// 学到后存 meta，供没有 datetime 的事件（绝大多数文件事件）校准。
	skew := in.fnosSkew()
	for rows.Next() {
		var r fnosLogRow
		if err := rows.Scan(&r.ID, &r.ServiceID, &r.UID, &r.UName, &r.LogTime,
			&r.LogLevel, &r.EventID, &r.Parameter, &r.Category); err != nil {
			break
		}
		if d := fnosLearnSkew(r); d != 0 {
			skew = d
			in.saveFNOSSkew(d)
		}
		in.emit(fnosEntry(r, skew), "", "fnos_local")
		lastID = r.ID
		n++
	}
	if n > 0 {
		if err := in.saveFNOSCursor(fnosCursor{LastID: lastID, Inited: true}); err != nil {
			log.Printf("保存飞牛OS本地日志游标失败: %v", err)
		}
	}
	in.setFNOSStatus("监听中：log 表（id=" + strconv.FormatInt(lastID, 10) + "）")
}

func (in *Ingestor) setFNOSStatus(v string) {
	// Apply 持有 in.mu 时会 close(stopFNOS) 并等待本 goroutine 退出；
	// 这里若阻塞在 in.mu 上会造成互等死锁，所以拿不到锁就跳过（下轮再更新）。
	if !in.mu.TryLock() {
		return
	}
	in.status["fnos_local"] = v
	in.mu.Unlock()
}

// openFNOSDB 只读打开 eventlogger 数据库。先 mode=ro（能读 WAL 中新数据），
// 失败再回退 immutable=1（FNMessageBots 实测：只读挂载/ACL 场景下 mode=ro 会报
// attempt to write a readonly database）。
func openFNOSDB() (*sql.DB, error) {
	dsns := []string{
		"file:" + fnosDBPath + "?mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(1000)",
		"file:" + fnosDBPath + "?mode=ro&immutable=1&_pragma=query_only(ON)&_pragma=busy_timeout(1000)",
	}
	var lastErr error
	for _, dsn := range dsns {
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			lastErr = err
			continue
		}
		db.SetMaxOpenConns(1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var probe int64
		err = db.QueryRowContext(ctx, `SELECT id FROM log LIMIT 1`).Scan(&probe)
		cancel()
		if err == nil || errors.Is(err, sql.ErrNoRows) {
			return db, nil
		}
		lastErr = err
		db.Close()
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无法打开 %s", fnosDBPath)
	}
	return nil, lastErr
}

func fnosMaxID(db *sql.DB) (int64, error) {
	var id int64
	err := db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM log`).Scan(&id)
	return id, err
}

func (in *Ingestor) loadFNOSCursor() fnosCursor {
	var raw string
	if err := in.store.db.QueryRow(`SELECT v FROM meta WHERE k=?`, fnosCursorKey).Scan(&raw); err != nil {
		return fnosCursor{}
	}
	var c fnosCursor
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return fnosCursor{}
	}
	return c
}

func (in *Ingestor) saveFNOSCursor(c fnosCursor) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = in.store.db.Exec(
		`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		fnosCursorKey, string(b))
	return err
}

// fnosEntry 把一行 log 映射成统一 Entry。
// 时间：优先 parameter JSON 里的 datetime（Unix 秒），否则 logtime + 学到的偏移
// （实机 logtime 是 UTC，datetime - logtime = 28800）。
// 级别：loglevel 常见 0=信息/1=警告，按数字大小归一到 RFC 5424 严重级。
func fnosEntry(r fnosLogRow, skew int64) Entry {
	param := map[string]any{}
	rawParam := r.Parameter.String
	if strings.TrimSpace(rawParam) != "" {
		_ = json.Unmarshal([]byte(rawParam), &param)
	}
	tsSec := r.LogTime + skew
	if v := fnosParamDatetime(param); v > 0 {
		tsSec = v
	}
	ts := time.Unix(tsSec, 0)

	service := strings.TrimSpace(r.ServiceID.String)
	event := strings.TrimSpace(r.EventID.String)
	user := strings.TrimSpace(r.UName.String)
	if user == "" {
		if u, ok := param["user"].(string); ok {
			user = strings.TrimSpace(u)
		}
	}
	if user == "" && r.UID.Valid {
		user = strconv.FormatInt(r.UID.Int64, 10)
	}

	msg := fnosHumanMessage(event, param, user, "")

	raw, _ := json.Marshal(map[string]any{
		"id": r.ID, "serviceId": service, "uid": r.UID, "uname": user,
		"logtime": r.LogTime, "loglevel": r.LogLevel, "eventId": event,
		"parameter": rawParam, "category": r.Category,
	})
	return Entry{
		TS:       ts,
		Host:     "fnos",
		IP:       "local",
		App:      firstNonEmpty(event, service, "fnos"),
		Facility: 1,
		Severity: fnosSeverity(r.LogLevel),
		Proto:    "fnos_local",
		Msg:      msg,
		Raw:      string(raw),
	}
}

func (in *Ingestor) saveFNOSSkew(v int64) {
	b, _ := json.Marshal(v)
	_, err := in.store.db.Exec(
		`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		fnosSkewKey, string(b))
	if err != nil {
		log.Printf("保存飞牛OS本地日志时区偏移失败: %v", err)
	}
}

func (in *Ingestor) fnosSkew() int64 {
	var raw string
	if err := in.store.db.QueryRow(`SELECT v FROM meta WHERE k=?`, fnosSkewKey).Scan(&raw); err != nil {
		return 0
	}
	var v int64
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return 0
	}
	return v
}

// seedFNOSSkew 启动时从历史行学习 logtime 与 parameter.datetime 的偏移。
// 实机库里只有少数事件带 datetime，不预学的话首条新事件可能差 8 小时。
func seedFNOSSkew(db *sql.DB) int64 {
	rows, err := db.Query(`SELECT logtime, parameter FROM log ORDER BY id DESC LIMIT 300`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	for rows.Next() {
		var lt int64
		var p sql.NullString
		if err := rows.Scan(&lt, &p); err != nil || !p.Valid {
			continue
		}
		var param map[string]any
		if err := json.Unmarshal([]byte(p.String), &param); err != nil {
			continue
		}
		dt := fnosParamDatetime(param)
		if dt <= 0 || lt <= 0 {
			continue
		}
		if skew := dt - lt; skew != 0 && skew <= 172800 && skew >= -172800 {
			return skew
		}
	}
	return 0
}

// fnosLearnSkew 用同一行的 logtime 与 parameter.datetime 学习偏移。
// 实机 datetime - logtime = 28800（logtime UTC、datetime 本地时间）。
func fnosLearnSkew(r fnosLogRow) int64 {
	rawParam := r.Parameter.String
	if strings.TrimSpace(rawParam) == "" {
		return 0
	}
	var param map[string]any
	if err := json.Unmarshal([]byte(rawParam), &param); err != nil {
		return 0
	}
	dt := fnosParamDatetime(param)
	if dt <= 0 || r.LogTime <= 0 {
		return 0
	}
	skew := dt - r.LogTime
	if skew == 0 || skew > 172800 || skew < -172800 {
		return 0
	}
	return skew
}

// fnosHumanMessage 把一条系统事件渲染成人类可读的中文短句。
// 原文 JSON 保留在 Raw 字段里（展开"原始报文"可看），正文只显示可读描述。
func fnosHumanMessage(event string, param map[string]any, user, from string) string {
	data, _ := param["data"].(map[string]any)
	if from == "" {
		// 优先取 data.IP（真实来源 IP）；顶层 from 是服务标识（如 "user"），不做来源展示。
		if data != nil {
			if v, ok := data["IP"].(string); ok && strings.TrimSpace(v) != "" {
				from = strings.TrimSpace(v)
			}
		}
		if from == "" {
			if v, ok := param["IP"].(string); ok {
				from = strings.TrimSpace(v)
			} else if v, ok := param["from"].(string); ok && !isServiceID(v) {
				from = strings.TrimSpace(v)
			}
		}
	}
	who := user
	if who == "" {
		if v, ok := param["user"].(string); ok {
			who = strings.TrimSpace(v)
		} else if data != nil {
			if v, ok := data["user"].(string); ok {
				who = strings.TrimSpace(v)
			}
		}
	}
	at := ""
	if from != "" {
		at = "（来自 " + from + "）"
	}
	tail := ""
	if who != "" {
		tail = "：" + who
	}

	// 文件类事件：从 parameter 取文件名（只显示末段，避免整条长路径刷屏）
	fileOf := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := param[k].(string); ok && v != "" {
				return filepath.Base(strings.TrimSpace(v))
			}
		}
		return ""
	}
	proto := "共享"
	if v, ok := param["share_type"].(string); ok && strings.TrimSpace(v) != "" {
		proto = strings.ToUpper(strings.TrimSpace(v))
	}
	name := fileOf("file", "new_file")

	desc := ""
	switch event {
	case "LoginSucc", "LoginSucc2FA1":
		desc = "登录成功" + tail + at
	case "LoginFail":
		desc = "登录失败" + tail + at
	case "Logout":
		desc = "退出登录" + tail + at
	case "SshdLoginSucc", "SSH_LOGIN_SUCCESS":
		desc = "SSH 登录成功" + tail + at
	case "SshdLoginAuthFail", "SSH_AUTH_FAILED", "SSH_INVALID_USER":
		desc = "SSH 登录失败" + tail + at
	case "SshdLogonout", "SSH_DISCONNECTED":
		desc = "SSH 连接断开" + tail + at
	case "SHARE_EVENTID_DEL", "DeleteFile":
		if who == "" {
			who = "有人"
		}
		desc = who + "通过 " + proto + " 删除了文件" + quoteName(name)
	case "SHARE_EVENTID_PUT":
		if who == "" {
			who = "有人"
		}
		desc = who + "通过 " + proto + " 上传了文件" + quoteName(name)
	case "SHARE_EVENTID_MKDIR":
		if who == "" {
			who = "有人"
		}
		desc = who + "通过 " + proto + " 新建了文件夹" + quoteName(name)
	case "SHARE_EVENTID_RENAME", "RenameFile":
		if who == "" {
			who = "有人"
		}
		desc = who + "通过 " + proto + " 重命名了「" + fileOf("old_file") + "」为" + quoteName(name)
	case "APP_STARTED", "APP_AUTO_STARTED":
		desc = "应用「" + appDisplayName(param, data) + "」已启动"
	case "APP_STOPPED":
		desc = "应用「" + appDisplayName(param, data) + "」已停止"
	case "APP_UPDATED":
		desc = "应用「" + appDisplayName(param, data) + "」已更新"
	case "APP_INSTALLED":
		desc = "应用「" + appDisplayName(param, data) + "」已安装"
	case "APP_UNINSTALLED":
		desc = "应用「" + appDisplayName(param, data) + "」已卸载"
	case "APP_CRASH":
		desc = "应用「" + appDisplayName(param, data) + "」崩溃了"
	case "CPU_USAGE_ALARM":
		desc = "CPU 使用率告警" + thresholdText(data)
	case "CPU_USAGE_RESTORED":
		desc = "CPU 使用率已恢复正常"
	case "MEMORY_USAGE_ALARM":
		desc = "内存使用率告警" + thresholdText(data)
	case "MEMORY_USAGE_RESTORED":
		desc = "内存使用率已恢复正常"
	case "CPU_TEMPERATURE_ALARM":
		desc = "CPU 温度过高告警" + thresholdText(data)
	case "DISK_IO_ERR", "StorageBroken", "STORAGE_DEGRADED":
		desc = "存储异常告警，请检查磁盘状态"
	case "DiskWakeup":
		desc = "硬盘已唤醒"
	case "DiskSpindown":
		desc = "硬盘已休眠"
	case "UPS_ONBATT", "UPS_ONBATT_LOWBATT":
		desc = "UPS 正在电池供电"
	case "UPS_ONLINE":
		desc = "UPS 已恢复在线"
	case "SAMBA_SESSION_OPEN":
		desc = "SMB 会话建立" + tail + at
	case "SAMBA_SESSION_CLOSE":
		desc = "SMB 会话关闭" + tail + at
	}
	if desc == "" {
		// 未收录的事件：至少把 EMM 事件名换成人话，并保留关键字段。
		desc = eventLabel(event)
		if user != "" {
			desc += "：" + user
		}
		if from != "" {
			desc += "（来自 " + from + "）"
		}
	}
	return desc
}

func isServiceID(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	// 已知服务标识（trim.app-center / user / trim.resource-manager 等）
	if strings.HasPrefix(v, "trim.") || v == "user" || v == "system" {
		return true
	}
	// 纯 IP 或非服务名都当来源展示
	return false
}

func quoteName(s string) string {
	if s == "" {
		return ""
	}
	return "「" + s + "」"
}

func appDisplayName(param, data map[string]any) string {
	if d, ok := data["DISPLAY_NAME"].(string); ok && d != "" {
		return d
	}
	if d, ok := param["APP_NAME"].(string); ok && d != "" {
		return d
	}
	return "未知应用"
}

func thresholdText(data map[string]any) string {
	if data == nil {
		return ""
	}
	if v, ok := data["THRESHOLD"]; ok {
		return "（阈值 " + strings.TrimSpace(fmt.Sprint(v)) + "%）"
	}
	return ""
}

// eventLabel 把常见事件 ID 翻译成简短中文，未收录的返回原名。
func eventLabel(event string) string {
	labels := map[string]string{
		"LoginSucc": "登录成功", "LoginSucc2FA1": "两步验证登录成功", "LoginFail": "登录失败", "Logout": "退出登录",
		"AddUser": "新增用户", "DelUser": "删除用户",
		"FW_ENABLE": "已开启防火墙", "FW_DISABLE": "已关闭防火墙",
		"SECURITY_PORTCHANGED": "安全端口已变更", "WAN_IP_CHANGED": "WAN IP 已变化",
		"FoundDisk": "发现新磁盘", "InsertDisk": "磁盘已插入", "EjectDisk": "磁盘已弹出",
		"UPS_ENABLE": "UPS 已启用", "UPS_DISABLE": "UPS 已停用",
		"WEBDAV_ENABLED": "WebDAV 已启用", "WEBDAV_DISABLED": "WebDAV 已停用",
		"SAMBA_ENABLED": "SMB 已启用", "SAMBA_DISABLED": "SMB 已停用",
		"DLNA_ENABLED": "DLNA 已启用", "DLNA_DISABLED": "DLNA 已停用",
		"FTP_ENABLED": "FTP 已启用", "FTP_DISABLED": "FTP 已停用",
		"NFS_ENABLED": "NFS 已启用", "NFS_DISABLED": "NFS 已停用",
		"BACKUP_TASK_SUCCESS": "备份任务成功", "BACKUP_TASK_FAILED": "备份任务失败",
		"TRIM_RESOURCE_ADDED": "影视库新增资源", "TRIM_SCRAPE_SUCCESS": "影视库刮削成功",
		"PHOTO_SHARE_CREATED": "相册分享已创建", "PHOTO_SHARE_EXPIRED": "相册分享已过期",
	}
	if v, ok := labels[event]; ok {
		return v
	}
	if event == "" {
		return "飞牛OS事件"
	}
	return event
}

func fnosParamDatetime(param map[string]any) int64 {
	v, ok := param["datetime"]
	if !ok {
		if data, ok2 := param["data"].(map[string]any); ok2 {
			v = data["datetime"]
		}
	}
	n, _ := toInt64(v)
	if n > 10_000_000_000 { // 毫秒
		n /= 1000
	}
	return n
}

func fnosSeverity(level int) int {
	// 飞牛 loglevel 常见 0（信息）/1（警告）/2（错误），映射到 RFC 5424。
	if level <= 0 {
		return 6 // info
	}
	if level == 1 {
		return 4 // warning
	}
	if level == 2 {
		return 3 // error
	}
	if level >= 3 {
		return 2 // critical
	}
	return 6
}

func toInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case int32:
		return int64(t), true
	case float64:
		return int64(t), true
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

// ---------- 文件 tail ----------

func (in *Ingestor) tailLoop(cfg Config, stop chan struct{}) {
	defer in.tailWG.Done()
	offsets := map[string]int64{}
	for _, p := range cfg.TailPaths {
		if v, ok := in.loadOffset(p); ok {
			offsets[p] = v
		}
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			for _, pattern := range cfg.TailPaths {
				files := expandGlob(pattern)
				for _, f := range files {
					in.tailFile(f, &offsets, cfg)
				}
			}
		}
	}
}

func expandGlob(pattern string) []string {
	if !strings.ContainsAny(pattern, "*?[") {
		if fi, err := os.Stat(pattern); err == nil && !fi.IsDir() {
			return []string{pattern}
		}
		if fi, err := os.Stat(pattern); err == nil && fi.IsDir() {
			matched, _ := filepath.Glob(filepath.Join(pattern, "*.log"))
			return matched
		}
		return nil
	}
	matched, _ := filepath.Glob(pattern)
	return matched
}

func (in *Ingestor) tailFile(path string, offsets *map[string]int64, cfg Config) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return
	}
	off := (*offsets)[path]
	if fi.Size() < off {
		off = 0 // 文件被截断/轮转
	}
	if fi.Size() == off {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	r := bufio.NewReaderSize(f, 256*1024)
	consumed := off
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 && err == nil {
			if trimmed := strings.TrimRight(string(line), "\r\n"); trimmed != "" {
				in.emitFileLine(trimmed, path, cfg)
			}
			consumed += int64(len(line))
		} else if err != nil {
			// 文件末尾没有换行：不推进偏移，等写完再读
			break
		}
	}
	if consumed != off {
		(*offsets)[path] = consumed
		in.saveOffset(path, consumed)
	}
}

func (in *Ingestor) emitFileLine(line, path string, cfg Config) {
	now := time.Now()
	var e Entry
	if cfg.TailSyslogFmt && strings.HasPrefix(line, "<") {
		e = ParseSyslog([]byte(line), now)
	} else {
		e = Entry{TS: now, Msg: line, Facility: 1, Severity: 6}
	}
	if e.Host == "" {
		base := filepath.Base(path)
		e.Host = strings.TrimSuffix(base, filepath.Ext(base))
	}
	if e.App == "" {
		e.App = "file"
	}
	e.IP = "file:" + path
	in.emit(e, "", "file")
}

func (in *Ingestor) loadOffset(path string) (int64, bool) {
	var off int64
	err := in.store.db.QueryRow(`SELECT offset FROM tail_state WHERE path=?`, path).Scan(&off)
	return off, err == nil
}

func (in *Ingestor) saveOffset(path string, off int64) {
	_, err := in.store.db.Exec(`INSERT INTO tail_state(path,inode,offset) VALUES(?,?,?)
		ON CONFLICT(path) DO UPDATE SET offset=excluded.offset`, path, "", off)
	if err != nil {
		log.Printf("保存 tail 偏移失败: %v", err)
	}
}

// ---------- 反查主机名 ----------

type dnsCache struct {
	mu   sync.Mutex
	m    map[string]dnsEntry
	busy map[string]bool
}

type dnsEntry struct {
	name string
	exp  time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{m: map[string]dnsEntry{}, busy: map[string]bool{}}
}

func (d *dnsCache) lookup(ip string) string {
	d.mu.Lock()
	if e, ok := d.m[ip]; ok && time.Now().Before(e.exp) {
		d.mu.Unlock()
		return e.name
	}
	if d.busy[ip] {
		d.mu.Unlock()
		return ""
	}
	d.busy[ip] = true
	d.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		name := ""
		if err == nil && len(names) > 0 {
			name = strings.TrimSuffix(names[0], ".")
		}
		d.mu.Lock()
		d.m[ip] = dnsEntry{name: name, exp: time.Now().Add(10 * time.Minute)}
		delete(d.busy, ip)
		d.mu.Unlock()
	}()
	return ""
}

func clientIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		if i := strings.IndexByte(v, ','); i > 0 {
			return strings.TrimSpace(v[:i])
		}
		return strings.TrimSpace(v)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
