package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const appVersion = "1.8.2"

// Config 持久化在 TRIM_PKGETC/config.json，修改后立即生效（监听端口会热重建）。
type Config struct {
	// 采集
	SyslogUDP   bool   `json:"syslog_udp"`
	SyslogTCP   bool   `json:"syslog_tcp"`
	SyslogPort  int    `json:"syslog_port"`
	ExtraPorts  []int  `json:"extra_ports"`
	HTTPIngest  bool   `json:"http_ingest"`
	IngestToken string `json:"ingest_token"`
	AnonIngest  bool   `json:"anon_ingest"`

	// 文件采集（外部设备导出的日志文件 / 共享目录）
	TailPaths     []string `json:"tail_paths"`
	TailSyslogFmt bool     `json:"tail_syslog_format"`

	// 飞牛OS 本地事件日志（只读 logger_data.db3）
	FnosLocalLog bool `json:"fnos_local_log"`

	// 语义转写：把英文 syslog 显示成中文短句；自定义规则优先于内置对照表
	Humanize   bool        `json:"humanize"`
	HumanRules []HumanRule `json:"human_rules"`

	// 告警发送：全局最小间隔（秒），防止连续推送触发平台限流
	NotifyMinInterval int `json:"notify_min_interval"`

	// 保留策略
	RetentionDays int `json:"retention_days"`
	MaxDBMB       int `json:"max_db_mb"`

	// 其它
	ReverseDNS bool `json:"reverse_dns"`

	// 设备归并：同一台设备换 IP（DHCP）后自动识别为同一台
	AutoMerge      bool   `json:"auto_merge"`
	MergeWindowMin int    `json:"merge_window_min"`
	// 直连端口访问账号：Web 8622 等直连请求必须用这套账密做 HTTP Basic 鉴权；
	// 统一网关（Unix Socket）由 fnOS 完成登录校验，不走这里。
	WebUser     string `json:"web_user"`
	WebPass     string `json:"web_password"`
	WebPassAuto bool   `json:"web_password_auto,omitempty"` // 密码是首次/重置时自动生成的随机值（尚未由用户设置）
	Theme       string `json:"theme"`

	// 邮件通知（规则里选择 email 通道时使用）
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	SMTPUser string `json:"smtp_user"`
	SMTPPass string `json:"smtp_pass"`
	SMTPFrom string `json:"smtp_from"`
}

// HumanRule 一条自定义语义转写规则。
// Mode="contains"（默认/简单）：Pattern 按空格分词，日志同时包含所有词即命中，Replace 为纯文本；
// Mode="regex"（高级）：Pattern 是正则，Replace 支持 $1/$2 捕获组。
// App 为空表示匹配所有程序。
type HumanRule struct {
	ID      string `json:"id"`
	App     string `json:"app"`
	Mode    string `json:"mode"`
	Pattern string `json:"pattern"`
	Replace string `json:"replace"`
	Enabled bool   `json:"enabled"`
}

var (
	cfgMu   sync.RWMutex
	curCfg  Config
	cfgFile string
	etcDir  string
	varDir  string
	destDir string
)

func defaultCfg() Config {
	return Config{
		SyslogUDP:         true,
		SyslogTCP:         true,
		SyslogPort:        514,
		ExtraPorts:        []int{5514},
		HTTPIngest:        true,
		IngestToken:       newToken(),
		AnonIngest:        false,
		TailPaths:         []string{},
		TailSyslogFmt:     true,
		FnosLocalLog:      false,
		Humanize:          true,
		HumanRules:        []HumanRule{},
		NotifyMinInterval: 5,
		RetentionDays:     30,
		MaxDBMB:           8192,
		ReverseDNS:        false,
		AutoMerge:         true,
		MergeWindowMin:    15,
		WebUser:           "admin",
		Theme:             "auto",
	}
}

func newToken() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "fnlogs"
	}
	return hex.EncodeToString(b)
}

// newWebPass 生成直连访问的随机默认密码（16 位十六进制，避免 Basic Auth 里出现需转义字符）。
func newWebPass() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "fnlogs-" + hex.EncodeToString([]byte(time.Now().Format("150405")))
	}
	return hex.EncodeToString(b)
}

// normalizeWebUser 规范化直连用户名：默认 admin；Basic Auth 用户名不能含冒号/空白/控制字符。
func normalizeWebUser(u string) string {
	u = strings.TrimSpace(u)
	if u == "" || len(u) > 64 {
		return "admin"
	}
	for _, r := range u {
		if r == ':' || r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return "admin"
		}
	}
	return u
}

func resolvePaths() {
	etcDir = os.Getenv("TRIM_PKGETC")
	varDir = os.Getenv("TRIM_PKGVAR")
	destDir = os.Getenv("TRIM_APPDEST")
	name := os.Getenv("TRIM_APPNAME")
	if name == "" {
		name = "fnlogs"
	}
	if etcDir == "" {
		etcDir = "./etc"
	}
	if varDir == "" {
		varDir = "./var"
	}
	if destDir == "" {
		destDir = "."
	}
	cfgFile = filepath.Join(etcDir, "config.json")
	_ = os.MkdirAll(etcDir, 0o755)
	_ = os.MkdirAll(varDir, 0o755)
}

func loadCfg() {
	cfg := defaultCfg()
	if b, err := os.ReadFile(cfgFile); err == nil {
		_ = json.Unmarshal(b, &cfg)
	}
	if cfg.SyslogPort == 0 {
		cfg.SyslogPort = 514
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 30
	}
	if cfg.IngestToken == "" {
		cfg.IngestToken = newToken()
	}
	// 直连端口默认必须登录：老配置没设过直连密码时生成随机密码，并标记为待用户设置。
	// 这是鉴权漏洞修补的核心——保证 8622 端口永远不可能无鉴权裸奔。
	cfg.WebUser = normalizeWebUser(cfg.WebUser)
	if cfg.WebPass == "" {
		cfg.WebPass = newWebPass()
		cfg.WebPassAuto = true
	}
	// 老版本升级上来的配置可能没有 extra_ports 字段
	if cfg.MergeWindowMin <= 0 {
		cfg.MergeWindowMin = 15
	}
	if cfg.ExtraPorts == nil {
		cfg.ExtraPorts = []int{}
	}
	if cfg.HumanRules == nil {
		cfg.HumanRules = []HumanRule{}
	}
	if cfg.NotifyMinInterval <= 0 {
		cfg.NotifyMinInterval = 5
	}
	cfgMu.Lock()
	curCfg = cfg
	cfgMu.Unlock()
	saveCfg()
}

func getCfg() Config {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return curCfg
}

func setCfg(c Config) error {
	if c.SyslogPort <= 0 || c.SyslogPort > 65535 {
		c.SyslogPort = 514
	}
	if c.RetentionDays <= 0 {
		c.RetentionDays = 30
	}
	if c.MaxDBMB <= 0 {
		c.MaxDBMB = 8192
	}
	if c.NotifyMinInterval <= 0 {
		c.NotifyMinInterval = 5
	}
	if c.IngestToken == "" {
		c.IngestToken = newToken()
	}
	// 直连用户名规范化；密码不可被清空——保存时若为空则自动生成随机密码，
	// 防止「设置页误清空密码」导致直连端口鉴权失效（鉴权漏洞修补的兜底防线）。
	c.WebUser = normalizeWebUser(c.WebUser)
	if c.WebPass == "" {
		c.WebPass = newWebPass()
		c.WebPassAuto = true
	}
	// 去重、去非法端口
	seen := map[int]bool{c.SyslogPort: true}
	ports := make([]int, 0, len(c.ExtraPorts))
	for _, p := range c.ExtraPorts {
		if p > 0 && p < 65536 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	c.ExtraPorts = ports
	if c.TailPaths == nil {
		c.TailPaths = []string{}
	}
	for i := range c.TailPaths {
		c.TailPaths[i] = strings.TrimSpace(c.TailPaths[i])
	}

	cfgMu.Lock()
	curCfg = c
	cfgMu.Unlock()
	return saveCfg()
}

func saveCfg() error {
	cfgMu.RLock()
	b, err := json.MarshalIndent(curCfg, "", "  ")
	cfgMu.RUnlock()
	if err != nil {
		return err
	}
	tmp := cfgFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, cfgFile)
}

func dbPath() string { return filepath.Join(varDir, "logs.db") }
