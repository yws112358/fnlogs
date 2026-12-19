package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Notification 是一条与通道无关的通知。
// 各通道按自己的格式渲染：PushPlus 用 HTML 卡片，Bark/IM 用纯文本，
// 通用 Webhook 用结构化 JSON。标题与正文分离，避免把整个 map dump 给用户。
type Notification struct {
	Title  string
	Fields []NotifField // 结构化字段，按序展示
	Note   string       // 结尾一句人话
	TS     time.Time
	TopCPU []CPUTopItem // CPU 告警时附加的 Top3 进程（可选）
}

type NotifField struct {
	Label string
	Value string
}

// Text 生成纯文本正文（标题不重复，供 IM/Bark 用）。
func (n Notification) Text() string {
	var b strings.Builder
	if !n.TS.IsZero() {
		b.WriteString(n.TS.Format("2006-01-02 15:04:05"))
		b.WriteString("\n")
	}
	for _, f := range n.Fields {
		if f.Value == "" {
			continue
		}
		b.WriteString(f.Label)
		b.WriteString("：")
		b.WriteString(f.Value)
		b.WriteString("\n")
	}
	if len(n.TopCPU) > 0 {
		b.WriteString("当前占用 Top3：\n")
		for i, p := range n.TopCPU {
			b.WriteString(strconv.Itoa(i + 1))
			b.WriteString(". ")
			b.WriteString(p.Name)
			b.WriteString(" ")
			b.WriteString(strconv.FormatFloat(p.CPU, 'f', 1, 64))
			b.WriteString("%\n")
		}
	}
	if n.Note != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(n.Note)
	}
	return strings.TrimRight(b.String(), "\n")
}

// HTML 生成卡片式正文（PushPlus template=html 用），样式对齐 FNMessageBots 的推送。
func (n Notification) HTML() string {
	var b strings.Builder
	b.WriteString(`<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:14px;line-height:1.7;color:#222">`)
	if !n.TS.IsZero() {
		b.WriteString(`<div style="color:#888;font-size:13px">` + html.EscapeString(n.TS.Format("2006-01-02 15:04:05")) + `</div>`)
	}
	if len(n.Fields) > 0 {
		b.WriteString(`<div style="border-top:1px solid #eee;margin:8px 0;padding-top:8px">`)
		for _, f := range n.Fields {
			if f.Value == "" {
				continue
			}
			b.WriteString(`<div><b>` + html.EscapeString(f.Label) + `：</b>` + html.EscapeString(f.Value) + `</div>`)
		}
		b.WriteString(`</div>`)
	}
	if len(n.TopCPU) > 0 {
		b.WriteString(`<div style="margin-top:8px"><b>当前占用 Top3：</b></div>`)
		for i, p := range n.TopCPU {
			b.WriteString(`<div>` + strconv.Itoa(i+1) + `. ` + html.EscapeString(p.Name) +
				` ` + strconv.FormatFloat(p.CPU, 'f', 1, 64) + `%</div>`)
		}
	}
	if n.Note != "" {
		b.WriteString(`<div style="margin-top:8px">` + html.EscapeString(n.Note) + `</div>`)
	}
	b.WriteString(`</div>`)
	return b.String()
}

// buildAlertNotification 把一次告警渲染成统一通知。
// hitHosts 是命中日志的实际来源设备（可能来自不同设备）；为空时回退到规则里配的设备。
func buildAlertNotification(rule Rule, count int64, sample string, hitHosts []string, now time.Time) Notification {
	host := strings.Join(hitHosts, "、")
	if host == "" {
		host = rule.Host
	}
	if host == "" {
		host = "全部设备"
	}
	win := humanDuration(rule.WindowSec)
	fields := []NotifField{
		{"设备", host},
		{"命中", fmt.Sprintf("%d 条（合并窗口 %s）", count, win)},
	}
	if rule.Keyword != "" {
		kw := rule.Keyword
		if rule.Exclude != "" {
			kw += "（排除：" + rule.Exclude + "）"
		}
		fields = append(fields, NotifField{"关键词", kw})
	}
	if sample != "" {
		fields = append(fields, NotifField{"最新日志", truncate(strings.ReplaceAll(sample, "\n", " "), 160)})
	}
	return Notification{
		Title:  "⚠️ 日志中心告警 · " + rule.Name,
		Fields: fields,
		Note:   fmt.Sprintf("规则「%s」在%s内命中 %d 条，请留意。", rule.Name, win, count),
		TS:     now,
	}
}

func humanDuration(sec int) string {
	if sec < 60 {
		return fmt.Sprintf("%d 秒", sec)
	}
	if sec%60 == 0 {
		return fmt.Sprintf("%d 分钟", sec/60)
	}
	return fmt.Sprintf("%d 秒", sec)
}

// sendNotification 按通道分发。cfg 供邮件使用；target 含义随通道不同：
//   - pushplus: token，或 JSON {"token":"...","template":"html"}
//   - bark: Bark 推送地址（https://api.day.app/xxx）
//   - webhook: 通用地址
//   - wecom/dingtalk/feishu: 机器人地址
//   - email: 收件人
func sendNotification(cfg Config, channel, target string, n Notification) error {
	switch channel {
	case "email":
		return sendMail(cfg, target, n.Title, n.Text())
	case "pushplus":
		return sendPushPlus(target, n)
	case "bark":
		return sendBark(target, n)
	case "wecom":
		return postJSON(target, map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": n.Title + "\n" + n.Text()},
		})
	case "dingtalk":
		return postJSON(target, map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": n.Title + "\n" + n.Text()},
		})
	case "feishu":
		return postJSON(target, map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": n.Title + "\n" + n.Text()},
		})
	default: // webhook：通用结构化 JSON，带 title/text，不再裸 dump map
		return postJSON(target, map[string]any{
			"title":  n.Title,
			"text":   n.Text(),
			"time":   n.TS.Format(time.RFC3339),
			"fields": n.Fields,
		})
	}
}

func sendPushPlus(target string, n Notification) error {
	if target == "" {
		return fmt.Errorf("未配置 PushPlus token")
	}
	token := target
	template := "" // 默认纯文本：微信服务号按系统主题渲染文字（深色主题显示白字）
	if strings.HasPrefix(strings.TrimSpace(target), "{") {
		var p struct {
			Token    string `json:"token"`
			Template string `json:"template"`
		}
		if err := json.Unmarshal([]byte(target), &p); err != nil {
			return fmt.Errorf("PushPlus 参数 JSON 解析失败：%w", err)
		}
		token = p.Token
		if p.Template != "" {
			template = p.Template
		}
	}
	if token == "" {
		return fmt.Errorf("PushPlus token 为空")
	}
	// 纯文本（默认）：标题已由 PushPlus 的 title 字段显示，content 只放正文，避免重复。
	// 仅当显式指定 template=html 时才用卡片样式。
	content := n.Text()
	if template == "html" {
		content = n.HTML()
	}
	payload := map[string]any{
		"token":   token,
		"title":   n.Title,
		"content": content,
	}
	if template != "" {
		payload["template"] = template
	}
	return postJSON("https://www.pushplus.plus/send", payload)
}

func sendBark(target string, n Notification) error {
	if target == "" {
		return fmt.Errorf("未配置 Bark 地址")
	}
	// Bark 支持 POST JSON 到 /<key>，也支持带 group。
	body := n.Text()
	return postJSON(target, map[string]any{
		"title": n.Title,
		"body":  body,
		"group": "日志中心",
	})
}

// postJSON 发送 JSON，并读取响应体判断业务错误（PushPlus/Bark 会在 200 里返回 code）。
var notifyHTTP = &http.Client{Timeout: 8 * time.Second}

func postJSON(url string, payload any) error {
	if url == "" {
		return fmt.Errorf("通知地址为空")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := notifyHTTP.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// PushPlus 业务码：code==200 成功；其他在 msg 里给出原因。
	var probe struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&probe); err == nil && probe.Code != 0 && probe.Code != 200 {
		return fmt.Errorf("推送失败：%s（code=%d）", probe.Msg, probe.Code)
	}
	return nil
}
