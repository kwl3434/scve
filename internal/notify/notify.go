package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	netmail "net/mail"
	"net/smtp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/i18n"
)

type Target struct {
	Kind      string `json:"kind"`
	Lang      string `json:"lang"`
	DailyTime string `json:"daily_time,omitempty"`
	URL       string `json:"url,omitempty"`
	SMTP      string `json:"smtp,omitempty"`
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
}

type Event struct {
	Kind    string `json:"kind"`
	Lang    string `json:"lang"`
	Payload any    `json:"payload"`
	// Server is the manager's address for links in messages to people.
	// Webhook events do not carry it.
	Server string `json:"server,omitempty"`
}

type Sender interface {
	Send(context.Context, Target, Event) error
}

type Delivery struct{}

var failed = errors.New("delivery failed")

// because adds the failed step and its reason for the log. The URL of a
// webhook is a secret, and errors of net/http repeat it.
func because(step string, err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	return fmt.Errorf("%w: %s: %v", failed, step, err)
}

func (t Target) Valid() bool {
	if !slices.Contains(i18n.Languages, t.Lang) {
		return false
	}
	if _, err := time.Parse("15:04", t.DailyTime); t.DailyTime != "" && (len(t.DailyTime) != 5 || err != nil) {
		return false
	}
	if t.Kind == "email" {
		host, port, err := net.SplitHostPort(t.SMTP)
		if err != nil || host == "" || strings.ContainsAny(host, "@/\r\n ") || t.Password != "" && t.Username == "" {
			return false
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
		for _, addr := range []string{t.From, t.To} {
			a, err := netmail.ParseAddress(addr)
			if err != nil || a.Address != addr || strings.ContainsAny(addr, "\r\n") {
				return false
			}
		}
		return true
	}
	u, err := url.Parse(t.URL)
	return (t.Kind == "webhook" || t.Kind == "slack") && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

var labels = map[string]map[string]string{
	"ko": {"daily_summary": "일일 요약", "new_urgent": "새 긴급 취약점", "past_due": "조치 기한 지남",
		EnrollmentKind: "에이전트 등록 안내", UrgentKind: "담당 서버의 긴급 조치 목록", ApprovalsKind: "승인할 패치 계획",
		"plan-needs-approval": "패치 계획 승인 필요", "rollout-halted": "패치 배포 중단", "host-rolled-back": "호스트 자동 되돌림", "emergency-stop": "긴급 중지"},
	"ja": {"daily_summary": "日次概要", "new_urgent": "新しい緊急脆弱性", "past_due": "対応期限超過",
		EnrollmentKind: "エージェントの登録手順", UrgentKind: "担当ホストの緊急対応一覧", ApprovalsKind: "承認待ちのパッチ計画",
		"plan-needs-approval": "パッチ計画の承認が必要", "rollout-halted": "パッチ展開の停止", "host-rolled-back": "ホストの自動ロールバック", "emergency-stop": "緊急停止"},
	"zh-TW": {"daily_summary": "每日摘要", "new_urgent": "新的緊急漏洞", "past_due": "已超過處理期限",
		EnrollmentKind: "代理程式註冊說明", UrgentKind: "您負責主機的緊急處理清單", ApprovalsKind: "待核准的修補計畫",
		"plan-needs-approval": "修補計畫需要核准", "rollout-halted": "修補推出已中止", "host-rolled-back": "主機已自動復原", "emergency-stop": "緊急停止"},
	"en": {"daily_summary": "Daily summary", "new_urgent": "New urgent finding", "past_due": "Past due",
		EnrollmentKind: "Agent enrollment instructions", UrgentKind: "Urgent actions for your hosts", ApprovalsKind: "Patch plans to approve",
		"plan-needs-approval": "Patch plan needs approval", "rollout-halted": "Rollout halted", "host-rolled-back": "Host rolled back", "emergency-stop": "Emergency stop"},
}

// Title is the translated subject of an event kind ("" for an unknown kind).
func Title(lang, kind string) string { return labels[lang][kind] }

func (Delivery) Send(ctx context.Context, t Target, e Event) error {
	if !t.Valid() {
		return because("settings", errors.New("the target is not valid"))
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if t.Kind != "email" && (e.Kind == EnrollmentKind || e.Kind == UrgentKind) || t.Kind == "webhook" && e.Kind == ApprovalsKind {
		return failed
	}
	var b []byte
	if t.Kind == "webhook" {
		var err error
		b, err = json.Marshal(e)
		if err != nil {
			return failed
		}
	} else {
		title, msg := Compose(e)
		if msg == "" {
			return failed
		}
		if t.Kind == "email" {
			return mail(ctx, t, title, msg)
		}
		b, _ = json.Marshal(map[string]string{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(title + "\n" + msg)})
	}
	r, err := http.NewRequestWithContext(ctx, "POST", t.URL, bytes.NewReader(b))
	if err != nil {
		return failed
	}
	r.Header.Set("Content-Type", "application/json")
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(r)
	if err != nil {
		return because("connect", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return because("answer", errors.New(resp.Status))
	}
	return nil
}

func mail(ctx context.Context, t Target, title, msg string) error {
	host, port, _ := net.SplitHostPort(t.SMTP)
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", t.SMTP)
	if err != nil {
		return because("connect", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	tlsConfig := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var transport net.Conn = conn
	if port == "465" {
		transport = tls.Client(conn, tlsConfig)
	}
	c, err := smtp.NewClient(transport, host)
	if err != nil {
		return because("connect", err)
	}
	defer c.Close()
	if port != "465" {
		if err := c.StartTLS(tlsConfig); err != nil {
			return because("STARTTLS", err)
		}
	}
	if t.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", t.Username, t.Password, host)); err != nil {
			return because("sign in", err)
		}
	}
	if err := c.Mail(t.From); err != nil {
		return because("sender", err)
	}
	if err := c.Rcpt(t.To); err != nil {
		return because("recipient", err)
	}
	w, err := c.Data()
	if err != nil {
		return because("message", err)
	}
	_, err = fmt.Fprintf(w, "Subject: scve %s\r\nFrom: %s\r\nTo: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", mime.QEncoding.Encode("UTF-8", title), t.From, t.To)
	if err != nil {
		return failed
	}
	body := quotedprintable.NewWriter(w)
	if _, err = body.Write([]byte(msg)); err != nil || body.Close() != nil {
		return failed
	}
	if err := w.Close(); err != nil {
		return because("message", err)
	}
	// DATA was accepted. A failed QUIT must not duplicate the notification.
	c.Quit()
	return nil
}
