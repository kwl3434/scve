package notify

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
)

// FindingReport is the message for new urgent or newly overdue findings: one
// entry per package upgrade, however many hosts and CVEs it covers.
type FindingReport struct {
	Rows []FindingRow `json:"rows"`
}

type FindingRow struct {
	UrgentRow
	Ecosystem string
	Hosts     []string
}

// An incident concerns one plan, and one host when it is set.
type incident struct {
	Plan     int64    `json:"plan_id"`
	Group    string   `json:"group"`
	Package  string   `json:"package"`
	Target   string   `json:"target_version"`
	Priority string   `json:"priority"`
	Hosts    int      `json:"hosts"`
	Host     string   `json:"hostname"`
	State    string   `json:"host_state"`
	Causes   []string `json:"causes"`
}

type stopState struct {
	On             bool
	Reason, By, At string
}

type dailySummary struct {
	Counts struct {
		Urgent   int `json:"urgent_open"`
		Import   int `json:"waiting_import"`
		Late     int `json:"past_due"`
		Expiring int `json:"exceptions_expiring"`
	} `json:"counts"`
	Urgent []struct {
		Package string   `json:"package"`
		Target  string   `json:"target_version"`
		Hosts   []int64  `json:"hosts"`
		CVEs    []string `json:"cves"`
	} `json:"urgent"`
}

type messageText struct {
	findings, daily, urgentList, restList string
	halted, rolledBack, approval          string
	host, plan, cause, reason, by         string
	stopOn, stopOff, stopOffTitle         string
	noneToday                             string
	states                                map[string]string
}

var messageTexts = map[string]messageText{
	"en": {
		"Upgrades: %d · Hosts: %d", "Urgent: %d · Past due: %d · Waiting for import: %d · Exceptions ending within 24 h: %d", "Urgent upgrades", "… and %d more on the manager",
		"The rollout stopped. No further host is patched until someone reviews it.", "The host is back on the previous version.", "This plan is waiting for approval.",
		"Host", "Plan", "Cause", "Reason", "By",
		"New patches are stopped on every host. Work already running on a host is finished.", "New patches are allowed again.", "Emergency stop released",
		"Nothing urgent today.",
		map[string]string{"rolled-back": "rolled back to the previous version", "failed": "failed, a person must check it", "refused": "refused, nothing was changed", "lost": "no report from the host"},
	},
	"ko": {
		"조치 %d건 · 서버 %d대", "긴급 %d건 · 기한 지남 %d건 · 반입 대기 %d건 · 24시간 안에 끝나는 예외 %d건", "긴급 조치 목록", "… 외 %d건은 관리 화면에서 확인하세요",
		"배포를 멈췄습니다. 사람이 확인하기 전에는 다음 서버를 패치하지 않습니다.", "서버를 이전 버전으로 되돌렸습니다.", "이 계획은 승인을 기다리고 있습니다.",
		"서버", "계획", "원인", "사유", "실행한 사람",
		"모든 서버의 새 패치를 멈췄습니다. 이미 실행 중인 작업은 끝까지 진행합니다.", "다시 새 패치를 할 수 있습니다.", "긴급 중지 해제",
		"오늘은 긴급한 일이 없습니다.",
		map[string]string{"rolled-back": "이전 버전으로 되돌림", "failed": "실패, 사람이 확인해야 함", "refused": "거부됨, 바뀐 것 없음", "lost": "서버에서 보고가 없음"},
	},
	"ja": {
		"対応 %d件 · ホスト %d台", "緊急 %d件 · 期限超過 %d件 · 取込待ち %d件 · 24時間以内に終わる例外 %d件", "緊急対応の一覧", "… ほか%d件は管理画面で確認してください",
		"展開を停止しました。人が確認するまで、次のホストにはパッチを適用しません。", "ホストを以前のバージョンに戻しました。", "この計画は承認を待っています。",
		"ホスト", "計画", "原因", "理由", "実行者",
		"全ホストの新しいパッチを停止しました。実行中の作業は最後まで続けます。", "新しいパッチを再開できます。", "緊急停止の解除",
		"今日は緊急の対応がありません。",
		map[string]string{"rolled-back": "以前のバージョンに戻しました", "failed": "失敗、人による確認が必要", "refused": "拒否、変更なし", "lost": "ホストからの報告なし"},
	},
	"zh-TW": {
		"升級 %d 項 · 主機 %d 台", "緊急 %d 項 · 逾期 %d 項 · 等待匯入 %d 項 · 24 小時內結束的例外 %d 項", "緊急升級清單", "… 另有 %d 項，請在管理畫面查看",
		"推出已停止。在人員檢查之前，不會再修補其他主機。", "主機已恢復到先前的版本。", "這個計畫正在等待核准。",
		"主機", "計畫", "起因", "原因", "操作者",
		"所有主機都已停止新的修補。主機上執行中的工作會繼續完成。", "可以再次進行新的修補。", "已解除緊急停止",
		"今天沒有緊急事項。",
		map[string]string{"rolled-back": "已恢復到先前的版本", "failed": "失敗，需要人工檢查", "refused": "已拒絕，未變更任何內容", "lost": "主機未回報"},
	},
}

const maxRows = 50

// Names, reasons and command output come from hosts and users.
var oneLine = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")

func hostList(hosts []string, a approvalText) string {
	s := strings.Join(hosts[:min(len(hosts), maxApprovalHosts)], ", ")
	if n := len(hosts) - maxApprovalHosts; n > 0 {
		s += fmt.Sprintf(a.more, n)
	}
	return oneLine.Replace(s)
}

func link(server, path string) string {
	if server == "" {
		return ""
	}
	return "\n" + strings.TrimRight(server, "/") + path
}

// readable renders the events that are also sent to webhooks. Queued events
// went through JSON, so the payload is decoded from it here.
func readable(e Event, payload []byte) (subject, body string, ok bool) {
	t, known := messageTexts[e.Lang]
	if !known {
		return
	}
	subject = Title(e.Lang, e.Kind)
	switch e.Kind {
	case "new_urgent", "past_due":
		var p FindingReport
		if json.Unmarshal(payload, &p) != nil || len(p.Rows) == 0 {
			return
		}
		return fmt.Sprintf("%s (%d)", subject, len(p.Rows)), p.compose(e.Lang, e.Server), true
	case "daily_summary":
		var p dailySummary
		if json.Unmarshal(payload, &p) != nil {
			return
		}
		return subject, p.compose(t, approvalTexts[e.Lang], e.Server), true
	case "emergency-stop":
		var p stopState
		if json.Unmarshal(payload, &p) != nil || p.At == "" {
			return
		}
		body = t.stopOn
		if !p.On {
			subject, body = t.stopOffTitle, t.stopOff
		}
		body += fmt.Sprintf("\n%s: %s · %s", t.by, oneLine.Replace(p.By), minute(p.At))
		if p.Reason != "" {
			body += fmt.Sprintf("\n%s: %s", t.reason, oneLine.Replace(p.Reason))
		}
		return subject, body + link(e.Server, "/today"), true
	case "plan-needs-approval", "rollout-halted", "host-rolled-back":
		var p incident
		if json.Unmarshal(payload, &p) != nil || p.Plan == 0 {
			return
		}
		path := fmt.Sprintf("/rollouts/%d", p.Plan)
		switch e.Kind {
		case "rollout-halted":
			body = t.halted
		case "host-rolled-back":
			body = t.rolledBack
		default:
			body, path = t.approval, "/approvals"
		}
		body += link(e.Server, path)
		body += fmt.Sprintf("\n\n%s: #%d · %s → %s · %s: %s", t.plan, p.Plan, oneLine.Replace(p.Package), oneLine.Replace(p.Target),
			reportTexts[e.Lang].group, oneLine.Replace(cmp.Or(p.Group, "—")))
		if p.Host != "" {
			body += fmt.Sprintf("\n%s: %s", t.host, oneLine.Replace(p.Host))
			if s := cmp.Or(t.states[p.State], p.State); s != "" {
				body += " · " + s
			}
		}
		for _, c := range p.Causes {
			body += fmt.Sprintf("\n%s: %s", t.cause, oneLine.Replace(c))
		}
		return subject, body, true
	}
	return
}

func (p FindingReport) compose(lang, server string) string {
	t, r, a := messageTexts[lang], reportTexts[lang], approvalTexts[lang]
	hosts := map[string]bool{}
	for _, row := range p.Rows {
		for _, h := range row.Hosts {
			hosts[h] = true
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, t.findings, len(p.Rows), len(hosts))
	b.WriteString(link(server, "/today"))
	for i, row := range p.Rows {
		if i == maxRows {
			fmt.Fprintf(&b, "\n\n"+t.restList, len(p.Rows)-i)
			break
		}
		fmt.Fprintf(&b, "\n\n- %s %s → %s (%s)", oneLine.Replace(row.Package), oneLine.Replace(row.Installed), cmp.Or(oneLine.Replace(row.Fixed), "—"), oneLine.Replace(row.Ecosystem))
		if row.Where != "" {
			fmt.Fprintf(&b, "\n  %s: %s", r.where, oneLine.Replace(row.Where))
		}
		ids := row.CVEs
		more := ""
		if len(ids) > 10 {
			ids, more = ids[:10], fmt.Sprintf(" +%d", len(ids)-10)
		}
		extra := []string{strings.Join(ids, ", ") + more}
		if row.KEV {
			extra = append(extra, a.kev)
		}
		extra = append(extra, r.due+": "+row.Due.UTC().Format(minuteLayout))
		b.WriteString("\n  " + strings.Join(extra, " · "))
		fmt.Fprintf(&b, "\n  "+a.hosts+": %s", len(row.Hosts), hostList(row.Hosts, a))
		fmt.Fprintf(&b, "\n  %s: %s", r.todo, oneLine.Replace(row.action(r)))
	}
	return b.String()
}

func (p dailySummary) compose(t messageText, a approvalText, server string) string {
	var b strings.Builder
	c := p.Counts
	fmt.Fprintf(&b, t.daily, c.Urgent, c.Late, c.Import, c.Expiring)
	b.WriteString(link(server, "/today"))
	if len(p.Urgent) == 0 {
		if c.Urgent == 0 {
			b.WriteString("\n\n" + t.noneToday)
		}
		return b.String()
	}
	b.WriteString("\n\n" + t.urgentList)
	for i, u := range p.Urgent {
		if i == maxRows {
			fmt.Fprintf(&b, "\n"+t.restList, len(p.Urgent)-i)
			break
		}
		fmt.Fprintf(&b, "\n- %s → %s · "+a.hosts, oneLine.Replace(u.Package), oneLine.Replace(u.Target), len(u.Hosts))
	}
	return b.String()
}
