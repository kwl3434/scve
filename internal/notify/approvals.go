package notify

import (
	"cmp"
	"fmt"
	"strings"
	"time"
)

// ApprovalReport lists plans that started waiting for approval.
type ApprovalReport struct {
	Server  string
	Waiting int // all plans waiting now, including ones announced earlier
	Rows    []ApprovalRow
}

type ApprovalRow struct {
	Plan, Priority, Group, Package, Target string
	Hosts                                  []string
	KEV                                    bool
	Due                                    time.Time
}

// Long lists stay readable in a mail. The Approvals screen has all of them.
const (
	maxApprovalRows  = 50
	maxApprovalHosts = 5
)

type approvalText struct {
	counts, group, hosts, more, kev, due, rest string
	priority                                   map[string]string
}

var approvalTexts = map[string]approvalText{
	"en": {"New: %d · Waiting for approval: %d", "Group", "Hosts (%d)", " and %d more", "exploited in attacks (KEV)", "Due", "… and %d more in Approvals",
		map[string]string{"urgent": "Urgent", "high": "High", "normal": "Normal"}},
	"ko": {"새 계획 %d건 · 전체 승인 대기 %d건", "그룹", "서버 %d대", " 외 %d대", "실제 공격에 쓰임(KEV)", "기한", "… 외 %d건은 승인 화면에서 확인하세요",
		map[string]string{"urgent": "긴급", "high": "높음", "normal": "보통"}},
	"ja": {"新規 %d件 · 承認待ち 合計 %d件", "グループ", "ホスト %d台", " ほか%d台", "悪用を確認（KEV）", "期限", "… ほか%d件は承認画面で確認してください",
		map[string]string{"urgent": "緊急", "high": "高", "normal": "通常"}},
	"zh-TW": {"新計畫 %d 項 · 等待核准共 %d 項", "群組", "主機 %d 台", " 及另外 %d 台", "已遭利用（KEV）", "期限", "… 另有 %d 項，請在核准畫面查看",
		map[string]string{"urgent": "緊急", "high": "高", "normal": "一般"}},
}

func (p ApprovalReport) compose(lang string) string {
	t := approvalTexts[lang]
	var b strings.Builder
	fmt.Fprintf(&b, t.counts, len(p.Rows), p.Waiting)
	if p.Server != "" {
		fmt.Fprintf(&b, "\n%s/approvals", strings.TrimRight(p.Server, "/"))
	}
	// Host and group names come from agents. Keep each on its own line.
	clean := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")
	for i, r := range p.Rows {
		if i == maxApprovalRows {
			fmt.Fprintf(&b, "\n\n"+t.rest, len(p.Rows)-i)
			break
		}
		fmt.Fprintf(&b, "\n\n[%s] %s → %s (#%s)", cmp.Or(t.priority[r.Priority], r.Priority), clean.Replace(r.Package), clean.Replace(r.Target), r.Plan)
		fmt.Fprintf(&b, "\n  %s: %s · "+t.hosts+": %s", t.group, clean.Replace(cmp.Or(r.Group, "—")), len(r.Hosts), hostList(r.Hosts, t))
		var extra []string
		if r.KEV {
			extra = append(extra, t.kev)
		}
		if !r.Due.IsZero() {
			extra = append(extra, t.due+": "+r.Due.UTC().Format(minuteLayout))
		}
		if len(extra) > 0 {
			b.WriteString("\n  " + strings.Join(extra, " · "))
		}
	}
	return b.String()
}
