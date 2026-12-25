package notify

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	EnrollmentKind = "enrollment"
	UrgentKind     = "owner-urgent"
	ApprovalsKind  = "approvals"
)

type Enrollment struct {
	Token                               string `json:"-"` // Only the direct SMTP body may contain the secret.
	Server, Fingerprint, Group, Expires string
}

type UrgentReport struct {
	Server string
	Rows   []UrgentRow
}

type UrgentRow struct {
	HostID                                 int64
	Host, Group, Package, Installed, Fixed string
	Where                                  string // image or application, empty for an OS package
	CVEs, NewCVEs                          []string
	KEV, Import                            bool
	Due                                    time.Time
	Plan, State                            string
}

// ForPeople reports whether a target is read by a person. Those get readable,
// batched messages. A webhook gets one JSON event at a time.
func (t Target) ForPeople() bool { return t.Kind == "email" || t.Kind == "slack" }

// Compose returns the subject and plain text of a message to a person.
func Compose(e Event) (subject, body string) {
	subject = Title(e.Lang, e.Kind)
	switch e.Kind {
	case EnrollmentKind:
		if p, ok := e.Payload.(Enrollment); ok {
			body = p.compose(e.Lang)
		}
	case UrgentKind:
		if p, ok := e.Payload.(UrgentReport); ok {
			body = p.compose(e.Lang)
		}
	case ApprovalsKind:
		if p, ok := e.Payload.(ApprovalReport); ok {
			subject = fmt.Sprintf("%s (%d)", subject, len(p.Rows))
			body = p.compose(e.Lang)
		}
	default:
		b, err := json.Marshal(e.Payload)
		if err != nil {
			break
		}
		if s, text, ok := readable(e, b); ok {
			return s, text
		}
		body = string(b)
	}
	return
}

var simpleArgument = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

func argument(s string) string {
	if simpleArgument.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// minute shows a stored timestamp the way the manager screens do.
func minute(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(minuteLayout)
	}
	return s
}

const minuteLayout = "2006-01-02 15:04 UTC"

func (p Enrollment) compose(lang string) string {
	warning, patch := "Single use. Expires at %s. Do not forward this email. Delete it after use.",
		"Patching stays off unless root on the host adds --allow-patch to the enrollment command."
	switch lang {
	case "ko":
		warning = "한 번만 사용할 수 있으며 %s에 만료됩니다. 이 메일을 전달하지 말고 사용 후 삭제하세요."
		patch = "서버의 root 사용자가 등록 명령에 --allow-patch를 추가해야 패치를 허용합니다."
	case "ja":
		warning = "使用は1回限りで、%s に失効します。このメールは転送せず、使用後に削除してください。"
		patch = "ホストの root が登録コマンドに --allow-patch を追加した場合のみ、パッチ適用を許可します。"
	case "zh-TW":
		warning = "只能使用一次，將於 %s 失效。請勿轉寄這封郵件，使用後請刪除。"
		patch = "只有當主機的 root 在註冊命令中加上 --allow-patch 時，才會允許修補。"
	}
	cmd := "sudo scve agent enroll --server " + argument(p.Server) + " --token " + argument(p.Token) + " --fingerprint " + p.Fingerprint
	if p.Group != "" {
		cmd += " --group " + argument(p.Group)
	}
	return fmt.Sprintf(warning, minute(p.Expires)) + "\n\n" + cmd +
		"\nsudo systemctl enable --now scve-agent\nsudo scve agent status\n\n" + patch
}

type reportText struct {
	counts, group, due, todo, yes, no          string
	approve, running, importFix, noFix, manual string
	rebuild, where                             string
}

var reportTexts = map[string]reportText{
	"en": {
		"Hosts: %d · Urgent rows: %d · New rows: %d", "Group", "Due", "To do", "yes", "no",
		"approve plan #%s in Approvals", "rollout in progress (plan #%s), no action needed",
		"import %s %s into the internal repository", "no fix yet: consider an exception or mitigation",
		"patch manually or enable the policy",
		"update the application or image and deploy it again", "In",
	},
	"ko": {
		"서버 %d대 · 긴급 조치 %d건 · 신규 %d건", "그룹", "기한", "할 일", "예", "아니요",
		"승인 화면에서 #%s 계획을 승인하세요", "계획 #%s 배포 중입니다. 추가 조치는 필요 없습니다",
		"%s %s 버전을 내부 저장소로 반입하세요", "수정 버전이 아직 없습니다. 예외 등록이나 완화 조치를 검토하세요",
		"직접 패치하거나 패치 정책을 켜세요",
		"프로그램이나 이미지를 업데이트해 다시 배포하세요", "위치",
	},
	"ja": {
		"ホスト %d台 · 緊急対応 %d件 · 新規 %d件", "グループ", "期限", "対応", "はい", "いいえ",
		"承認画面で計画 #%s を承認してください", "計画 #%s を展開中です。追加の対応は不要です",
		"%s %s を内部リポジトリに取り込んでください", "修正版がありません。例外登録または緩和策を検討してください",
		"手動でパッチを適用するか、ポリシーを有効にしてください",
		"アプリケーションまたはイメージを更新して再度デプロイしてください", "場所",
	},
	"zh-TW": {
		"主機 %d 台 · 緊急事項 %d 項 · 新增 %d 項", "群組", "期限", "待辦", "是", "否",
		"請在核准畫面核准計畫 #%s", "計畫 #%s 正在推出，不需要其他動作",
		"請將 %s %s 匯入內部套件庫", "尚無修正版本，請考慮設定例外或採取緩解措施",
		"請手動修補，或啟用修補政策",
		"請更新應用程式或映像檔後重新部署", "位置",
	},
}

// The words of a report also serve the messages for the security officer.
func (r UrgentRow) action(t reportText) string {
	switch r.State {
	case "needs-approval":
		return fmt.Sprintf(t.approve, r.Plan)
	case "approved", "running":
		return fmt.Sprintf(t.running, r.Plan)
	}
	if r.Fixed == "" {
		return t.noFix
	}
	if r.Where != "" {
		return t.rebuild
	}
	if r.Import {
		return fmt.Sprintf(t.importFix, r.Package, r.Fixed)
	}
	return t.manual
}

func (p UrgentReport) compose(lang string) string {
	t := reportTexts[lang]
	hosts := map[int64]bool{}
	fresh := 0
	for _, r := range p.Rows {
		hosts[r.HostID] = true
		if len(r.NewCVEs) > 0 {
			fresh++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, t.counts, len(hosts), len(p.Rows), fresh)
	if p.Server != "" {
		fmt.Fprintf(&b, "\n%s/today", strings.TrimRight(p.Server, "/"))
	}
	// Inventory fields are supplied by agents. Keep each on its own line.
	clean := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")
	line := func(prefix, format string, args ...any) {
		b.WriteString("\n" + prefix + clean.Replace(fmt.Sprintf(format, args...)))
	}
	for i, r := range p.Rows {
		if i == 0 || r.HostID != p.Rows[i-1].HostID {
			b.WriteString("\n")
			line("", "[%s] %s: %s", r.Host, t.group, cmp.Or(r.Group, "—"))
		}
		kev := t.no
		if r.KEV {
			kev = t.yes
		}
		ids := strings.Join(r.CVEs, ", ")
		if len(r.NewCVEs) > 0 {
			if ids != "" {
				ids = ", " + ids
			}
			ids = "NEW " + strings.Join(r.NewCVEs, ", NEW ") + ids
		}
		line("- ", "%s %s → %s", r.Package, r.Installed, cmp.Or(r.Fixed, "—"))
		if r.Where != "" {
			line("  ", "%s: %s", t.where, r.Where)
		}
		line("  ", "%s · KEV: %s · %s: %s", ids, kev, t.due, r.Due.UTC().Format(minuteLayout))
		line("  ", "%s: %s", t.todo, r.action(t))
	}
	return b.String()
}
