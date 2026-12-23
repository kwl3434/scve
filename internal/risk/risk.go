package risk

import "time"

// match.Finding aliases this type so Match can call Prioritize without a cycle.
type Finding struct {
	Package          string    `json:"package"`
	Source           string    `json:"source,omitempty"`
	InstalledVersion string    `json:"installed_version"`
	ID               string    `json:"id"`
	Advisories       []string  `json:"advisories"`
	FixedVersion     string    `json:"fixed_version,omitempty"`
	KEV              bool      `json:"kev"`
	EPSS             float64   `json:"epss"`
	Priority         string    `json:"priority"`
	Due              time.Time `json:"due"`
	Fix              string    `json:"fix"`
	Ecosystem        string    `json:"ecosystem,omitempty"` // of a language package; OS packages leave it out
	Location         string    `json:"location,omitempty"`  // where a language package was found
	Update           string    `json:"update,omitempty"`    // what installs the fix on Windows, such as KB5133464
}
type Policy struct {
	HighEPSS                      float64
	UrgentDue, HighDue, NormalDue time.Duration
}

func DefaultPolicy() Policy {
	const day = 24 * time.Hour
	return Policy{HighEPSS: 0.1, UrgentDue: day, HighDue: 7 * day, NormalDue: 30 * day}
}

func Prioritize(f *Finding, cvss float64, now time.Time, p Policy) {
	switch {
	case f.KEV:
		f.Priority, f.Due = "urgent", now.Add(p.UrgentDue)
	case f.EPSS >= p.HighEPSS || cvss >= 9:
		f.Priority, f.Due = "high", now.Add(p.HighDue)
	default:
		f.Priority, f.Due = "normal", now.Add(p.NormalDue)
	}
}
