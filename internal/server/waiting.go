package server

import (
	"cmp"
	"slices"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/vulndb"
)

// A host whose inventory was refused because the vulnerability data for its
// system is missing. It is not stored as a host: without data it would look
// as if it had no vulnerabilities. Agents try again at least every minute, so
// the list fills itself after a restart and old entries can be dropped.
type waitingHost struct {
	Hostname  string `json:"hostname"`
	Ecosystem string `json:"ecosystem"`
	seen      time.Time
}

const (
	waitingFor = 5 * time.Minute
	maxWaiting = 1000
)

func (q *request) wait(h agent.Host, eco string) {
	if _, known := q.noData[h.MachineID]; known || len(q.waitingHosts()) < maxWaiting {
		q.noData[h.MachineID] = waitingHost{h.Hostname, eco, q.now}
	}
}

func (q *request) waitingHosts() []waitingHost {
	out := []waitingHost{}
	for id, w := range q.noData {
		if q.now.Sub(w.seen) > waitingFor {
			delete(q.noData, id)
			continue
		}
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b waitingHost) int {
		return cmp.Or(cmp.Compare(a.Hostname, b.Hostname), cmp.Compare(a.Ecosystem, b.Ecosystem))
	})
	return out
}

// dataArrived forgets the hosts that waited for these ecosystems. Their next
// try is accepted, or puts them back.
func (q *request) dataArrived(ecosystems []string) {
	for id, w := range q.noData {
		if slices.Contains(ecosystems, w.Ecosystem) {
			delete(q.noData, id)
		}
	}
}

func (q *request) feedStatus() any {
	var out struct {
		vulndb.Meta
		UpdateStatus string        `json:"update_status"`
		Waiting      []waitingHost `json:"waiting,omitempty"`
		// Missing lists the data that containers and libraries need.
		Missing []string `json:"missing,omitempty"`
	}
	out.Meta, _ = q.feeds.Status()
	out.UpdateStatus = q.one("SELECT value FROM settings WHERE key='update_status'")["value"]
	// Remediators only see hosts of their teams; a new host has no team yet.
	if q.role != "remediator" {
		out.Waiting = q.waitingHosts()
		out.Missing = q.extraEcosystems("missing_data")
	}
	return out
}
