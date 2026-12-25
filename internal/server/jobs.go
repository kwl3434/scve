package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/notify"
)

func (q *request) enqueue(i int, e notify.Event) int64 {
	id := q.exec("INSERT INTO deliveries(target,event) VALUES(?,?)", i, jsonText(e))
	q.queued = true
	return id
}

func (q *request) queue(kind string, f finding) {
	for i, t := range q.settings().Targets {
		if t.ForPeople() {
			q.queueFinding(i, t.Lang, kind, f)
			continue
		}
		q.enqueue(i, notify.Event{Kind: kind, Lang: t.Lang, Payload: f})
	}
}

func (q *request) tick() {
	q.expireDeployments()
	q.refresh("", 0)
	for key, v := range q.sessions {
		if !q.now.Before(v.expires) {
			delete(q.sessions, key)
		}
	}
	for key, v := range q.attempts {
		if !q.now.Before(v.until) {
			delete(q.attempts, key)
		}
	}
	q.daily()
}

func (q *request) daily() {
	var summary object
	for i, t := range q.settings().Targets {
		if t.DailyTime == "" || t.DailyTime > q.now.Format("15:04") {
			continue
		}
		key := fmt.Sprintf("daily-%d", i)
		day := q.now.Format(time.DateOnly)
		if q.one("SELECT value FROM settings WHERE key=?", key)["value"] == day {
			continue
		}
		q.set(key, day)
		q.audit("system", "api", "daily_summary", key)

		if summary == nil {
			fs, _ := q.findings()
			summary = q.today(fs)
		}
		q.enqueue(i, notify.Event{Kind: "daily_summary", Lang: t.Lang, Payload: summary})
	}
}

// A feed download must not delay exception expiry or scheduled notifications.
func (s *Server) scheduler() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			s.transaction(s.ctx, func(q *request) { q.tick() })
		}
	}
}

// The last successfully matched inputs survive restarts. This detects both
// offline CLI imports and a policy change interrupted between hosts.
func (q *request) matchVersion() string {
	m, err := q.feeds.Status()
	if err != nil {
		return ""
	}
	cfg := q.settings()
	version := jsonText(m) + jsonText(cfg.Policy) + jsonText(cfg.Discovery)
	if cfg.Discovery.Containers {
		// v1: index the images of inventories matched before migration 13.
		// v2: leave out the kernel packages of images.
		version += "images/v2"
	}
	return auth.Hash(version)
}

// Downloads can take minutes. Do not hold the API's transaction while waiting
// for feeds. M1 stages the new files before publishing them.
func (s *Server) updateFeeds() {
	var ecosystems, optional []string
	err := s.transaction(s.ctx, func(q *request) {
		if job := q.one("SELECT value FROM settings WHERE key='pending_update'"); job != nil {
			check(json.Unmarshal([]byte(job["value"]), &ecosystems))
			q.set("update_status", "running")
			// A container can use a release that OSV does not know. That must
			// not keep the data of the servers from being updated.
			for _, eco := range q.extraEcosystems("extra_ecosystems") {
				if q.one("SELECT 1 AS x FROM hosts WHERE ecosystem=?", eco) == nil {
					optional = append(optional, eco)
				}
			}
		}
	})
	if err != nil || len(ecosystems) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Minute)
	defer cancel()
	result := "complete"
	if err := s.feeds.Update(ctx, &http.Client{Timeout: 15 * time.Minute}, ecosystems, optional...); err != nil {
		logf("cannot update the vulnerability data: %v", err)
		result = "failed"
	}
	s.transaction(s.ctx, func(q *request) {
		q.exec("DELETE FROM settings WHERE key='pending_update'")
		q.set("update_status", result)
		if result == "complete" {
			q.dataArrived(ecosystems)
		}
		q.audit("system", "api", "update-"+result, "vulndb")
	})
}

func (s *Server) worker() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		s.updateFeeds()
		var changed bool
		s.importMu.RLock()
		s.transaction(s.ctx, func(q *request) {
			version := q.matchVersion()
			if version == "" || q.one("SELECT value FROM settings WHERE key='matched_version'")["value"] == version {
				return
			}
			if q.one("SELECT id FROM hosts LIMIT 1") == nil {
				q.set("matched_version", version)
				return
			}
			changed = true
		})
		s.importMu.RUnlock()
		if changed && s.RematchAll(s.ctx) != nil {
			s.transaction(s.ctx, func(q *request) {
				q.set("rematch_error", "failed")
				q.audit("system", "api", "rematch-failed", "hosts")
			})
		}
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		case <-s.jobs:
		}
	}
}

// Send outside the database transaction. Only the target index and public
// event are queued. Replacing targets invalidates queued deliveries.
func (s *Server) deliver() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.send:
		case <-ticker.C:
		}
		for {
			var id string
			var target notify.Target
			var event notify.Event
			var attempts int64
			err := s.transaction(s.ctx, func(q *request) {
				r := q.one("SELECT * FROM deliveries WHERE retry_at<=? ORDER BY id LIMIT 1", q.now.Unix())
				if r == nil {
					return
				}
				id = r["id"]
				attempts = number(r["attempts"])
				target = q.settings().Targets[number(r["target"])]
				check(json.Unmarshal([]byte(r["event"]), &event))
				if event.Kind == notify.UrgentKind && !q.prepareOwnerMail(id, &target, &event) ||
					event.Kind == notify.ApprovalsKind && !q.prepareApprovals(&target, &event) ||
					(event.Kind == "new_urgent" || event.Kind == "past_due") && target.ForPeople() && !q.prepareFindings(id, &event) {
					q.exec("DELETE FROM deliveries WHERE id=?", id)
					target = notify.Target{}
				}
				if target.ForPeople() {
					event.Server = q.PublicURL
				}
			})
			if err != nil || id == "" {
				break
			}
			if target.Kind == "" {
				continue
			}
			ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
			deliveryErr := s.Notifier.Send(ctx, target, event)
			cancel()
			if deliveryErr != nil && s.ctx.Err() == nil {
				logf("notification %s (%s, %s) is tried again later: %v", id, target.Kind, event.Kind, deliveryErr)
			}
			if s.transaction(s.ctx, func(q *request) {
				if deliveryErr == nil {
					q.exec("DELETE FROM deliveries WHERE id=?", id)
					q.audit("system", "api", "delivered", "deliveries/"+id)
				} else {
					q.exec("UPDATE deliveries SET attempts=attempts+1,retry_at=? WHERE id=?", q.now.Unix()+(5<<min(attempts, 9)), id)
					q.audit("system", "api", "retry", "deliveries/"+id)
				}
			}) != nil {
				break
			}
		}
	}
}
