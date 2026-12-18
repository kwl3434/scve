package server_test

import (
	"net/http"
	"testing"

	"github.com/kwl3434/scve/internal/agent"
)

// Four hosts, two teams, one user per role.
//
//	H1 debian12 team A    H2 rocky9 team B    H3 debian12 team B    H4 debian12 no owner team
//	alice remediator (team A), bob remediator (team B), audrey auditor
const (
	mH1 = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	mH2 = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	mH3 = "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3"
	mH4 = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"

	nH1 = "h1-debian.example.test"
	nH2 = "h2-rocky.example.test"
	nH3 = "h3-debian.example.test"
	nH4 = "h4-debian.example.test"
)

type fleet struct {
	e                  *env
	admin              *apiClient
	teamA, teamB       string
	alice, bob, audrey *apiClient
	pw                 map[string]string
	h1, h2, h3, h4     string
	cfg                map[string]agent.Config // by machine id
	fix                map[string]hostFixture  // by machine id
	name               map[string]string       // hostname by machine id
}

func newFleet(t *testing.T) *fleet {
	t.Helper()
	e := newEnv(t)
	f := &fleet{e: e, admin: e.admin(), pw: map[string]string{}, cfg: map[string]agent.Config{},
		fix:  map[string]hostFixture{mH1: debian12, mH2: rocky9, mH3: debian12, mH4: debian12},
		name: map[string]string{mH1: nH1, mH2: nH2, mH3: nH3, mH4: nH4}}
	f.teamA = f.admin.createTeam("team-a")
	f.teamB = f.admin.createTeam("team-b")
	f.pw["alice"] = f.admin.createUser("alice", "remediator", f.teamA)
	f.pw["bob"] = f.admin.createUser("bob", "remediator", f.teamB)
	f.pw["audrey"] = f.admin.createUser("audrey", "auditor")
	for _, m := range []string{mH1, mH2, mH3, mH4} {
		f.cfg[m] = e.enroll(f.admin, "")
		e.sendInventory(f.cfg[m], f.fix[m], m, f.name[m])
	}
	f.h1, f.h2 = f.admin.hostIDByMachine(mH1), f.admin.hostIDByMachine(mH2)
	f.h3, f.h4 = f.admin.hostIDByMachine(mH3), f.admin.hostIDByMachine(mH4)
	for id, team := range map[string]string{f.h1: f.teamA, f.h2: f.teamB, f.h3: f.teamB} {
		f.admin.want("PATCH", "/hosts/"+id, map[string]any{"owner_team_id": jsonID(team)}, http.StatusOK, http.StatusNoContent)
	}
	f.alice = e.login("alice", f.pw["alice"])
	f.bob = e.login("bob", f.pw["bob"])
	f.audrey = e.login("audrey", f.pw["audrey"])
	return f
}

// resend posts every host's fixture inventory again at the current clock.
func (f *fleet) resend(machineIDs ...string) {
	for _, m := range machineIDs {
		f.e.sendInventory(f.cfg[m], f.fix[m], m, f.name[m])
	}
}
