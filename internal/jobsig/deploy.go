package jobsig

import (
	"encoding/json"
	"time"

	"github.com/kwl3434/scve/internal/kube"
)

const (
	DeploySchema = "scve.deploy/v1"
	DeployStart  = 15 * time.Minute
)

// Deploy is signed and verified over the original bytes, like Job.
type Deploy struct {
	Schema    string    `json:"schema"`
	ID        string    `json:"id"`
	MachineID string    `json:"machine_id"`
	IssuedAt  time.Time `json:"issued_at"`
	NotAfter  time.Time `json:"not_after"`
	Action    string    `json:"action"`
	Namespace string    `json:"namespace"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Container string    `json:"container"`
	Expected  string    `json:"expected"`
	Image     string    `json:"image"`
	Timeout   string    `json:"timeout"`
	Soak      string    `json:"soak"`
	Tx        string    `json:"tx,omitempty"`
	// Repair: a person accepted that the workload is not healthy now. An
	// agent that does not know this field refuses the document.
	Repair bool `json:"repair,omitempty"`
}

var deployKeys = map[string]bool{
	"schema": true, "id": true, "machine_id": true, "issued_at": true, "not_after": true,
	"action": true, "namespace": true, "kind": true, "name": true, "container": true,
	"expected": true, "image": true, "timeout": true, "soak": true, "tx": true, "repair": true,
}

func EncodeDeploy(d Deploy) ([]byte, error) { return json.Marshal(d) }

func ParseDeploy(doc []byte) (Deploy, error) {
	var d Deploy
	if err := DecodeStrict(doc, &d, deployKeys); err != nil {
		return Deploy{}, &Error{Key: ReasonMalformed, Detail: err.Error()}
	}
	// A missing or null image must not ask for a restart by accident.
	var fields map[string]any
	if json.Unmarshal(doc, &fields) != nil || d.Action == "redeploy" && fields["image"] == nil {
		return Deploy{}, &Error{Key: ReasonMalformed}
	}
	for _, v := range fields {
		if v == nil {
			return Deploy{}, &Error{Key: ReasonMalformed}
		}
	}
	return d, nil
}

// CheckDeploy limits the start of a deployment. Recovery may take place
// long after that window has closed.
func CheckDeploy(d Deploy, machineID string, now time.Time, seen map[string]bool) error {
	switch {
	case machineID == "" || d.MachineID != machineID:
		return &Error{Key: ReasonMachine}
	case d.Schema != DeploySchema:
		return &Error{Key: ReasonSchema}
	case !ValidID(d.ID):
		return &Error{Key: ReasonID}
	case seen[d.ID]:
		return &Error{Key: ReasonReplayed}
	case d.IssuedAt.IsZero() || !d.NotAfter.Equal(d.IssuedAt.Add(DeployStart)):
		return &Error{Key: ReasonLifetime}
	case d.IssuedAt.After(now.Add(MaxSkew)):
		return &Error{Key: ReasonNotYet}
	case !now.Before(d.NotAfter):
		return &Error{Key: ReasonExpired}
	}
	if !kube.ValidWorkload(d.Namespace, d.Kind, d.Name, d.Container) || !kube.ValidImage(d.Expected) {
		return fail(ReasonMalformed, "invalid workload or expected image")
	}
	switch d.Action {
	case "redeploy":
		if d.Tx != "" || d.Image != "" && !kube.ValidImage(d.Image) {
			return fail(ReasonMalformed, "invalid redeploy")
		}
	case "undo":
		if !kube.ValidTxID(d.Tx) || d.Image != "" || d.Repair {
			return fail(ReasonMalformed, "invalid undo")
		}
	default:
		return fail(ReasonMalformed, "unknown deployment action")
	}
	timeout, err := time.ParseDuration(d.Timeout)
	if err != nil || timeout < time.Minute || timeout > time.Hour {
		return fail(ReasonMalformed, "invalid deployment timeout")
	}
	if soak, err := SoakDuration(d.Soak); err != nil || soak > time.Hour {
		return fail(ReasonMalformed, "invalid deployment soak time")
	}
	return nil
}
