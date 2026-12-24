package jobsig_test

// The signed instruction for one deployment
// (.internal/spec/m6-manager-k8s.md, "Deployment job").

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/jobsig"
)

const (
	deployTx  = "20261219T090000Z-0a1b2c3d"
	deployDoc = `{"schema":"scve.deploy/v1","id":"` + specJobID + `","machine_id":"` + specMachineID + `",` +
		`"issued_at":"2026-12-19T10:00:00Z","not_after":"2026-12-19T10:15:00Z",` +
		`"action":"redeploy","namespace":"shop","kind":"deployment","name":"web","container":"app",` +
		`"expected":"registry.corp/web:1.4.1","image":"registry.corp/web:1.4.2","timeout":"10m","soak":"1m"}`
)

var deployNow = specIssuedAt.Add(time.Minute)

func readDeploy(t *testing.T, doc string) jobsig.Deploy {
	t.Helper()
	d, err := jobsig.ParseDeploy([]byte(doc))
	if err != nil {
		t.Fatalf("ParseDeploy: %v\n%s", err, doc)
	}
	return d
}

// undoOf changes a redeploy into the instruction that takes it back.
func undoOf(d *jobsig.Deploy) {
	d.Action, d.Tx, d.Expected, d.Image = "undo", deployTx, "registry.corp/web:1.4.2", ""
}

func TestDeployDocument(t *testing.T) {
	if jobsig.DeploySchema != "scve.deploy/v1" || jobsig.DeployStart != 15*time.Minute {
		t.Errorf("schema %q, may start for %s", jobsig.DeploySchema, jobsig.DeployStart)
	}
	d := readDeploy(t, deployDoc)
	if d.Schema != jobsig.DeploySchema || d.ID != specJobID || d.MachineID != specMachineID || !d.IssuedAt.Equal(specIssuedAt) || !d.NotAfter.Equal(specIssuedAt.Add(15*time.Minute)) {
		t.Errorf("head: %+v", d)
	}
	if got := strings.Join([]string{d.Action, d.Namespace, d.Kind, d.Name, d.Container, d.Expected, d.Image, d.Timeout, d.Soak, d.Tx}, " "); got != "redeploy shop deployment web app registry.corp/web:1.4.1 registry.corp/web:1.4.2 10m 1m " {
		t.Errorf("body: %q", got)
	}

	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*jobsig.Deploy){func(*jobsig.Deploy) {}, undoOf} {
		d := readDeploy(t, deployDoc)
		change(&d)
		doc, err := jobsig.EncodeDeploy(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := jobsig.Verify(pub, doc, jobsig.Sign(priv, doc)); err != nil {
			t.Error(err)
		}
		if got := readDeploy(t, string(doc)); !reflect.DeepEqual(got, d) {
			t.Errorf("%+v became %+v", d, got)
		}
		var keys map[string]any
		if err := json.Unmarshal(doc, &keys); err != nil {
			t.Fatal(err)
		}
		known := strings.Fields("schema id machine_id issued_at not_after action namespace kind name container expected image timeout soak tx")
		for k := range keys {
			if !slices.Contains(known, k) {
				t.Errorf("unknown key %q in %s", k, doc)
			}
		}
	}
}

// A patch job must never pass as a deployment, or the other way round.
func TestDeployAndJobAreApart(t *testing.T) {
	if _, err := jobsig.Parse([]byte(deployDoc)); err == nil || jobsig.Reason(err) != jobsig.ReasonMalformed {
		t.Errorf("a deployment read as a job: %v", err)
	}
	if _, err := jobsig.ParseDeploy([]byte(specDoc)); err == nil || jobsig.Reason(err) != jobsig.ReasonMalformed {
		t.Errorf("a job read as a deployment: %v", err)
	}
	// Only the schema is wrong: every key is a known one.
	for _, schema := range []string{jobsig.Schema, "scve.deploy/v2", ""} {
		d, err := jobsig.ParseDeploy([]byte(strings.Replace(deployDoc, "scve.deploy/v1", schema, 1)))
		if err == nil {
			err = jobsig.CheckDeploy(d, specMachineID, deployNow, nil)
		}
		if err == nil || jobsig.Reason(err) != jobsig.ReasonSchema {
			t.Errorf("schema %q: %v", schema, err)
		}
	}
	j := mustParse(t, specDoc)
	j.Schema = jobsig.DeploySchema
	if err := jobsig.Check(j, specMachineID, specNow, nil); err == nil || jobsig.Reason(err) != jobsig.ReasonSchema {
		t.Errorf("a job with the schema of a deployment: %v", err)
	}
}

func TestParseDeployIsStrict(t *testing.T) {
	add := func(s string) string { return strings.TrimSuffix(deployDoc, "}") + "," + s + "}" }
	for _, doc := range []string{
		"", "null", "[]", `"x"`, "{", "[" + deployDoc + "]", deployDoc + " x", deployDoc + "{}",
		add(`"plan":1`),
		add(`"targets":[]`),
		add(`"Image":"evil:1"`),
		add(`"image":"evil:1"`),
		add(`"extra":true`),
		add(`"repair":null`),
		add(`"repair":"yes"`),
		add(`"soak":null`),
		strings.Replace(deployDoc, `"image":"`, `"image":null,"x":"`, 1),
		strings.Replace(deployDoc, `"image"`, `"Image"`, 1),
		strings.Replace(deployDoc, `"machine_id"`, `"Machine_ID"`, 1),
	} {
		if _, err := jobsig.ParseDeploy([]byte(doc)); err == nil || jobsig.Reason(err) != jobsig.ReasonMalformed {
			t.Errorf("%v for %s", err, doc)
		}
	}
}

func TestCheckDeployAccepts(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*jobsig.Deploy)
	}{
		{"another image", func(*jobsig.Deploy) {}},
		{"the same tag again", func(d *jobsig.Deploy) { d.Image = "" }},
		{"undo", undoOf},
		{"statefulset", func(d *jobsig.Deploy) { d.Kind = "statefulset" }},
		{"daemonset", func(d *jobsig.Deploy) { d.Kind = "daemonset" }},
		{"image by digest", func(d *jobsig.Deploy) { d.Image = "reg:5000/web@sha256:" + strings.Repeat("a", 64) }},
		{"shortest", func(d *jobsig.Deploy) { d.Timeout, d.Soak = "1m", "0s" }},
		{"longest", func(d *jobsig.Deploy) { d.Timeout, d.Soak = "60m", "60m" }},
		{"repair", func(d *jobsig.Deploy) { d.Repair = true }},
		{"in hours", func(d *jobsig.Deploy) { d.Timeout, d.Soak = "1h0m0s", "1h" }},
	} {
		d := readDeploy(t, deployDoc)
		c.change(&d)
		if err := jobsig.CheckDeploy(d, specMachineID, deployNow, map[string]bool{"other": true}); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestCheckDeployTimes(t *testing.T) {
	end := specIssuedAt.Add(jobsig.DeployStart)
	for _, c := range []struct {
		name string
		now  time.Time
		why  string
	}{
		{"just issued", specIssuedAt, ""},
		{"last second", end.Add(-time.Second), ""},
		{"exactly at the end", end, jobsig.ReasonExpired},
		{"later", end.Add(time.Hour), jobsig.ReasonExpired},
		{"clock 5 minutes behind", specIssuedAt.Add(-jobsig.MaxSkew), ""},
		{"clock further behind", specIssuedAt.Add(-jobsig.MaxSkew - time.Second), jobsig.ReasonNotYet},
	} {
		err := jobsig.CheckDeploy(readDeploy(t, deployDoc), specMachineID, c.now, nil)
		if (err != nil) != (c.why != "") || err != nil && jobsig.Reason(err) != c.why {
			t.Errorf("%s: %v, want %q", c.name, err, c.why)
		}
	}
	for _, life := range []time.Duration{-time.Minute, 0, jobsig.DeployStart + time.Second, 24 * time.Hour} {
		d := readDeploy(t, deployDoc)
		d.NotAfter = d.IssuedAt.Add(life)
		if err := jobsig.CheckDeploy(d, specMachineID, specIssuedAt.Add(-2*time.Minute), nil); err == nil || jobsig.Reason(err) != jobsig.ReasonLifetime {
			t.Errorf("may start for %s: %v", life, err)
		}
	}
}

func TestCheckDeployRefuses(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*jobsig.Deploy)
	}{
		{"no ID", func(d *jobsig.Deploy) { d.ID = "" }},
		{"a path as ID", func(d *jobsig.Deploy) { d.ID = "../../../../etc/passwd0123456789" }},
		{"no action", func(d *jobsig.Deploy) { d.Action = "" }},
		{"another action", func(d *jobsig.Deploy) { d.Action = "delete" }},
		{"no namespace", func(d *jobsig.Deploy) { d.Namespace = "" }},
		{"option as namespace", func(d *jobsig.Deploy) { d.Namespace = "--all" }},
		{"another kind", func(d *jobsig.Deploy) { d.Kind = "pod" }},
		{"no kind", func(d *jobsig.Deploy) { d.Kind = "" }},
		{"no name", func(d *jobsig.Deploy) { d.Name = "" }},
		{"option as name", func(d *jobsig.Deploy) { d.Name = "--all" }},
		{"name with a space", func(d *jobsig.Deploy) { d.Name = "web x" }},
		{"no container", func(d *jobsig.Deploy) { d.Container = "" }},
		{"nothing expected", func(d *jobsig.Deploy) { d.Expected = "" }},
		{"image with a space", func(d *jobsig.Deploy) { d.Image = "web:2 --all" }},
		{"option as image", func(d *jobsig.Deploy) { d.Image = "--all" }},
		{"no timeout", func(d *jobsig.Deploy) { d.Timeout = "" }},
		{"short timeout", func(d *jobsig.Deploy) { d.Timeout = "59s" }},
		{"long timeout", func(d *jobsig.Deploy) { d.Timeout = "60m1s" }},
		{"timeout in words", func(d *jobsig.Deploy) { d.Timeout = "soon" }},
		{"no soak", func(d *jobsig.Deploy) { d.Soak = "" }},
		{"negative soak", func(d *jobsig.Deploy) { d.Soak = "-1s" }},
		{"long soak", func(d *jobsig.Deploy) { d.Soak = "61m" }},
		{"undo without a journal", func(d *jobsig.Deploy) { undoOf(d); d.Tx = "" }},
		{"undo with a path", func(d *jobsig.Deploy) { undoOf(d); d.Tx = "../../x" }},
		{"undo as a repair", func(d *jobsig.Deploy) { undoOf(d); d.Repair = true }},
		{"undo with an image", func(d *jobsig.Deploy) { undoOf(d); d.Image = "web:3" }},
	} {
		d := readDeploy(t, deployDoc)
		c.change(&d)
		// The person who waits has to hear of it.
		if err := jobsig.CheckDeploy(d, specMachineID, deployNow, nil); err == nil || jobsig.Silent(err) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	d := readDeploy(t, deployDoc)
	if err := jobsig.CheckDeploy(d, specMachineID, deployNow, map[string]bool{specJobID: true}); err == nil || jobsig.Reason(err) != jobsig.ReasonReplayed {
		t.Errorf("seen before: %v", err)
	}
	// Another machine is only logged, whatever else is wrong.
	d.Schema = "scve.deploy/v9"
	for _, machine := range []string{"other-machine", ""} {
		if err := jobsig.CheckDeploy(d, machine, deployNow, nil); err == nil || !jobsig.Silent(err) {
			t.Errorf("machine %q: %v", machine, err)
		}
	}
}

// Agents before v0.9 refuse a repair instead of reading it as an ordinary
// deployment, and an ordinary one looks as it did for them.
func TestRepairIsOnlyWrittenWhenAsked(t *testing.T) {
	d := readDeploy(t, deployDoc)
	plain, err := jobsig.EncodeDeploy(d)
	if err != nil || strings.Contains(string(plain), "repair") {
		t.Errorf("%s, %v", plain, err)
	}
	d.Repair = true
	doc, err := jobsig.EncodeDeploy(d)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := jobsig.ParseDeploy(doc); err != nil || !got.Repair {
		t.Errorf("%s: %+v, %v", doc, got, err)
	}
}
