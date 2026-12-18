package match

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/kwl3434/scve/internal/vulndb"
)

func baseScore(severity []vulndb.Severity, extra json.RawMessage) float64 {
	var result float64
	for _, s := range severity {
		if strings.HasPrefix(s.Type, "CVSS") {
			result = max(result, CVSSBaseScore(s.Score))
		}
	}
	if len(extra) > 0 {
		var fields map[string]json.RawMessage
		if json.Unmarshal(extra, &fields) == nil {
			for _, k := range []string{"cvss", "cvss_score", "cvss_base_score", "cvss_v3", "cvss3_score", "cvss_v3_score"} {
				if value, ok := fields[k]; ok {
					result = max(result, CVSSBaseScore(strings.Trim(string(value), "\"")))
				}
			}
		}
	}
	return result
}

// CVSSBaseScore reads an OSV numeric score or computes a vector's base score.
func CVSSBaseScore(vector string) float64 {
	if n, err := strconv.ParseFloat(vector, 64); err == nil && n >= 0 && n <= 10 {
		return n
	}
	metrics := map[string]string{}
	for part := range strings.SplitSeq(strings.Trim(vector, "()"), "/") {
		k, v, _ := strings.Cut(part, ":")
		metrics[k] = v
	}
	if metrics["CVSS"] == "4.0" {
		return v4(metrics)
	}
	if metrics["Au"] != "" {
		return v2(metrics)
	}
	if metrics["CVSS"] != "3.1" && metrics["CVSS"] != "3.0" {
		return 0
	}
	return v3(metrics)
}

// FIRST base equations: https://www.first.org/cvss/v3.1/specification-document
func v3(m map[string]string) float64 {
	changed := m["S"] == "C"
	if !changed && m["S"] != "U" {
		return 0
	}
	av := map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
	ac := map[string]float64{"L": .77, "H": .44}[m["AC"]]
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}[m["PR"]]
	if changed {
		pr = map[string]float64{"N": .85, "L": .68, "H": .50}[m["PR"]]
	}
	ui := map[string]float64{"N": .85, "R": .62}[m["UI"]]
	exploit := 8.22 * av * ac * pr * ui
	if exploit == 0 {
		return 0
	}
	weight := map[string]float64{"N": 0, "L": .22, "H": .56}
	iss := 1 - (1-weight[m["C"]])*(1-weight[m["I"]])*(1-weight[m["A"]])
	impact, factor := 6.42*iss, 1.0
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
		factor = 1.08
	}
	if impact <= 0 {
		return 0
	}
	raw := min(10, factor*(impact+exploit))
	return math.Ceil(math.Round(raw*1e5)/1e4) / 10
}

// https://www.first.org/cvss/v2/guide
func v2(m map[string]string) float64 {
	av := map[string]float64{"N": 1, "A": .646, "L": .395}[m["AV"]]
	ac := map[string]float64{"L": .71, "M": .61, "H": .35}[m["AC"]]
	au := map[string]float64{"N": .704, "S": .56, "M": .45}[m["Au"]]
	weight := map[string]float64{"N": 0, "P": .275, "C": .660}
	impact := 10.41 * (1 - (1-weight[m["C"]])*(1-weight[m["I"]])*(1-weight[m["A"]]))
	if impact == 0 {
		return 0
	}
	return math.Round(max(0, .6*impact+.4*20*av*ac*au-1.5)*1.176*10) / 10
}
