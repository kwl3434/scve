package match

import (
	"math"
	"strings"
)

// FIRST CVSS-B 4.0 interpolation, with threat and environmental metrics
// left at their base defaults. https://www.first.org/cvss/v4.0/specification-document
// Numeric reference data: https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/cvss_lookup.js
// Rows combine EQ1 and EQ2. Each EQ3 row has EQ4=1 and EQ4=2 cells.
// A cell gives the score and nearest lower EQ3/EQ6 score, in tenths.
var base4 = [6][3][2]struct{ top, lower float64 }{
	{{{100, 96}, {93, 90}}, {{93, 92}, {88, 80}}, {{79, 0}, {69, 0}}}, // EQ1=0, EQ2=0
	{{{95, 92}, {92, 84}}, {{92, 82}, {84, 70}}, {{71, 0}, {63, 0}}},  // EQ1=0, EQ2=1
	{{{94, 89}, {87, 75}}, {{86, 76}, {72, 57}}, {{65, 0}, {53, 0}}},  // EQ1=1, EQ2=0
	{{{90, 77}, {77, 66}}, {{74, 59}, {61, 52}}, {{58, 0}, {23, 0}}},  // EQ1=1, EQ2=1
	{{{86, 74}, {70, 54}}, {{72, 57}, {53, 36}}, {{47, 0}, {24, 0}}},  // EQ1=2, EQ2=0
	{{{73, 61}, {54, 46}}, {{61, 51}, {46, 18}}, {{24, 0}, {10, 0}}},  // EQ1=2, EQ2=1
}

func v4(m map[string]string) float64 {
	level := func(key, choices string) int {
		if len(m[key]) != 1 {
			return -1
		}
		return strings.Index(choices, m[key])
	}
	av, pr, ui := level("AV", "NALP"), level("PR", "NLH"), level("UI", "NPA")
	ac, at := level("AC", "LH"), level("AT", "NP")
	vc, vi, va := level("VC", "HLN"), level("VI", "HLN"), level("VA", "HLN")
	sc, si, sa := level("SC", "HLN"), level("SI", "HLN"), level("SA", "HLN")
	if min(av, pr, ui, ac, at, vc, vi, va, sc, si, sa) < 0 || vc+vi+va+sc+si+sa == 12 {
		return 0
	}
	access := 0
	if av == 3 || min(av, pr, ui) > 0 {
		access = 2
	} else if av+pr+ui > 0 {
		access = 1
	}
	complexity := min(1, ac+at)
	impact := 0
	if min(vc, vi, va) > 0 {
		impact = 2
	} else if vc+vi > 0 {
		impact = 1
	}
	subsequent := min(1, sc, si, sa)
	row := 2*access + complexity
	cell := base4[row][impact][subsequent]
	// EQ5 always has a lower neighbor, at zero distance from its maximum.
	count, distance := 1.0, 0.0
	// Preserve FIRST's operation order and decimal levels. Working in
	// integer tenths until the final rounding changes half-way cases.
	// https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/cvss_score.js
	top := cell.top / 10
	add := func(lower, delta float64, depth int) {
		count++
		distance += (top - lower/10) * (delta / (float64(depth) * 0.1))
	}
	levels := [...]float64{0, .1, .2, .3}
	// FIRST selects the first dominating maximum in metric order.
	// https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/max_composed.js
	delta := func(group, x, y, z int) float64 {
		a, b, c := levels[x], levels[y], levels[z]
		if group == 1 {
			switch {
			case x > 0:
				a -= .1
			case y > 0:
				b -= .1
			default:
				c -= .1
			}
		}
		return a + b + c
	}
	if access < 2 {
		add(base4[row+2][impact][subsequent].top, delta(access, av, pr, ui), 1+3*access)
	}
	if complexity == 0 {
		add(base4[row+1][impact][subsequent].top, 0, 1)
	}
	if impact < 2 {
		add(cell.lower, delta(impact, vc, vi, va), 7+impact)
	}
	if subsequent == 0 {
		add(base4[row][impact][1].top, (levels[sc+1]-.1)+(levels[si+1]-.1)+(levels[sa+1]-.1), 5)
	}
	return math.Round((top-distance/count)*10) / 10
}
