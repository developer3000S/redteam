package pipeline

import (
	"math"
	"strings"
)

// CVSS v3.1 base-score computation. This implements the official FIRST.org
// CVSS v3.1 base-metric formula so a finding's CVSSScore can be derived from (or
// checked against) its CVSSVector, rather than trusting a model to report both
// consistently. Structural validation lives in ValidateCVSSVector; this adds the
// numeric calculation on top of it.

// Metric weights from the CVSS v3.1 specification (section 7.4).
var (
	cvssAV = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	cvssAC = map[string]float64{"L": 0.77, "H": 0.44}
	cvssUI = map[string]float64{"N": 0.85, "R": 0.62}
	cvssIA = map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0} // C/I/A impact
	// Privileges Required depends on Scope.
	cvssPRUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvssPRChanged   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
)

// BaseScore computes the CVSS v3.1 base score (0.0-10.0) from a base vector. The
// bool is false when the vector is not a well-formed, complete CVSS v3.0/3.1
// base vector (same criteria as ValidateCVSSVector reporting no issues), in
// which case the score is 0. The value is rounded with the official CVSS
// "roundup" to one decimal place.
func BaseScore(vector string) (float64, bool) {
	// An empty vector is "valid" to ValidateCVSSVector (optional field) but has
	// no computable score, so reject it here.
	if strings.TrimSpace(vector) == "" || len(ValidateCVSSVector(vector)) != 0 {
		return 0, false
	}
	m := parseCVSSMetrics(vector)

	scopeChanged := m["S"] == "C"
	pr := cvssPRUnchanged[m["PR"]]
	if scopeChanged {
		pr = cvssPRChanged[m["PR"]]
	}

	// Impact Sub-Score.
	iss := 1 - (1-cvssIA[m["C"]])*(1-cvssIA[m["I"]])*(1-cvssIA[m["A"]])

	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}

	if impact <= 0 {
		return 0, true
	}

	exploitability := 8.22 * cvssAV[m["AV"]] * cvssAC[m["AC"]] * pr * cvssUI[m["UI"]]

	var raw float64
	if scopeChanged {
		raw = math.Min(1.08*(impact+exploitability), 10)
	} else {
		raw = math.Min(impact+exploitability, 10)
	}
	return cvssRoundup(raw), true
}

// parseCVSSMetrics extracts the base metric key/value pairs from a vector that
// ValidateCVSSVector has already accepted.
func parseCVSSMetrics(vector string) map[string]string {
	m := make(map[string]string, 8)
	for _, p := range strings.Split(strings.TrimSpace(vector), "/")[1:] {
		kv := strings.SplitN(p, ":", 2)
		if len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	return m
}

// cvssRoundup is the CVSS v3.1 "Roundup" function (spec appendix A): round up to
// one decimal place, implemented in integer arithmetic to avoid binary float
// rounding surprises.
func cvssRoundup(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return (math.Floor(float64(i)/10000.0) + 1) / 10.0
}
