// Package finding defines the shared finding vocabulary used by every subclean
// check and rendered by the report package.
package finding

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Severity ranks how exploitable a finding is. Higher values are worse.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// String returns the lowercase severity name ("info" … "critical").
func (s Severity) String() string {
	if s < Info || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// MarshalJSON encodes the severity as its lowercase name so reports stay
// readable for humans and jq alike.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON accepts either the lowercase name or its numeric rank.
func (s *Severity) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err == nil {
		parsed, ok := ParseSeverity(name)
		if !ok {
			return fmt.Errorf("finding: unknown severity %q", name)
		}
		*s = parsed
		return nil
	}
	var rank int
	if err := json.Unmarshal(data, &rank); err != nil {
		return fmt.Errorf("finding: invalid severity: %w", err)
	}
	if rank < int(Info) || rank > int(Critical) {
		return fmt.Errorf("finding: severity %d out of range", rank)
	}
	*s = Severity(rank)
	return nil
}

// ParseSeverity parses a severity name case-insensitively.
func ParseSeverity(name string) (Severity, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for i, candidate := range severityNames {
		if candidate == name {
			return Severity(i), true
		}
	}
	return Info, false
}

// Finding is one concrete security or hygiene observation.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
}

// Sort orders findings from most to least severe, then by code and title so
// output is deterministic.
func Sort(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
}

// MaxSeverity returns the highest severity in findings, or Info for an empty
// slice.
func MaxSeverity(findings []Finding) Severity {
	maxSev := Info
	for _, f := range findings {
		if f.Severity > maxSev {
			maxSev = f.Severity
		}
	}
	return maxSev
}
