// Package report renders audit results either as high-density monochrome
// terminal tables or as machine-readable JSON.
package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/queaxtra/subclean/internal/audit"
	"github.com/queaxtra/subclean/internal/discover"
)

// GradeOrder is the canonical order of letter grades in summaries.
var GradeOrder = []string{"A+", "A", "B", "C", "D", "F"}

// Summary aggregates counts across all scanned targets.
type Summary struct {
	Targets    int            `json:"targets"`
	Vulnerable int            `json:"vulnerable"`
	Clean      int            `json:"clean"`
	Errored    int            `json:"errored"`
	Canceled   int            `json:"canceled"`
	Grades     map[string]int `json:"grades"`
	DurationMs int64          `json:"duration_ms"`
}

// Document is the top-level JSON payload emitted by --json.
type Document struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Summary     Summary        `json:"summary"`
	Results     []audit.Result `json:"results"`
}

// Build assembles a Document and its summary counts. Results are kept in the
// order given (input order for batch scans).
func Build(version string, now time.Time, elapsed time.Duration, results []audit.Result) Document {
	if results == nil {
		results = []audit.Result{}
	}
	sum := Summary{
		Targets: len(results),
		Grades:  make(map[string]int, len(GradeOrder)),
	}
	for _, g := range GradeOrder {
		sum.Grades[g] = 0
	}
	for _, r := range results {
		if len(r.Errors) > 0 && !r.Canceled {
			sum.Errored++
		}
		switch {
		case r.Canceled:
			sum.Canceled++
		case r.Vulnerable:
			sum.Vulnerable++
		case len(r.Errors) == 0:
			sum.Clean++
		}
		if r.Score != "" {
			sum.Grades[r.Score]++
		}
	}
	if elapsed <= 0 {
		for _, r := range results {
			elapsed += time.Duration(r.DurationMs) * time.Millisecond
		}
	}
	sum.DurationMs = elapsed.Milliseconds()
	return Document{
		Tool:        "subclean",
		Version:     version,
		GeneratedAt: now.UTC(),
		Summary:     sum,
		Results:     results,
	}
}

// WriteJSON encodes doc as indented JSON without HTML escaping.
func WriteJSON(w io.Writer, doc Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// DiscoverResult is the discovery outcome for one target domain.
type DiscoverResult struct {
	Domain     string          `json:"domain"`
	Source     string          `json:"source,omitempty"`
	Subdomains []string        `json:"subdomains"`
	Stats      *discover.Stats `json:"stats,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// DiscoverDocument is the top-level JSON payload for the discover command.
type DiscoverDocument struct {
	Tool        string           `json:"tool"`
	Version     string           `json:"version"`
	GeneratedAt time.Time        `json:"generated_at"`
	Results     []DiscoverResult `json:"results"`
}

// BuildDiscover assembles a DiscoverDocument and normalizes nil lists to [].
func BuildDiscover(version string, now time.Time, results []DiscoverResult) DiscoverDocument {
	if results == nil {
		results = []DiscoverResult{}
	}
	for i := range results {
		if results[i].Subdomains == nil {
			results[i].Subdomains = []string{}
		}
	}
	return DiscoverDocument{
		Tool:        "subclean",
		Version:     version,
		GeneratedAt: now.UTC(),
		Results:     results,
	}
}

// WriteDiscoverJSON encodes doc as indented JSON without HTML escaping.
func WriteDiscoverJSON(w io.Writer, doc DiscoverDocument) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}
