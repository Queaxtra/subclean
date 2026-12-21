package test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/queaxtra/subclean/internal/audit"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/mailsec"
	"github.com/queaxtra/subclean/internal/rdap"
	"github.com/queaxtra/subclean/internal/report"
	"github.com/queaxtra/subclean/internal/takeover"
	"github.com/queaxtra/subclean/internal/zonexfr"
)

var reportNow = time.Date(2026, 12, 21, 21, 0, 0, 0, time.UTC)

func timePtr(t time.Time) *time.Time { return &t }
func intPtr(i int) *int              { return &i }

func sampleVulnerableResult() audit.Result {
	expires := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	takeoverFinding := finding.Finding{
		Code: "takeover.fingerprint", Severity: finding.Critical,
		Title:  "Subdomain takeover: vuln.example.test serves an unclaimed Vercel resource",
		Detail: "CNAME → unclaimed.vercel-dns.com;\nHTTP 404 matched a Vercel fingerprint",
	}
	dmarcFinding := finding.Finding{
		Code: "mailsec.dmarc_none", Severity: finding.High,
		Title: "DMARC policy p=none only monitors; spoofed mail is still delivered",
	}
	rdapFinding := finding.Finding{
		Code: "rdap.expiring_soon", Severity: finding.High,
		Title: "Domain registration expires in 15 day(s) on 2027-01-05",
	}
	findings := []finding.Finding{takeoverFinding, dmarcFinding, rdapFinding}
	finding.Sort(findings)
	return audit.Result{
		Domain: "vuln.example.test", Score: "F", Points: 25, Vulnerable: true, DurationMs: 123,
		Findings: findings,
		Takeover: &takeover.Result{
			Host:   "vuln.example.test",
			Chain:  []string{"sub.example.test", "unclaimed.vercel-dns.com"},
			Target: "unclaimed.vercel-dns.com", Provider: "Vercel", TargetResolved: true,
			ProbeURL: "https://unclaimed.vercel-dns.com/", ProbeStatus: 404,
			FingerprintMatched: true, Vulnerable: true,
			Findings: []finding.Finding{takeoverFinding},
		},
		Mail: &mailsec.Result{
			Domain: "vuln.example.test",
			SPF:    &mailsec.SPF{Record: "v=spf1 include:_spf.example.net -all", Valid: true, All: true, AllQualifier: "-", Lookups: 1},
			DMARC:  &mailsec.DMARC{Record: "v=DMARC1; p=none", Valid: true, Policy: "none", EffectivePolicy: "none", Pct: 100},
			DKIM: &mailsec.DKIM{SourceDomain: "vuln.example.test", SelectorsProbed: 2, Selectors: []mailsec.DKIMSelector{
				{Selector: "google", KeyType: "rsa", KeyBits: 2048, Valid: true},
			}},
			Findings: []finding.Finding{dmarcFinding},
		},
		ZoneXFR: &zonexfr.Result{
			Domain: "vuln.example.test",
			Nameservers: []zonexfr.NSResult{
				{Host: "ns1.example.test", Address: "203.0.113.53:53", Reachable: true, RCode: "REFUSED"},
				{Host: "ns2.example.test", Address: "203.0.113.54:53", Reachable: true, RCode: "REFUSED"},
			},
		},
		RDAP: &rdap.Registration{
			Domain: "vuln.example.test", Source: "rdap", Found: true,
			Registrar: "Example Registrar, Inc.", Statuses: []string{"clientTransferProhibited"},
			Expires: timePtr(expires), DaysLeft: intPtr(15),
			Findings: []finding.Finding{rdapFinding},
		},
	}
}

func sampleCleanResult() audit.Result {
	far := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	return audit.Result{
		Domain: "clean.example.test", Score: "A+", Points: 100, Vulnerable: false, DurationMs: 80,
		Findings: []finding.Finding{},
		Takeover: &takeover.Result{Host: "clean.example.test"},
		Mail: &mailsec.Result{
			Domain: "clean.example.test",
			SPF:    &mailsec.SPF{Record: "v=spf1 -all", Valid: true, All: true, AllQualifier: "-"},
			DMARC:  &mailsec.DMARC{Record: "v=DMARC1; p=reject; rua=mailto:d@clean.example.test", Valid: true, Policy: "reject", EffectivePolicy: "reject", Pct: 100, RUA: []string{"mailto:d@clean.example.test"}},
			DKIM: &mailsec.DKIM{SourceDomain: "clean.example.test", SelectorsProbed: 2, Selectors: []mailsec.DKIMSelector{
				{Selector: "google", KeyType: "rsa", KeyBits: 2048, Valid: true},
			}},
		},
		ZoneXFR: &zonexfr.Result{
			Domain:      "clean.example.test",
			Nameservers: []zonexfr.NSResult{{Host: "ns1.clean.example.test", Reachable: true, RCode: "REFUSED"}},
		},
		RDAP: &rdap.Registration{
			Domain: "clean.example.test", Source: "rdap", Found: true,
			Registrar: "Example Registrar, Inc.", Expires: timePtr(far), DaysLeft: intPtr(376),
		},
	}
}

func sampleCanceledResult() audit.Result {
	return audit.Result{
		Domain: "canceled.example.test", Canceled: true,
		Findings: []finding.Finding{},
		Errors:   map[string]string{"scan": "context canceled"},
	}
}

func sampleErroredResult() audit.Result {
	low := finding.Finding{Code: "mailsec.spf_softfail", Severity: finding.Low, Title: "SPF ends with ~all (softfail)"}
	return audit.Result{
		Domain: "incomplete.example.test", Score: "A", Points: 97, DurationMs: 40,
		Findings: []finding.Finding{low},
		Errors:   map[string]string{"rdap": "rdap: registry unreachable"},
	}
}

// assertTablesAligned verifies every table line (borders and cells) has the
// same display width within each contiguous table.
func assertTablesAligned(t *testing.T, out string) {
	t.Helper()
	var tableWidth int
	inTable := false
	for i, line := range strings.Split(out, "\n") {
		isBorder := strings.HasPrefix(line, "┌") || strings.HasPrefix(line, "├") || strings.HasPrefix(line, "└")
		isRow := strings.HasPrefix(line, "│")
		if !isBorder && !isRow {
			inTable = false
			tableWidth = 0
			continue
		}
		width := utf8.RuneCountInString(line)
		if !inTable {
			inTable = true
			tableWidth = width
			if !strings.HasPrefix(line, "┌") {
				t.Errorf("line %d: table must start with a top border, got %q", i, line)
			}
			continue
		}
		if width != tableWidth {
			t.Errorf("line %d: table width = %d runes, want %d: %q", i, width, tableWidth, line)
		}
		if strings.HasPrefix(line, "└") {
			inTable = false
		}
	}
}

func TestReportJSON(t *testing.T) {
	results := []audit.Result{sampleVulnerableResult(), sampleCleanResult(), sampleCanceledResult(), sampleErroredResult()}
	doc := report.Build("1.2.3", reportNow, 1500*time.Millisecond, results)
	if doc.Summary.Targets != 4 || doc.Summary.Vulnerable != 1 || doc.Summary.Clean != 1 || doc.Summary.Errored != 1 || doc.Summary.Canceled != 1 {
		t.Errorf("unexpected summary: %+v", doc.Summary)
	}
	if doc.Summary.DurationMs != 1500 {
		t.Errorf("DurationMs = %d, want 1500", doc.Summary.DurationMs)
	}
	wantGrades := map[string]int{"A+": 1, "A": 1, "B": 0, "C": 0, "D": 0, "F": 1}
	for g, want := range wantGrades {
		if doc.Summary.Grades[g] != want {
			t.Errorf("grades[%s] = %d, want %d", g, doc.Summary.Grades[g], want)
		}
	}

	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, doc); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	// Severities must be readable strings on the wire.
	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if raw["tool"] != "subclean" || raw["version"] != "1.2.3" {
		t.Errorf("tool/version = %v/%v", raw["tool"], raw["version"])
	}
	rawResults := raw["results"].([]any)
	rawFindings := rawResults[0].(map[string]any)["findings"].([]any)
	if sev := rawFindings[0].(map[string]any)["severity"]; sev != "critical" {
		t.Errorf("first finding severity on the wire = %v, want \"critical\"", sev)
	}

	// The document round-trips into typed structs.
	var decoded report.Document
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if len(decoded.Results) != 4 || decoded.Results[0].Domain != "vuln.example.test" {
		t.Fatalf("decoded results = %+v", decoded.Results)
	}
	if decoded.Results[0].Findings[0].Severity != finding.Critical {
		t.Errorf("severity round-trip = %v, want critical", decoded.Results[0].Findings[0].Severity)
	}
	if decoded.Results[1].Score != "A+" || decoded.Results[1].Vulnerable {
		t.Errorf("clean result round-trip = %+v", decoded.Results[1])
	}
	if !decoded.Results[2].Canceled || decoded.Results[2].Score != "" {
		t.Errorf("canceled result round-trip = %+v", decoded.Results[2])
	}
	if decoded.GeneratedAt != reportNow.UTC() {
		t.Errorf("GeneratedAt = %v, want %v", decoded.GeneratedAt, reportNow.UTC())
	}
}

func TestReportJSONEmptyResultsIsArray(t *testing.T) {
	doc := report.Build("dev", reportNow, 0, nil)
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, doc); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("empty results must encode as [], got:\n%s", buf.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	grades := raw["summary"].(map[string]any)["grades"].(map[string]any)
	for _, g := range report.GradeOrder {
		if _, ok := grades[g]; !ok {
			t.Errorf("grades map is missing key %q", g)
		}
	}
}

func TestReportTextSingle(t *testing.T) {
	doc := report.Build("1.2.3", reportNow, 900*time.Millisecond, []audit.Result{sampleVulnerableResult()})
	var buf bytes.Buffer
	if err := report.WriteText(&buf, doc); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"subclean v1.2.3",
		"1 target ",
		"1 vulnerable",
		"900ms",
		"2026-12-21 21:00 UTC",
		"vuln.example.test · F (25/100) · VULNERABLE",
		"┌", "┬", "┐", "├", "┼", "┤", "└", "┴", "┘", "│",
		"│ CHECK", "│ STATUS", "│ DETAIL",
		"Takeover", "FAIL", "CNAME → sub.example.test → unclaimed.vercel-dns.com (Ve…",
		"SPF", "PASS", "v=spf1 include:_spf.example.net -all (1 DNS lookup)",
		"DMARC", "p=none",
		"DKIM", "google (rsa 2048)",
		"Zone transfer", "2/2 nameserver(s) answered, no open transfer",
		"Registration", "expires 2027-01-05 (15 days left), Example Registrar, I…",
		"Findings:",
		"CRITICAL", "takeover.fingerprint",
		"HIGH", "mailsec.dmarc_none",
		"HTTP 404 matched a Vercel fingerprint",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output missing %q\n---\n%s\n---", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("terminal output must be monochrome: found ANSI escape sequences")
	}
	assertTablesAligned(t, out)
}

func TestReportTextBatch(t *testing.T) {
	results := []audit.Result{sampleVulnerableResult(), sampleCleanResult(), sampleCanceledResult(), sampleErroredResult()}
	doc := report.Build("1.2.3", reportNow, 2*time.Second, results)
	var buf bytes.Buffer
	if err := report.WriteText(&buf, doc); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"subclean v1.2.3",
		"4 targets",
		"1 vulnerable",
		"1 with check errors",
		"1 canceled",
		"2.00s",
		"DOMAIN", "SCORE", "PTS", "CR", "HI", "ME", "LO", "TOP FINDING",
		"CANCELED",
		"vuln.example.test · F (25/100) · VULNERABLE",
		"clean.example.test · A+ (100/100)",
		"canceled.example.test · CANCELED",
		"incomplete.example.test · A (97/100) · INCOMPLETE",
		"scan was canceled before all checks finished",
		"Check errors:",
		"rdap", "rdap: registry unreachable",
		"Findings: none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("batch output missing %q\n---\n%s\n---", want, out)
		}
	}
	if strings.Contains(out, "clean.example.test · A+ (100/100) · VULNERABLE") {
		t.Error("clean result must not be flagged vulnerable")
	}
	if strings.Contains(out, "\x1b") {
		t.Error("terminal output must be monochrome")
	}
	assertTablesAligned(t, out)
}

func TestReportTextSingularDay(t *testing.T) {
	res := sampleCleanResult()
	res.RDAP.DaysLeft = intPtr(1)
	var buf bytes.Buffer
	if err := report.WriteText(&buf, report.Build("1.2.3", reportNow, time.Second, []audit.Result{res})); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	if !strings.Contains(buf.String(), "(1 day left)") {
		t.Errorf("output missing singular day grammar:\n%s", buf.String())
	}
}

func TestReportTextStripsControlCharacters(t *testing.T) {
	res := sampleCleanResult()
	res.Mail.SPF.Record = "v=spf1 \x1b[31m-all"
	res.Findings = []finding.Finding{{
		Code: "mailsec.test", Severity: finding.Low,
		Title:  "record \x1b[31mRED\x1b[0m",
		Detail: "value \x1b]0;pwned\x07 text\u009b2J\x7f",
	}}
	var buf bytes.Buffer
	if err := report.WriteText(&buf, report.Build("1.2.3", reportNow, time.Second, []audit.Result{res})); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()
	for _, bad := range []string{"\x1b", "\x07", "\u009b", "\x7f"} {
		if strings.Contains(out, bad) {
			t.Errorf("terminal output contains control sequence %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{"RED", "pwned", "v=spf1 [31m-all"} {
		if !strings.Contains(out, want) {
			t.Errorf("sanitized output lost printable content %q:\n%s", want, out)
		}
	}
	assertTablesAligned(t, out)
}

func TestReportTextEmpty(t *testing.T) {
	doc := report.Build("dev", reportNow, 0, nil)
	var buf bytes.Buffer
	if err := report.WriteText(&buf, doc); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "subclean dev") || !strings.Contains(out, "no results") {
		t.Errorf("unexpected empty output:\n%s", out)
	}
}

func TestReportTextTruncatesLongDetails(t *testing.T) {
	res := sampleCleanResult()
	res.Mail.SPF.Record = "v=spf1 " + strings.Repeat("include:_spf.really-long-provider.example.net ", 6) + "-all"
	var buf bytes.Buffer
	doc := report.Build("1.2.3", reportNow, time.Second, []audit.Result{res})
	if err := report.WriteText(&buf, doc); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "…") {
		t.Error("long detail should be truncated with an ellipsis")
	}
	assertTablesAligned(t, out)
}

func TestFindingSeverityJSON(t *testing.T) {
	for _, sev := range []finding.Severity{finding.Info, finding.Low, finding.Medium, finding.High, finding.Critical} {
		data, err := json.Marshal(sev)
		if err != nil {
			t.Fatalf("Marshal(%v): %v", sev, err)
		}
		if string(data) != `"`+sev.String()+`"` {
			t.Errorf("Marshal(%v) = %s, want quoted %q", sev, data, sev.String())
		}
		var roundTrip finding.Severity
		if err := json.Unmarshal(data, &roundTrip); err != nil || roundTrip != sev {
			t.Errorf("Unmarshal(%s) = %v, %v; want %v", data, roundTrip, err, sev)
		}
	}
	var numeric finding.Severity
	if err := json.Unmarshal([]byte("4"), &numeric); err != nil || numeric != finding.Critical {
		t.Errorf("numeric severity unmarshal = %v, %v", numeric, err)
	}
	if err := json.Unmarshal([]byte(`"bogus"`), &numeric); err == nil {
		t.Error("unknown severity name must fail")
	}
	if err := json.Unmarshal([]byte("99"), &numeric); err == nil {
		t.Error("out-of-range numeric severity must fail")
	}
	if sev, ok := finding.ParseSeverity("  HIGH "); !ok || sev != finding.High {
		t.Errorf("ParseSeverity = %v, %v", sev, ok)
	}
	if _, ok := finding.ParseSeverity("urgent"); ok {
		t.Error("ParseSeverity accepted an unknown name")
	}
}
