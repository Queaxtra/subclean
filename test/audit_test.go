package test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/audit"
	"github.com/queaxtra/subclean/internal/finding"
)

func TestAuditCleanDomain(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	got := w.auditor().Audit(context.Background(), "clean.test")
	if got.Vulnerable || got.Canceled || got.Score != "A+" || got.Points != 100 {
		t.Fatalf("unexpected clean result: %+v", got)
	}
	if len(got.Findings) != 0 {
		t.Fatalf("clean domain findings = %+v, want none", got.Findings)
	}
	if len(got.Errors) != 0 {
		t.Fatalf("clean domain errors = %v", got.Errors)
	}
	if got.Takeover == nil || got.Mail == nil || got.ZoneXFR == nil || got.RDAP == nil {
		t.Fatalf("some checks did not run: %+v", got)
	}
	if got.Takeover.Target != "" || !got.Mail.SPF.Valid || got.ZoneXFR.Vulnerable || !got.RDAP.Found {
		t.Errorf("unexpected check details: %+v", got)
	}
	if got.DurationMs < 0 {
		t.Errorf("DurationMs = %d", got.DurationMs)
	}
}

func TestAuditHostileDomain(t *testing.T) {
	w := newTestWorld(t)
	w.setupHostileDomain(t)

	got := w.auditor().Audit(context.Background(), "hostile.test")
	if !got.Vulnerable || got.Canceled {
		t.Fatalf("hostile domain must be vulnerable: %+v", got)
	}
	if got.Score != "F" || got.Points != 0 {
		t.Errorf("score = %s (%d), want F (0)", got.Score, got.Points)
	}
	if len(got.Errors) != 0 {
		t.Fatalf("unexpected check errors: %v", got.Errors)
	}
	want := map[string]finding.Severity{
		"mailsec.spf_allow_all": finding.Critical,
		"mailsec.dmarc_missing": finding.High,
		"mailsec.dkim_missing":  finding.Low,
		"zonexfr.open":          finding.Critical,
		"rdap.expired":          finding.Critical,
	}
	for code, sev := range want {
		requireFinding(t, got.Findings, code, sev)
	}
	for i := 1; i < len(got.Findings); i++ {
		if got.Findings[i-1].Severity < got.Findings[i].Severity {
			t.Fatalf("findings are not sorted by severity: %v", got.Findings)
		}
	}
	if !got.ZoneXFR.Vulnerable || got.ZoneXFR.Nameservers[0].Host != "ns2.hostile.test" {
		t.Errorf("zone transfer result = %+v", got.ZoneXFR)
	}
	if got.RDAP.DaysLeft == nil || *got.RDAP.DaysLeft >= 0 {
		t.Errorf("RDAP DaysLeft = %v, want negative", got.RDAP.DaysLeft)
	}
}

func TestAuditSubdomainTakeover(t *testing.T) {
	w := newTestWorld(t)
	w.setupHostileDomain(t)

	got := w.auditor().Audit(context.Background(), "sub.hostile.test")
	if !got.Vulnerable {
		t.Fatalf("sub.hostile.test must be vulnerable: %+v", got)
	}
	requireFinding(t, got.Findings, "takeover.fingerprint", finding.Critical)
	if got.Takeover == nil || !got.Takeover.FingerprintMatched || got.Takeover.Provider != "Vercel" {
		t.Fatalf("unexpected takeover result: %+v", got.Takeover)
	}
	// Email authentication falls back to the organizational domain.
	if got.Mail == nil || got.Mail.SPF == nil || got.Mail.SPF.SourceDomain != "hostile.test" || got.Mail.SPF.AllQualifier != "+" {
		t.Fatalf("SPF should come from hostile.test: %+v", got.Mail)
	}
	requireFinding(t, got.Findings, "mailsec.spf_allow_all", finding.Critical)
	// RDAP evaluates the registrable domain.
	if got.RDAP == nil || got.RDAP.Domain != "hostile.test" {
		t.Fatalf("RDAP should evaluate hostile.test: %+v", got.RDAP)
	}
	requireFinding(t, got.Findings, "rdap.expired", finding.Critical)
	// The subdomain has no NS records of its own, so the AXFR probe uses the
	// parent zone's nameservers and finds the open transfer there.
	requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
	if got.ZoneXFR == nil || got.ZoneXFR.ZoneDomain != "hostile.test" {
		t.Fatalf("ZoneXFR should probe the parent zone: %+v", got.ZoneXFR)
	}
}

func TestAuditDanglingCNAME(t *testing.T) {
	t.Run("dangling destination is unregistered", func(t *testing.T) {
		w := newTestWorld(t)
		w.res.cname["sub.dangling.test"] = "old.dangling.test"
		var rdapHits atomic.Int32
		w.rdapExtra["dangling.test"] = func(wr http.ResponseWriter, r *http.Request) {
			rdapHits.Add(1)
			wr.WriteHeader(http.StatusNotFound)
			io.WriteString(wr, `{"errorCode":404,"title":"Not Found"}`)
		}

		got := w.auditor().Audit(context.Background(), "sub.dangling.test")
		if !got.Vulnerable {
			t.Fatalf("expected vulnerable result: %+v", got)
		}
		// The dangling target shares the scanned registrable domain, so the
		// main RDAP check already covers dangling.test.
		if len(got.Dangling) != 0 {
			t.Fatalf("dangling registrations = %+v, want none (covered by main RDAP)", got.Dangling)
		}
		if got.RDAP == nil || got.RDAP.Domain != "dangling.test" || got.RDAP.Found {
			t.Fatalf("main RDAP result = %+v, want unregistered dangling.test", got.RDAP)
		}
		requireFinding(t, got.Findings, "takeover.dangling_unknown", finding.High)
		requireFinding(t, got.Findings, "rdap.not_registered", finding.High)
		// The main RDAP check already audited dangling.test (the registrable
		// domain of sub.dangling.test), so neither the request nor the finding
		// may be duplicated by the dangling-destination check.
		notRegistered := 0
		for _, f := range got.Findings {
			if f.Code == "rdap.not_registered" {
				notRegistered++
			}
		}
		if notRegistered != 1 {
			t.Errorf("rdap.not_registered findings = %d, want exactly 1", notRegistered)
		}
		if hits := rdapHits.Load(); hits != 1 {
			t.Errorf("RDAP requests for dangling.test = %d, want 1", hits)
		}
	})

	t.Run("dangling destination is registered", func(t *testing.T) {
		w := newTestWorld(t)
		w.res.cname["sub.dangling.test"] = "old.dangling.test"

		got := w.auditor().Audit(context.Background(), "sub.dangling.test")
		if len(got.Dangling) != 0 {
			t.Fatalf("dangling registrations = %+v, want none (covered by main RDAP)", got.Dangling)
		}
		if got.RDAP == nil || !got.RDAP.Found {
			t.Fatalf("main RDAP result = %+v, want registered dangling.test", got.RDAP)
		}
		requireFinding(t, got.Findings, "takeover.dangling_unknown", finding.High)
		if f := findCode(got.Findings, "rdap.not_registered"); f != nil {
			t.Errorf("registered destination must not be reported unregistered: %+v", f)
		}
	})

	t.Run("apex dangling target is covered by the main RDAP check", func(t *testing.T) {
		w := newTestWorld(t)
		w.setupCleanDomain(t, "clean.test")
		// Give the apex a CNAME whose destination lapsed inside the same
		// registrable domain; no duplicate RDAP lookup should be appended.
		w.res.cname["clean.test"] = "old.clean.test"
		w.res.ipErr["old.clean.test"] = dnsNotFound("old.clean.test")

		got := w.auditor().Audit(context.Background(), "clean.test")
		if len(got.Dangling) != 0 {
			t.Errorf("dangling destination equals the scanned base domain; got duplicate %+v", got.Dangling)
		}
		requireFinding(t, got.Findings, "takeover.dangling_unknown", finding.High)
	})
}

// concurrencyProbeResolver blocks LookupCNAME until released or canceled and
// records the peak number of concurrent calls.
type concurrencyProbeResolver struct {
	*mockResolver
	started chan string
	release chan struct{}
	mu      sync.Mutex
	active  int
	maxSeen int
}

func (p *concurrencyProbeResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	p.mu.Lock()
	p.active++
	if p.active > p.maxSeen {
		p.maxSeen = p.active
	}
	p.mu.Unlock()

	select {
	case p.started <- host:
	default:
	}
	select {
	case <-p.release:
	case <-ctx.Done():
	}

	p.mu.Lock()
	p.active--
	p.mu.Unlock()
	return p.mockResolver.LookupCNAME(ctx, host)
}

func (p *concurrencyProbeResolver) peak() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.maxSeen
}

func TestAuditWorkerPool(t *testing.T) {
	w := newTestWorld(t)
	domains := make([]string, 12)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%02d.test", i)
		w.setupCleanDomain(t, domains[i])
	}

	probe := &concurrencyProbeResolver{
		mockResolver: w.res,
		started:      make(chan string, 64),
		release:      make(chan struct{}),
	}
	opts := w.auditOptions()
	opts.Resolver = probe
	auditor := audit.New(opts)

	const concurrency = 3
	done := make(chan []audit.Result, 1)
	go func() {
		done <- auditor.AuditAll(context.Background(), domains, concurrency)
	}()

	// Wait for the pool to saturate.
	for i := range concurrency {
		select {
		case <-probe.started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d workers started, want %d", i, concurrency)
		}
	}
	// No fourth target may start while all three workers are busy.
	select {
	case host := <-probe.started:
		t.Fatalf("fourth target %q started while %d workers were busy", host, concurrency)
	case <-time.After(100 * time.Millisecond):
	}
	if peak := probe.peak(); peak != concurrency {
		t.Fatalf("peak concurrency = %d, want %d", peak, concurrency)
	}
	close(probe.release)

	select {
	case results := <-done:
		if len(results) != len(domains) {
			t.Fatalf("got %d results, want %d", len(results), len(domains))
		}
		for i, res := range results {
			if res.Domain != domains[i] {
				t.Errorf("result[%d].Domain = %q, want %q (input order)", i, res.Domain, domains[i])
			}
			if res.Score != "A+" || res.Vulnerable || res.Canceled {
				t.Errorf("result[%d] = %+v, want clean A+", i, res)
			}
		}
		if peak := probe.peak(); peak != concurrency {
			t.Errorf("peak concurrency after release = %d, want %d", peak, concurrency)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AuditAll did not finish after releasing the workers")
	}
}

func TestAuditCancellation(t *testing.T) {
	t.Run("pre-canceled context", func(t *testing.T) {
		w := newTestWorld(t)
		w.setupCleanDomain(t, "clean.test")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		results := w.auditor().AuditAll(ctx, []string{"clean.test", "other.test"}, 2)
		for i, res := range results {
			if !res.Canceled || res.Score != "" || len(res.Errors) == 0 {
				t.Errorf("result[%d] = %+v, want canceled without score", i, res)
			}
		}
		if !audit.SummaryError(results) {
			t.Error("SummaryError must report canceled results")
		}
	})

	t.Run("canceled mid-flight", func(t *testing.T) {
		w := newTestWorld(t)
		domains := []string{"a.test", "b.test", "c.test", "d.test"}
		for _, d := range domains {
			w.setupCleanDomain(t, d)
		}
		probe := &concurrencyProbeResolver{
			mockResolver: w.res,
			started:      make(chan string, 64),
			release:      make(chan struct{}), // never closed: block until ctx ends
		}
		opts := w.auditOptions()
		opts.Resolver = probe
		auditor := audit.New(opts)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan []audit.Result, 1)
		go func() {
			done <- auditor.AuditAll(ctx, domains, 2)
		}()

		for range 2 {
			select {
			case <-probe.started:
			case <-time.After(2 * time.Second):
				t.Fatal("workers did not start")
			}
		}
		cancel()

		select {
		case results := <-done:
			if len(results) != len(domains) {
				t.Fatalf("got %d results, want %d", len(results), len(domains))
			}
			for i, res := range results {
				if !res.Canceled {
					t.Errorf("result[%d] (%s) should be canceled: %+v", i, res.Domain, res)
				}
				if res.Score != "" {
					t.Errorf("result[%d] should not have a score: %q", i, res.Score)
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("AuditAll did not stop promptly after cancellation")
		}
	})

	t.Run("single audit honors canceled context", func(t *testing.T) {
		w := newTestWorld(t)
		w.setupCleanDomain(t, "clean.test")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := w.auditor().Audit(ctx, "clean.test")
		if !got.Canceled || got.Takeover != nil || got.Score != "" {
			t.Fatalf("unexpected result: %+v", got)
		}
	})
}

func TestAuditCheckSelection(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	t.Run("single check", func(t *testing.T) {
		opts := w.auditOptions()
		opts.Checks = []string{audit.CheckMailsec}
		auditor := audit.New(opts)
		if got := auditor.Checks(); len(got) != 1 || got[0] != audit.CheckMailsec {
			t.Fatalf("Checks() = %v", got)
		}
		res := auditor.Audit(context.Background(), "clean.test")
		if res.Mail == nil || res.Takeover != nil || res.ZoneXFR != nil || res.RDAP != nil {
			t.Fatalf("only mailsec should run: %+v", res)
		}
		if res.Score != "A+" || res.Points != 100 || res.Vulnerable {
			t.Errorf("unexpected score: %+v", res)
		}
	})

	t.Run("unknown check names fall back to all checks", func(t *testing.T) {
		opts := w.auditOptions()
		opts.Checks = []string{"bogus"}
		auditor := audit.New(opts)
		if got := auditor.Checks(); len(got) != len(audit.AllChecks) {
			t.Fatalf("Checks() = %v, want all checks", got)
		}
	})
}

func TestAuditPartialCheckError(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.res.txtErr["clean.test"] = dnsTimeout("clean.test") // SPF lookup fails

	got := w.auditor().Audit(context.Background(), "clean.test")
	if got.Errors["mailsec"] == "" {
		t.Fatalf("expected a mailsec error, got %+v", got.Errors)
	}
	if got.Mail == nil {
		t.Fatal("partial mailsec result should still be attached")
	}
	if got.Mail.SPF != nil {
		t.Errorf("SPF result should be absent when its lookup failed: %+v", got.Mail.SPF)
	}
	if got.Mail.DMARC == nil || got.Mail.DKIM == nil {
		t.Errorf("DMARC and DKIM should still be evaluated: %+v", got.Mail)
	}
	if got.Vulnerable {
		t.Errorf("no vulnerability was found: %+v", got.Findings)
	}
	if !audit.SummaryError([]audit.Result{got}) {
		t.Error("SummaryError should flag non-vulnerable results with check errors")
	}

	// A vulnerable domain exits through the vulnerability path, so
	// SummaryError is false even if a check errored alongside the finding.
	w.setupHostileDomain(t)
	hostile := w.auditor().Audit(context.Background(), "hostile.test")
	if !hostile.Vulnerable {
		t.Fatalf("hostile.test should be vulnerable: %+v", hostile)
	}
	if audit.SummaryError([]audit.Result{hostile}) {
		t.Errorf("SummaryError should be false for a vulnerable result: errors=%v", hostile.Errors)
	}
}

func TestScorePointsAndGrade(t *testing.T) {
	grades := map[int]string{
		100: "A+", 95: "A+", 94: "A", 85: "A", 84: "B", 70: "B",
		69: "C", 55: "C", 54: "D", 40: "D", 39: "F", 0: "F",
	}
	for points, want := range grades {
		if got := audit.Grade(points); got != want {
			t.Errorf("Grade(%d) = %q, want %q", points, got, want)
		}
	}

	f := func(code string, sev finding.Severity) finding.Finding {
		return finding.Finding{Code: code, Severity: sev, Title: "t"}
	}
	cases := []struct {
		name     string
		findings []finding.Finding
		want     int
	}{
		{"empty", nil, 100},
		{"info only", []finding.Finding{f("a", finding.Info)}, 100},
		{"low", []finding.Finding{f("a", finding.Low)}, 97},
		{"medium", []finding.Finding{f("a", finding.Medium)}, 90},
		{"high", []finding.Finding{f("a", finding.High)}, 75},
		{"critical", []finding.Finding{f("a", finding.Critical)}, 50},
		{"mixed", []finding.Finding{f("a", finding.High), f("b", finding.Medium), f("c", finding.Low)}, 62},
		{"critical plus high", []finding.Finding{f("a", finding.Critical), f("b", finding.High)}, 25},
		{"all severities", []finding.Finding{
			f("a", finding.Critical), f("b", finding.High), f("c", finding.Medium), f("d", finding.Low), f("e", finding.Info),
		}, 12},
		{"same code penalized once", []finding.Finding{f("a", finding.Medium), f("a", finding.Medium), f("a", finding.Medium)}, 90},
		{"distinct codes compound", []finding.Finding{f("a", finding.Medium), f("b", finding.Medium)}, 80},
		{"clamped at zero", []finding.Finding{f("a", finding.Critical), f("b", finding.Critical), f("c", finding.Critical)}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := audit.ScorePoints(tc.findings); got != tc.want {
				t.Errorf("ScorePoints = %d, want %d", got, tc.want)
			}
		})
	}
}
