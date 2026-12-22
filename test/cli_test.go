package test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/audit"
	"github.com/queaxtra/subclean/internal/cli"
	"github.com/queaxtra/subclean/internal/report"
)

// newCLIApp wires a CLI App to the offline test world. capturedOpts, when
// non-nil, receives the audit options the CLI passed after flag parsing.
func newCLIApp(t *testing.T, w *testWorld, stdin string, capturedOpts *audit.Options) (*cli.App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := &cli.App{
		Stdin:   strings.NewReader(stdin),
		Stdout:  &stdout,
		Stderr:  &stderr,
		Version: "1.2.3",
		Now:     func() time.Time { return reportNow },
		NewAuditor: func(opts audit.Options) *audit.Auditor {
			if capturedOpts != nil {
				*capturedOpts = opts
			}
			base := w.auditOptions()
			opts.Resolver = base.Resolver
			opts.HTTP = base.HTTP
			opts.RDAPBootstrapURL = base.RDAPBootstrapURL
			opts.CRTShURL = base.CRTShURL
			opts.CertSpotterURL = base.CertSpotterURL
			opts.DiscoverRetryDelay = base.DiscoverRetryDelay
			opts.ZoneDial = base.ZoneDial
			opts.Now = base.Now
			return audit.New(opts)
		},
	}
	return app, &stdout, &stderr
}

func decodeReport(t *testing.T, data string) report.Document {
	t.Helper()
	var doc report.Document
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		t.Fatalf("stdout is not valid report JSON: %v\n%s", err, data)
	}
	return doc
}

func TestCLIVersionAndHelp(t *testing.T) {
	w := newTestWorld(t)

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"version"}); code != 0 {
		t.Errorf("version exit = %d, want 0", code)
	}
	if stdout.String() != "subclean 1.2.3\n" {
		t.Errorf("version stdout = %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("version stderr = %q", stderr.String())
	}

	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}, {"scan", "-h"}} {
		app, stdout, stderr = newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), args); code != 0 {
			t.Errorf("%v exit = %d, want 0", args, code)
		}
		for _, want := range []string{"Usage:", "Commands:", "Exit codes:", "takeover", "-json"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("%v stdout missing %q", args, want)
			}
		}
		if stderr.Len() != 0 {
			t.Errorf("%v stderr = %q, want empty", args, stderr.String())
		}
	}

	app, stdout, stderr = newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-bogus"}); code != 2 {
		t.Errorf("unknown flag exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "flag provided but not defined") || !strings.Contains(stderr.String(), "subclean help") {
		t.Errorf("unknown flag stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("unknown flag stdout = %q, want empty", stdout.String())
	}
}

func TestCLIScanCleanExitZero(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"clean.test"}); code != 0 {
		t.Fatalf("exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "clean.test · A+ (100/100)") {
		t.Errorf("stdout missing clean headline:\n%s", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}

	app, stdout, stderr = newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-json", "clean.test"}); code != 0 {
		t.Fatalf("json exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if doc.Tool != "subclean" || doc.Version != "1.2.3" {
		t.Errorf("tool/version = %q/%q", doc.Tool, doc.Version)
	}
	if !doc.GeneratedAt.Equal(reportNow) {
		t.Errorf("GeneratedAt = %v, want %v", doc.GeneratedAt, reportNow)
	}
	if doc.Summary.Targets != 1 || doc.Summary.Clean != 1 || doc.Summary.Vulnerable != 0 || doc.Summary.Grades["A+"] != 1 {
		t.Errorf("unexpected summary: %+v", doc.Summary)
	}
	if len(doc.Results) != 1 || doc.Results[0].Domain != "clean.test" || doc.Results[0].Score != "A+" || doc.Results[0].Vulnerable {
		t.Errorf("unexpected result: %+v", doc.Results)
	}
}

func TestCLIScanVulnerableExitOne(t *testing.T) {
	w := newTestWorld(t)
	w.setupHostileDomain(t)

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	code := app.Run(context.Background(), []string{"-json", "hostile.test"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1\nstderr:\n%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if doc.Summary.Vulnerable != 1 || doc.Summary.Clean != 0 || doc.Summary.Grades["F"] != 1 {
		t.Errorf("unexpected summary: %+v", doc.Summary)
	}
	res := doc.Results[0]
	if !res.Vulnerable || res.Score != "F" {
		t.Errorf("unexpected result: %+v", res)
	}
	for _, code := range []string{"mailsec.spf_allow_all", "mailsec.dmarc_missing", "zonexfr.open", "rdap.expired"} {
		if findCode(res.Findings, code) == nil {
			t.Errorf("findings missing %q: %+v", code, res.Findings)
		}
	}
}

func TestCLIBatchStdinTargets(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.setupHostileDomain(t)

	stdin := "# engagement targets\nclean.test  # primary\n\nhostile.test\nclean.test\n"
	app, stdout, _ := newCLIApp(t, w, stdin, nil)
	code := app.Run(context.Background(), []string{"-json"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (hostile.test is vulnerable)", code)
	}
	doc := decodeReport(t, stdout.String())
	if doc.Summary.Targets != 2 || len(doc.Results) != 2 {
		t.Fatalf("targets = %d, want 2 (deduped)", doc.Summary.Targets)
	}
	if doc.Results[0].Domain != "clean.test" || doc.Results[1].Domain != "hostile.test" {
		t.Errorf("input order not preserved: %s, %s", doc.Results[0].Domain, doc.Results[1].Domain)
	}

	// -f - reads targets from stdin explicitly.
	app, stdout, _ = newCLIApp(t, w, "clean.test\n", nil)
	if code := app.Run(context.Background(), []string{"-f", "-", "-json"}); code != 0 {
		t.Fatalf("stdin file exit = %d, want 0", code)
	}
	doc = decodeReport(t, stdout.String())
	if doc.Summary.Targets != 1 || doc.Results[0].Domain != "clean.test" {
		t.Errorf("unexpected stdin scan: %+v", doc.Summary)
	}
}

func TestCLIFileTargetsAndDedupe(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.setupHostileDomain(t)

	dir := t.TempDir()
	targetsFile := filepath.Join(dir, "targets.txt")
	content := "# targets\n\nclean.test\nhostile.test\nclean.test # duplicate\n"
	if err := os.WriteFile(targetsFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write targets: %v", err)
	}

	// Positional and file targets merge, preserving first-seen order.
	app, stdout, stderr := newCLIApp(t, w, "", nil)
	code := app.Run(context.Background(), []string{"-json", "-f", targetsFile, "clean.test"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr: %s)", code, stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if doc.Summary.Targets != 2 || doc.Results[0].Domain != "clean.test" || doc.Results[1].Domain != "hostile.test" {
		t.Errorf("unexpected target set: %+v", doc.Summary)
	}

	// Missing file is an execution error.
	app, stdout, stderr = newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-f", filepath.Join(dir, "nope.txt")}); code != 2 {
		t.Errorf("missing file exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "open targets file") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty on argument error", stdout.String())
	}
}

func TestCLIInvalidTargetsAndFlags(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	cases := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{"not a fqdn", []string{"not-a-domain"}, "invalid target"},
		{"bad characters", []string{"bad_host!.example.com"}, "invalid target"},
		{"unknown bare word", []string{"frobnicate"}, "invalid target"},
		{"concurrency zero", []string{"-c", "0", "clean.test"}, "-c must be at least 1"},
		{"zero timeout", []string{"-timeout", "0s", "clean.test"}, "-timeout must be positive"},
		{"negative expiry warn", []string{"-expiry-warn", "-1h", "clean.test"}, "-expiry-warn must be positive"},
		{"no targets", []string{}, "no targets given"},
		{"no targets with json", []string{"-json"}, "no targets given"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, stdout, stderr := newCLIApp(t, w, "", nil)
			if code := app.Run(context.Background(), tc.args); code != 2 {
				t.Errorf("exit = %d, want 2", code)
			}
			if !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
		})
	}

	// A pasted URL is normalized to its hostname.
	app, stdout, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-json", "https://Clean.Test/path?x=1#frag"}); code != 0 {
		t.Fatalf("URL target exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if doc.Results[0].Domain != "clean.test" {
		t.Errorf("normalized domain = %q, want clean.test", doc.Results[0].Domain)
	}
}

func TestCLISubcommands(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	cases := []struct {
		command string
		check   func(t *testing.T, res audit.Result)
	}{
		{"scan", func(t *testing.T, res audit.Result) {
			if res.Takeover == nil || res.Mail == nil || res.ZoneXFR == nil || res.RDAP == nil {
				t.Errorf("scan must run every check: %+v", res)
			}
		}},
		{"takeover", func(t *testing.T, res audit.Result) {
			if res.Takeover == nil || res.Mail != nil || res.ZoneXFR != nil || res.RDAP != nil {
				t.Errorf("takeover must run only its check: %+v", res)
			}
		}},
		{"mailsec", func(t *testing.T, res audit.Result) {
			if res.Mail == nil || res.Takeover != nil || res.ZoneXFR != nil || res.RDAP != nil {
				t.Errorf("mailsec must run only its check: %+v", res)
			}
		}},
		{"zonexfr", func(t *testing.T, res audit.Result) {
			if res.ZoneXFR == nil || res.Takeover != nil || res.Mail != nil || res.RDAP != nil {
				t.Errorf("zonexfr must run only its check: %+v", res)
			}
		}},
		{"rdap", func(t *testing.T, res audit.Result) {
			if res.RDAP == nil || res.Takeover != nil || res.Mail != nil || res.ZoneXFR != nil {
				t.Errorf("rdap must run only its check: %+v", res)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.command, func(t *testing.T) {
			app, stdout, stderr := newCLIApp(t, w, "", nil)
			code := app.Run(context.Background(), []string{tc.command, "-json", "clean.test"})
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
			}
			doc := decodeReport(t, stdout.String())
			if len(doc.Results) != 1 {
				t.Fatalf("results = %d", len(doc.Results))
			}
			tc.check(t, doc.Results[0])
		})
	}

	// A subcommand without targets behaves like scan without targets.
	app, _, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"takeover"}); code != 2 {
		t.Errorf("bare subcommand exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "no targets given") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestCLIInterspersedFlags(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.setupHostileDomain(t)

	t.Run("json flag after domain", func(t *testing.T) {
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"clean.test", "-json"}); code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		doc := decodeReport(t, stdout.String())
		if len(doc.Results) != 1 || doc.Results[0].Domain != "clean.test" {
			t.Errorf("unexpected results: %+v", doc.Results)
		}
	})

	t.Run("long flag and value flag after domain", func(t *testing.T) {
		var captured audit.Options
		app, stdout, stderr := newCLIApp(t, w, "", &captured)
		if code := app.Run(context.Background(), []string{"clean.test", "--json", "-c", "2", "-timeout", "3s"}); code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		if captured.Timeout != 3*time.Second {
			t.Errorf("Timeout = %v, want 3s", captured.Timeout)
		}
		decodeReport(t, stdout.String())
	})

	t.Run("subcommand with trailing flags and multiple domains", func(t *testing.T) {
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"mailsec", "clean.test", "-json"}); code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		doc := decodeReport(t, stdout.String())
		if doc.Results[0].Mail == nil || doc.Results[0].Takeover != nil {
			t.Errorf("mailsec subcommand did not run alone: %+v", doc.Results[0])
		}

		app, stdout, stderr = newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"clean.test", "-json", "hostile.test"}); code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr: %s)", code, stderr.String())
		}
		doc = decodeReport(t, stdout.String())
		if doc.Summary.Targets != 2 || doc.Results[0].Domain != "clean.test" || doc.Results[1].Domain != "hostile.test" {
			t.Errorf("domain order must be preserved around flags: %+v", doc.Results)
		}
	})

	t.Run("double dash keeps dash-prefixed targets positional", func(t *testing.T) {
		app, _, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"--", "-json"}); code != 2 {
			t.Errorf("exit = %d, want 2 for a dash-prefixed target after --", code)
		}
		if !strings.Contains(stderr.String(), `invalid target "-json"`) {
			t.Errorf("stderr = %q, want the dash-prefixed value treated as a target", stderr.String())
		}
	})
}

func TestCLIFlagsReachAuditor(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.res.txt["customsel._domainkey.clean.test"] = []string{dkimRSA2048(t)}

	var captured audit.Options
	app, stdout, stderr := newCLIApp(t, w, "", &captured)
	code := app.Run(context.Background(), []string{
		"mailsec", "-json",
		"-timeout", "3s",
		"-expiry-warn", "24h",
		"-selectors", "customsel, other",
		"-c", "7",
		"clean.test",
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if captured.Timeout != 3*time.Second {
		t.Errorf("Timeout = %v, want 3s", captured.Timeout)
	}
	if captured.ExpiryWarn != 24*time.Hour {
		t.Errorf("ExpiryWarn = %v, want 24h", captured.ExpiryWarn)
	}
	if len(captured.DKIMSelectors) != 2 || captured.DKIMSelectors[0] != "customsel" || captured.DKIMSelectors[1] != "other" {
		t.Errorf("DKIMSelectors = %v, want [customsel other]", captured.DKIMSelectors)
	}
	if len(captured.Checks) != 1 || captured.Checks[0] != audit.CheckMailsec {
		t.Errorf("Checks = %v, want [mailsec]", captured.Checks)
	}
	if captured.Logger == nil {
		t.Error("Logger should always be wired")
	}
	doc := decodeReport(t, stdout.String())
	if doc.Results[0].Mail == nil || doc.Results[0].Mail.DKIM.SelectorsProbed != 2 {
		t.Fatalf("unexpected DKIM summary: %+v", doc.Results[0].Mail)
	}
	if len(doc.Results[0].Mail.DKIM.Selectors) != 1 || doc.Results[0].Mail.DKIM.Selectors[0].Selector != "customsel" {
		t.Errorf("custom selector not found: %+v", doc.Results[0].Mail.DKIM.Selectors)
	}
}

func TestCLICanceledContext(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	code := app.Run(ctx, []string{"-json", "clean.test"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "interrupted") {
		t.Errorf("stderr = %q, want interruption notice", stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if doc.Summary.Canceled != 1 || len(doc.Results) != 1 || !doc.Results[0].Canceled {
		t.Errorf("unexpected report: %+v", doc.Summary)
	}
}

func TestCLIIncompleteCheckExitsTwo(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.res.txtErr["clean.test"] = dnsTimeout("clean.test") // SPF lookup fails

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	code := app.Run(context.Background(), []string{"-json", "clean.test"})
	if code != 2 {
		t.Fatalf("exit = %d, want 2 for a check that could not complete", code)
	}
	if !strings.Contains(stderr.String(), "could not complete") {
		t.Errorf("stderr = %q", stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if doc.Summary.Errored != 1 || doc.Summary.Clean != 0 {
		t.Errorf("unexpected summary: %+v", doc.Summary)
	}
	res := doc.Results[0]
	if res.Vulnerable || res.Errors["mailsec"] == "" {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestCLIDebugLogging(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	app, _, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-debug", "clean.test"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(stderr.String(), "level=DEBUG") {
		t.Errorf("-debug stderr = %q, want slog debug lines", stderr.String())
	}

	app, _, stderr = newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"clean.test"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stderr.Len() != 0 {
		t.Errorf("default stderr = %q, want quiet", stderr.String())
	}
}
