package test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/discover"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/report"
)

func TestDiscoverFiltersAndDeduplicates(t *testing.T) {
	var gotQuery, gotOutput string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("q")
		gotOutput = r.URL.Query().Get("output")
		io.WriteString(w, fixture(t, "crt_example.json"))
	}))
	defer srv.Close()

	c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL + "/"}
	res, err := c.Discover(context.Background(), "Example.Test.")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if gotQuery != "%.example.test" || gotOutput != "json" {
		t.Errorf("query = %q output = %q, want %%.example.test and json", gotQuery, gotOutput)
	}
	if res.Domain != "example.test" || res.Source != "crt.sh" {
		t.Errorf("result metadata = %+v", res)
	}
	want := []string{"api.example.test", "cdn.example.test", "dev.example.test", "www.example.test"}
	if !reflect.DeepEqual(res.Subdomains, want) {
		t.Errorf("subdomains = %v, want %v", res.Subdomains, want)
	}
	wantStats := discover.Stats{RawNames: 9, Accepted: 4, Duplicates: 2, Apex: 1, OutOfScope: 1, Invalid: 1}
	if res.Stats != wantStats {
		t.Errorf("stats = %+v, want %+v", res.Stats, wantStats)
	}
}

func TestDiscoverRetry(t *testing.T) {
	t.Run("retries 502 then succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) < 3 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			io.WriteString(w, fixture(t, "crt_example.json"))
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL, Retries: 2, RetryDelay: time.Millisecond}
		res, err := c.Discover(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Discover: %v", err)
		}
		if got := attempts.Load(); got != 3 {
			t.Errorf("attempts = %d, want 3", got)
		}
		if len(res.Subdomains) != 4 {
			t.Errorf("subdomains = %v, want 4", res.Subdomains)
		}
	})

	t.Run("retries transport error", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				panic(http.ErrAbortHandler)
			}
			io.WriteString(w, `[{"name_value":"api.example.test"}]`)
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL, Retries: 1, RetryDelay: time.Millisecond}
		res, err := c.Discover(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Discover: %v", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("attempts = %d, want 2", got)
		}
		if !reflect.DeepEqual(res.Subdomains, []string{"api.example.test"}) {
			t.Errorf("subdomains = %v", res.Subdomains)
		}
	})

	t.Run("does not retry 404", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL, Retries: 2, RetryDelay: time.Millisecond}
		if _, err := c.Discover(context.Background(), "example.test"); err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("err = %v, want 404 error", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("attempts = %d, want 1", got)
		}
	})

	t.Run("exhausts retries", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL, Retries: 1, RetryDelay: time.Millisecond}
		if _, err := c.Discover(context.Background(), "example.test"); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("err = %v, want 503 error", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("attempts = %d, want 2", got)
		}
	})
}

func TestDiscoverCertSpotter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/issuances" {
			t.Errorf("path = %q, want /v1/issuances", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("domain") != "example.test" || q.Get("include_subdomains") != "true" || q.Get("expand") != "dns_names" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		io.WriteString(w, fixture(t, "certspotter_example.json"))
	}))
	defer srv.Close()

	c := &discover.Checker{HTTP: srv.Client(), CertSpotterURL: srv.URL, Source: discover.SourceCertSpotter}
	res, err := c.Discover(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if res.Source != discover.SourceCertSpotter {
		t.Errorf("source = %q, want certspotter", res.Source)
	}
	want := []string{"mail.example.test", "www.example.test"}
	if !reflect.DeepEqual(res.Subdomains, want) {
		t.Errorf("subdomains = %v, want %v", res.Subdomains, want)
	}
	wantStats := discover.Stats{RawNames: 4, Accepted: 2, Apex: 1, OutOfScope: 1}
	if res.Stats != wantStats {
		t.Errorf("stats = %+v, want %+v", res.Stats, wantStats)
	}
}

func TestDiscoverAllSources(t *testing.T) {
	newServer := func(crtOK, certOK bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/crt.sh":
				if !crtOK {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				io.WriteString(w, `[{"name_value":"www.example.test"}]`)
			case "/v1/issuances":
				if !certOK {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				io.WriteString(w, `[{"dns_names":["api.example.test","www.example.test"]}]`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	}

	t.Run("merges deduplicated results", func(t *testing.T) {
		srv := newServer(true, true)
		defer srv.Close()
		c := &discover.Checker{
			HTTP: srv.Client(), BaseURL: srv.URL + "/crt.sh", CertSpotterURL: srv.URL,
			Source: discover.SourceAll, RetryDelay: time.Millisecond,
		}
		res, err := c.Discover(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Discover: %v", err)
		}
		if res.Source != "crt.sh+certspotter" {
			t.Errorf("source = %q, want crt.sh+certspotter", res.Source)
		}
		if want := []string{"api.example.test", "www.example.test"}; !reflect.DeepEqual(res.Subdomains, want) {
			t.Errorf("subdomains = %v, want %v", res.Subdomains, want)
		}
		if res.Stats.Duplicates != 1 {
			t.Errorf("duplicates = %d, want 1", res.Stats.Duplicates)
		}
	})

	t.Run("partial success", func(t *testing.T) {
		srv := newServer(false, true)
		defer srv.Close()
		c := &discover.Checker{
			HTTP: srv.Client(), BaseURL: srv.URL + "/crt.sh", CertSpotterURL: srv.URL,
			Source: discover.SourceAll, RetryDelay: time.Millisecond,
		}
		res, err := c.Discover(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Discover: %v (partial success must not fail)", err)
		}
		if res.Source != discover.SourceCertSpotter {
			t.Errorf("source = %q, want certspotter", res.Source)
		}
		if want := []string{"api.example.test", "www.example.test"}; !reflect.DeepEqual(res.Subdomains, want) {
			t.Errorf("subdomains = %v, want %v", res.Subdomains, want)
		}
	})

	t.Run("all sources fail", func(t *testing.T) {
		srv := newServer(false, false)
		defer srv.Close()
		c := &discover.Checker{
			HTTP: srv.Client(), BaseURL: srv.URL + "/crt.sh", CertSpotterURL: srv.URL,
			Source: discover.SourceAll, Retries: 1, RetryDelay: time.Millisecond,
		}
		_, err := c.Discover(context.Background(), "example.test")
		if err == nil {
			t.Fatal("expected combined error")
		}
		if !strings.Contains(err.Error(), "crt.sh") || !strings.Contains(err.Error(), "certspotter") {
			t.Errorf("err = %v, want both source failures", err)
		}
	})
}

func TestDiscoverErrors(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL, RetryDelay: time.Millisecond}
		if _, err := c.Discover(context.Background(), "example.test"); err == nil || !strings.Contains(err.Error(), "503") {
			t.Errorf("err = %v, want HTTP 503 error", err)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "<html>upstream error</html>")
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL}
		if _, err := c.Discover(context.Background(), "example.test"); err == nil || !strings.Contains(err.Error(), "parse") {
			t.Errorf("err = %v, want parse error", err)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer srv.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL}
		if _, err := c.Discover(ctx, "example.test"); err == nil {
			t.Error("expected cancellation error")
		}
	})

	t.Run("empty domain", func(t *testing.T) {
		c := &discover.Checker{}
		if _, err := c.Discover(context.Background(), " "); err == nil {
			t.Error("expected error for empty domain")
		}
	})
}

func TestCLIDiscoverTakeover(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.res.cname["takeover.clean.test"] = "unclaimed.vercel-dns.com"
	w.res.cname["unclaimed.vercel-dns.com"] = ""
	w.res.ip["unclaimed.vercel-dns.com"] = []net.IP{net.ParseIP("203.0.113.10")}
	w.res.cname["www.clean.test"] = ""
	w.crtExtra["clean.test"] = func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, `[{"name_value":"www.clean.test\ntakeover.clean.test\nclean.test"}]`)
	}

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	code := app.Run(context.Background(), []string{"-discover", "-json", "clean.test"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr: %s)", code, stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if len(doc.Results) != 3 {
		t.Fatalf("results = %d, want 3 (base + 2 discovered): %+v", len(doc.Results), doc.Results)
	}
	base := doc.Results[0]
	if base.Domain != "clean.test" || base.Discovery == nil {
		t.Fatalf("base result missing discovery: %+v", base)
	}
	wantSubs := []string{"takeover.clean.test", "www.clean.test"}
	if base.Discovery.Source != "crt.sh" || !reflect.DeepEqual(base.Discovery.Subdomains, wantSubs) {
		t.Errorf("discovery = %+v, want %v", base.Discovery, wantSubs)
	}
	if base.Vulnerable {
		t.Errorf("base domain should be clean: %+v", base)
	}

	vuln := doc.Results[1]
	if vuln.Domain != "takeover.clean.test" || !vuln.Vulnerable {
		t.Fatalf("discovered vulnerable host not flagged: %+v", vuln)
	}
	requireFinding(t, vuln.Findings, "takeover.fingerprint", finding.Critical)
	if vuln.Takeover == nil || vuln.Mail != nil || vuln.ZoneXFR != nil || vuln.RDAP != nil {
		t.Errorf("discovered host must run takeover only: %+v", vuln)
	}

	cleanSub := doc.Results[2]
	if cleanSub.Domain != "www.clean.test" || cleanSub.Vulnerable || cleanSub.Score != "A+" {
		t.Errorf("clean discovered host = %+v, want clean A+", cleanSub)
	}
	if cleanSub.Takeover == nil || cleanSub.Mail != nil || cleanSub.ZoneXFR != nil || cleanSub.RDAP != nil {
		t.Errorf("discovered host must run takeover only: %+v", cleanSub)
	}

	// Text output renders the discovery row.
	app, stdout, stderr = newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-discover", "clean.test"}); code != 1 {
		t.Fatalf("text exit = %d, want 1 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Discovery") || !strings.Contains(stdout.String(), "2 subdomains via crt.sh") {
		t.Errorf("text output missing discovery row:\n%s", stdout.String())
	}
}

func TestCLIDiscoverLimit(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.res.cname["a.clean.test"] = ""
	w.res.cname["z.clean.test"] = ""
	w.crtExtra["clean.test"] = func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, `[{"name_value":"z.clean.test\na.clean.test"}]`)
	}

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"-discover", "-discover-limit", "1", "-json", "clean.test"}); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if len(doc.Results) != 2 || doc.Results[1].Domain != "a.clean.test" {
		t.Fatalf("limit must keep only the first sorted subdomain: %+v", doc.Results)
	}
}

func TestCLIDiscoverErrors(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")

	t.Run("crt.sh failure is a check error", func(t *testing.T) {
		w.crtExtra["clean.test"] = func(wr http.ResponseWriter, r *http.Request) {
			wr.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(wr, "busy")
		}
		defer delete(w.crtExtra, "clean.test")
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"-discover", "-json", "clean.test"}); code != 2 {
			t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr.String())
		}
		doc := decodeReport(t, stdout.String())
		if doc.Results[0].Errors["discover"] == "" {
			t.Errorf("result error missing discover failure: %+v", doc.Results[0])
		}
	})

	t.Run("unsupported command", func(t *testing.T) {
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"mailsec", "-discover", "clean.test"}); code != 2 {
			t.Errorf("exit = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "-discover is only supported with scan and takeover") {
			t.Errorf("stderr = %q", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
	})

	t.Run("invalid limit", func(t *testing.T) {
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"-discover-limit", "0", "clean.test"}); code != 2 {
			t.Errorf("exit = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "-discover-limit must be at least 1") {
			t.Errorf("stderr = %q", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
	})
}

func TestCLIDiscoverCommand(t *testing.T) {
	w := newTestWorld(t)
	w.crtExtra["example.test"] = func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, fixture(t, "crt_example.json"))
	}

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"discover", "example.test"}); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	wantOut := "api.example.test\ncdn.example.test\ndev.example.test\nwww.example.test\n"
	if stdout.String() != wantOut {
		t.Errorf("stdout = %q, want %q", stdout.String(), wantOut)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}

	app, stdout, stderr = newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"discover", "-json", "example.test"}); code != 0 {
		t.Fatalf("json exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	var doc report.DiscoverDocument
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("invalid discover JSON: %v\n%s", err, stdout.String())
	}
	if doc.Tool != "subclean" || doc.Version != "1.2.3" || !doc.GeneratedAt.Equal(reportNow) {
		t.Errorf("unexpected document metadata: %+v", doc)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("results = %+v", doc.Results)
	}
	res := doc.Results[0]
	if res.Domain != "example.test" || res.Source != "crt.sh" || res.Error != "" {
		t.Errorf("unexpected result metadata: %+v", res)
	}
	if !reflect.DeepEqual(res.Subdomains, []string{"api.example.test", "cdn.example.test", "dev.example.test", "www.example.test"}) {
		t.Errorf("subdomains = %v", res.Subdomains)
	}
	if res.Stats == nil || res.Stats.RawNames != 9 || res.Stats.Accepted != 4 || res.Stats.Duplicates != 2 {
		t.Errorf("stats = %+v", res.Stats)
	}
}

func TestCLIDiscoverCommandSources(t *testing.T) {
	w := newTestWorld(t)
	w.crtExtra["example.test"] = func(wr http.ResponseWriter, r *http.Request) {
		wr.WriteHeader(http.StatusBadGateway)
	}
	w.certExtra["example.test"] = func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, fixture(t, "certspotter_example.json"))
	}

	t.Run("certspotter", func(t *testing.T) {
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		code := app.Run(context.Background(), []string{"discover", "-discover-source", "certspotter", "example.test"})
		if code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		if out := stdout.String(); out != "mail.example.test\nwww.example.test\n" {
			t.Errorf("stdout = %q", out)
		}
	})

	t.Run("all falls back when crt.sh fails", func(t *testing.T) {
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		code := app.Run(context.Background(), []string{"discover", "-discover-source", "all", "-json", "example.test"})
		if code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		var doc report.DiscoverDocument
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid discover JSON: %v", err)
		}
		res := doc.Results[0]
		if res.Source != "certspotter" || res.Error != "" {
			t.Errorf("result = %+v, want certspotter fallback", res)
		}
		if !reflect.DeepEqual(res.Subdomains, []string{"mail.example.test", "www.example.test"}) {
			t.Errorf("subdomains = %v", res.Subdomains)
		}
	})
}

func TestCLIDiscoverCommandRetry(t *testing.T) {
	w := newTestWorld(t)
	var attempts atomic.Int32
	w.crtExtra["example.test"] = func(wr http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 3 {
			wr.WriteHeader(http.StatusBadGateway)
			return
		}
		io.WriteString(wr, fixture(t, "crt_example.json"))
	}

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	if code := app.Run(context.Background(), []string{"discover", "example.test"}); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
	if !strings.Contains(stdout.String(), "www.example.test") {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestCLIDiscoverCommandErrorsAndDebug(t *testing.T) {
	t.Run("invalid source", func(t *testing.T) {
		w := newTestWorld(t)
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"discover", "-discover-source", "bogus", "example.test"}); code != 2 {
			t.Errorf("exit = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "invalid -discover-source") {
			t.Errorf("stderr = %q", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
	})

	t.Run("source failure", func(t *testing.T) {
		w := newTestWorld(t)
		w.crtExtra["example.test"] = func(wr http.ResponseWriter, r *http.Request) {
			wr.WriteHeader(http.StatusServiceUnavailable)
		}
		app, stdout, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"discover", "-json", "example.test"}); code != 2 {
			t.Fatalf("exit = %d, want 2", code)
		}
		var doc report.DiscoverDocument
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid discover JSON: %v", err)
		}
		if len(doc.Results) != 1 || !strings.Contains(doc.Results[0].Error, "503") {
			t.Errorf("results = %+v, want source error", doc.Results)
		}
		if !strings.Contains(stderr.String(), "subclean: discover example.test:") {
			t.Errorf("stderr = %q", stderr.String())
		}
	})

	t.Run("debug summary", func(t *testing.T) {
		w := newTestWorld(t)
		w.crtExtra["example.test"] = func(wr http.ResponseWriter, r *http.Request) {
			io.WriteString(wr, fixture(t, "crt_example.json"))
		}
		app, _, stderr := newCLIApp(t, w, "", nil)
		if code := app.Run(context.Background(), []string{"discover", "-debug", "example.test"}); code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		for _, want := range []string{
			"subdomain discovery finished",
			"raw_names=9",
			"subdomains=4",
			"duplicates=2",
			"apex=1",
			"out_of_scope=1",
			"invalid=1",
		} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("debug stderr missing %q:\n%s", want, stderr.String())
			}
		}
	})
}

func TestCLIDiscoverTakeoverCertSpotterSource(t *testing.T) {
	w := newTestWorld(t)
	w.setupCleanDomain(t, "clean.test")
	w.crtExtra["clean.test"] = func(wr http.ResponseWriter, r *http.Request) {
		wr.WriteHeader(http.StatusBadGateway)
	}
	w.certExtra["clean.test"] = func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, `[{"dns_names":["www.clean.test"]}]`)
	}
	w.res.cname["www.clean.test"] = ""

	app, stdout, stderr := newCLIApp(t, w, "", nil)
	code := app.Run(context.Background(), []string{"takeover", "-discover", "-discover-source", "certspotter", "-json", "clean.test"})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	doc := decodeReport(t, stdout.String())
	if len(doc.Results) != 2 || doc.Results[0].Discovery == nil {
		t.Fatalf("unexpected results: %+v", doc.Results)
	}
	if doc.Results[0].Discovery.Source != "certspotter" {
		t.Errorf("source = %q, want certspotter", doc.Results[0].Discovery.Source)
	}
	if doc.Results[1].Domain != "www.clean.test" || doc.Results[1].Takeover == nil {
		t.Errorf("discovered host not scanned: %+v", doc.Results[1])
	}
}
