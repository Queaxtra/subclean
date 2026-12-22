package test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/queaxtra/subclean/internal/discover"
	"github.com/queaxtra/subclean/internal/finding"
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
}

func TestDiscoverErrors(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		c := &discover.Checker{HTTP: srv.Client(), BaseURL: srv.URL}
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
