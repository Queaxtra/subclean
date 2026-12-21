package test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/domainname"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/rdap"
)

var rdapNow = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

// rdapDomainJSON renders a minimal RDAP domain object.
func rdapDomainJSON(name string, expiry time.Time, statuses ...string) string {
	events := []map[string]string{
		{"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"},
		{"eventAction": "expiration", "eventDate": expiry.UTC().Format(time.RFC3339)},
	}
	if statuses == nil {
		statuses = []string{"active"}
	}
	doc := map[string]any{
		"objectClassName": "domain",
		"ldhName":         strings.ToUpper(name),
		"status":          statuses,
		"events":          events,
		"entities": []map[string]any{{
			"objectClassName": "entity",
			"roles":           []string{"registrar"},
			"vcardArray": []any{"vcard", [][]any{
				{"version", map[string]any{}, "text", "4.0"},
				{"fn", map[string]any{}, "text", "Test Registrar"},
			}},
		}},
		"secureDNS": map[string]any{"delegationSigned": true},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(data)
}

type rdapMock struct {
	srv              *httptest.Server
	bootstrapHits    atomic.Int32
	domainHits       atomic.Int32
	requestedDomains chan string
	bootstrapDelay   time.Duration
}

// newRDAPMock serves the IANA bootstrap document and RDAP domain lookups.
func newRDAPMock(t *testing.T, extra map[string]http.HandlerFunc) *rdapMock {
	t.Helper()
	m := &rdapMock{requestedDomains: make(chan string, 64)}
	bootstrap := fixture(t, "rdap_bootstrap.json")
	example := fixture(t, "rdap_example_test.json")
	far := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	expired := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	soon := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)

	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/bootstrap/dns.json", func(w http.ResponseWriter, r *http.Request) {
		m.bootstrapHits.Add(1)
		if m.bootstrapDelay > 0 {
			time.Sleep(m.bootstrapDelay)
		}
		io.WriteString(w, strings.ReplaceAll(bootstrap, "__BASE__", srv.URL))
	})
	mux.HandleFunc("/rdap/domain/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/rdap/domain/")
		m.domainHits.Add(1)
		select {
		case m.requestedDomains <- name:
		default:
		}
		if handler, ok := extra[name]; ok {
			handler(w, r)
			return
		}
		switch name {
		case "example.test":
			io.WriteString(w, example)
		case "far.test":
			io.WriteString(w, rdapDomainJSON(name, far))
		case "soon.test":
			io.WriteString(w, rdapDomainJSON(name, soon))
		case "expired.test":
			io.WriteString(w, rdapDomainJSON(name, expired))
		case "hold.test":
			io.WriteString(w, rdapDomainJSON(name, far, "client hold"))
		case "pending.test":
			io.WriteString(w, rdapDomainJSON(name, far, "pending delete"))
		case "missing.test":
			w.Header().Set("Content-Type", "application/rdap+json")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errorCode":404,"title":"Not Found","description":["No matching record found"]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errorCode":404,"title":"Not Found"}`)
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	m.srv = srv
	return m
}

func newRDAPChecker(m *rdapMock) *rdap.Checker {
	return &rdap.Checker{
		HTTP:         m.srv.Client(),
		BootstrapURL: m.srv.URL + "/bootstrap/dns.json",
		Now:          func() time.Time { return rdapNow },
	}
}

func TestRDAPBootstrapAndParse(t *testing.T) {
	m := newRDAPMock(t, nil)
	checker := newRDAPChecker(m)
	ctx := context.Background()

	reg, err := checker.Check(ctx, "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !reg.Found || reg.Source != "rdap" || reg.Domain != "example.test" {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	if reg.Registrar != "Example Registrar, Inc." {
		t.Errorf("Registrar = %q", reg.Registrar)
	}
	if len(reg.Statuses) != 1 || reg.Statuses[0] != "client transfer prohibited" {
		t.Errorf("Statuses = %v", reg.Statuses)
	}
	wantExpiry := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	if reg.Expires == nil || !reg.Expires.Equal(wantExpiry) {
		t.Errorf("Expires = %v, want %v", reg.Expires, wantExpiry)
	}
	if reg.Registered == nil || !reg.Registered.Equal(time.Date(2020, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("Registered = %v", reg.Registered)
	}
	if reg.Updated == nil || !reg.Updated.Equal(time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC)) {
		t.Errorf("Updated = %v", reg.Updated)
	}
	if reg.DaysLeft == nil || *reg.DaysLeft != 25 {
		t.Errorf("DaysLeft = %v, want 25", reg.DaysLeft)
	}
	if reg.DNSSEC == nil || !*reg.DNSSEC {
		t.Errorf("DNSSEC = %v, want true", reg.DNSSEC)
	}
	requireFinding(t, reg.Findings, "rdap.expiring_soon", finding.High)

	if got := m.bootstrapHits.Load(); got != 1 {
		t.Errorf("bootstrap fetches = %d, want 1", got)
	}

	// A second lookup must reuse the cached bootstrap table.
	far, err := checker.Check(ctx, "far.test")
	if err != nil {
		t.Fatalf("Check far.test: %v", err)
	}
	if len(far.Findings) != 0 {
		t.Errorf("far.test should be healthy, got %+v", far.Findings)
	}
	if far.DaysLeft == nil || *far.DaysLeft <= 30 {
		t.Errorf("far.test DaysLeft = %v, want > 30", far.DaysLeft)
	}
	if got := m.bootstrapHits.Load(); got != 1 {
		t.Errorf("bootstrap fetches after second check = %d, want 1 (cached)", got)
	}

	// A 404 from RDAP is a definitive "not registered" answer.
	missing, err := checker.Check(ctx, "missing.test")
	if err != nil {
		t.Fatalf("Check missing.test: %v", err)
	}
	if missing.Found || missing.Source != "rdap" {
		t.Fatalf("unexpected missing record: %+v", missing)
	}
	requireFinding(t, missing.Findings, "rdap.not_registered", finding.High)
}

func TestRDAPSubdomainUsesBaseDomain(t *testing.T) {
	m := newRDAPMock(t, nil)
	checker := newRDAPChecker(m)
	reg, err := checker.Check(context.Background(), "www.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if reg.Domain != "example.test" {
		t.Errorf("Domain = %q, want registrable example.test", reg.Domain)
	}
	select {
	case requested := <-m.requestedDomains:
		if requested != "example.test" {
			t.Errorf("requested domain = %q, want example.test", requested)
		}
	default:
		t.Fatal("no RDAP request recorded")
	}
}

func TestRDAPExpiryAndStatusFindings(t *testing.T) {
	m := newRDAPMock(t, nil)
	checker := newRDAPChecker(m)
	ctx := context.Background()

	t.Run("expired", func(t *testing.T) {
		reg, err := checker.Check(ctx, "expired.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if reg.DaysLeft == nil || *reg.DaysLeft >= 0 {
			t.Errorf("DaysLeft = %v, want negative", reg.DaysLeft)
		}
		requireFinding(t, reg.Findings, "rdap.expired", finding.Critical)
	})

	t.Run("client hold", func(t *testing.T) {
		reg, err := checker.Check(ctx, "hold.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		requireFinding(t, reg.Findings, "rdap.on_hold", finding.Medium)
	})

	t.Run("pending delete", func(t *testing.T) {
		reg, err := checker.Check(ctx, "pending.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		requireFinding(t, reg.Findings, "rdap.pending_delete", finding.High)
	})

	t.Run("camelCase EPP statuses", func(t *testing.T) {
		m2 := newRDAPMock(t, map[string]http.HandlerFunc{
			"camel.test": func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, rdapDomainJSON("camel.test", time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC), "clientHold", "pendingDelete", "pendingTransfer"))
			},
		})
		reg, err := newRDAPChecker(m2).Check(ctx, "camel.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		requireFinding(t, reg.Findings, "rdap.on_hold", finding.Medium)
		requireFinding(t, reg.Findings, "rdap.pending_delete", finding.High)
		requireFinding(t, reg.Findings, "rdap.pending_transfer", finding.Low)
	})

	t.Run("custom warning threshold", func(t *testing.T) {
		short := newRDAPChecker(m)
		short.ExpiryWarn = 10 * 24 * time.Hour
		reg, err := short.Check(ctx, "soon.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if f := findCode(reg.Findings, "rdap.expiring_soon"); f != nil {
			t.Errorf("15 days left should not warn with a 10 day threshold: %+v", f)
		}
	})
}

// startWhoisServer runs a TCP listener that reads one query line and writes
// response, mimicking a port 43 WHOIS server.
func startWhoisServer(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 256)
				_, _ = c.Read(buf) // one query line is enough
				io.WriteString(c, response)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func failingDial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, fmt.Errorf("dial %s: connection refused", addr)
}

func TestRDAPWhoisFallbackOnHTTPError(t *testing.T) {
	m := newRDAPMock(t, map[string]http.HandlerFunc{
		"boom.test": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `{"errorCode":500,"title":"Internal Server Error","description":["registry database offline"]}`)
		},
	})
	iana := startWhoisServer(t, fixture(t, "whois_iana_test.txt"))
	whois := startWhoisServer(t, fixture(t, "whois_example_test.txt"))

	checker := newRDAPChecker(m)
	checker.Dial = mappedDial(map[string]string{
		"whois.iana.org:43": iana,
		"whois.nic.test:43": whois,
	})
	reg, err := checker.Check(context.Background(), "boom.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if reg.Source != "whois" || !reg.Found {
		t.Fatalf("expected a WHOIS registration, got %+v", reg)
	}
	if reg.Registrar != "Example Registrar, Inc." {
		t.Errorf("Registrar = %q", reg.Registrar)
	}
	if reg.Expires == nil || !reg.Expires.Equal(time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("Expires = %v", reg.Expires)
	}
	if len(reg.Statuses) != 1 || reg.Statuses[0] != "clientTransferProhibited" {
		t.Errorf("Statuses = %v", reg.Statuses)
	}
	if reg.DNSSEC == nil || !*reg.DNSSEC {
		t.Errorf("DNSSEC = %v, want true", reg.DNSSEC)
	}
	if reg.DaysLeft == nil || *reg.DaysLeft != 25 {
		t.Errorf("DaysLeft = %v, want 25", reg.DaysLeft)
	}
	requireFinding(t, reg.Findings, "rdap.expiring_soon", finding.High)
}

func TestRDAPWhoisCamelCaseStatus(t *testing.T) {
	m := newRDAPMock(t, nil)
	iana := startWhoisServer(t, "domain: ZZ\nrefer: whois.nic.zz\n")
	whois := startWhoisServer(t, "Domain Name: HELD.ZZ\nRegistrar: Example Registrar\nRegistry Expiry Date: 2028-01-01T00:00:00Z\nDomain Status: clientHold https://icann.org/epp#clientHold\n")

	checker := newRDAPChecker(m)
	checker.Dial = mappedDial(map[string]string{
		"whois.iana.org:43": iana,
		"whois.nic.zz:43":   whois,
	})
	reg, err := checker.Check(context.Background(), "held.zz")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if reg.Source != "whois" || !reg.Found {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	requireFinding(t, reg.Findings, "rdap.on_hold", finding.Medium)
}

func TestRDAPWhoisForTLDWithoutBootstrapEntry(t *testing.T) {
	m := newRDAPMock(t, nil)
	iana := startWhoisServer(t, "domain: ZZ\nrefer: whois.nic.zz\n")
	whois := startWhoisServer(t, fixture(t, "whois_example_test.txt"))

	checker := newRDAPChecker(m)
	checker.Dial = mappedDial(map[string]string{
		"whois.iana.org:43": iana,
		"whois.nic.zz:43":   whois,
	})
	reg, err := checker.Check(context.Background(), "example.zz")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if reg.Source != "whois" || !reg.Found || reg.Domain != "example.zz" {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	if got := m.domainHits.Load(); got != 0 {
		t.Errorf("RDAP must not be queried for a TLD missing from bootstrap, got %d hits", got)
	}
}

func TestRDAPWhoisNotFound(t *testing.T) {
	m := newRDAPMock(t, nil)
	iana := startWhoisServer(t, "domain: ZZ\nrefer: whois.nic.zz\n")
	whois := startWhoisServer(t, "No match for \"gone.zz\".\n>>> Last update of whois database: 2026-12-21T00:00:00Z <<<\n")

	checker := newRDAPChecker(m)
	checker.Dial = mappedDial(map[string]string{
		"whois.iana.org:43": iana,
		"whois.nic.zz:43":   whois,
	})
	reg, err := checker.Check(context.Background(), "gone.zz")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if reg.Found || reg.Source != "whois" {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	requireFinding(t, reg.Findings, "rdap.not_registered", finding.High)
}

func TestRDAPFailurePaths(t *testing.T) {
	t.Run("rdap and whois both fail", func(t *testing.T) {
		m := newRDAPMock(t, map[string]http.HandlerFunc{
			"boom.test": func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
			},
		})
		checker := newRDAPChecker(m)
		checker.Dial = failingDial
		_, err := checker.Check(context.Background(), "boom.test")
		if err == nil {
			t.Fatal("expected an error when both RDAP and WHOIS fail")
		}
		if !strings.Contains(err.Error(), "whois fallback") {
			t.Errorf("error = %v, want both sources mentioned", err)
		}
	})

	t.Run("bootstrap failure still allows whois", func(t *testing.T) {
		m := newRDAPMock(t, nil)
		iana := startWhoisServer(t, fixture(t, "whois_iana_test.txt"))
		whois := startWhoisServer(t, fixture(t, "whois_example_test.txt"))
		checker := &rdap.Checker{
			HTTP:         m.srv.Client(),
			BootstrapURL: m.srv.URL + "/bootstrap/does-not-exist.json",
			Now:          func() time.Time { return rdapNow },
		}
		checker.Dial = mappedDial(map[string]string{
			"whois.iana.org:43": iana,
			"whois.nic.test:43": whois,
		})
		reg, err := checker.Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if reg.Source != "whois" || !reg.Found {
			t.Fatalf("unexpected registration: %+v", reg)
		}
	})

	t.Run("whois not found is not an error", func(t *testing.T) {
		m := newRDAPMock(t, nil)
		iana := startWhoisServer(t, "domain: ZZ\nrefer: whois.nic.zz\n")
		whois := startWhoisServer(t, "NOT FOUND\n")
		checker := newRDAPChecker(m)
		checker.Dial = mappedDial(map[string]string{
			"whois.iana.org:43": iana,
			"whois.nic.zz:43":   whois,
		})
		reg, err := checker.Check(context.Background(), "absent.zz")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if reg.Found {
			t.Fatalf("unexpected found record: %+v", reg)
		}
		requireFinding(t, reg.Findings, "rdap.not_registered", finding.High)
	})
}

func TestRDAPRateLimitProblemDetails(t *testing.T) {
	m := newRDAPMock(t, map[string]http.HandlerFunc{
		"slow.test": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			io.WriteString(w, `{"errorCode":429,"title":"Too Many Requests","description":["slow down"]}`)
		},
	})
	checker := newRDAPChecker(m)
	checker.Dial = failingDial
	_, err := checker.Check(context.Background(), "slow.test")
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), "Too Many Requests") {
		t.Errorf("error = %v, want HTTP status and problem title", err)
	}
}

func TestBaseDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":             "example.com",
		"EXAMPLE.COM.":            "example.com",
		"www.example.com":         "example.com",
		"a.b.c.example.com":       "example.com",
		"shop.example.co.uk":      "example.co.uk",
		"deep.sub.example.com.tr": "example.com.tr",
		"foo.bar.test":            "bar.test",
		"localhost":               "localhost",
		"192.0.2.10":              "192.0.2.10",
		"":                        "",
		"xn--bcher-kva.example":   "xn--bcher-kva.example",
		"api.mail.example.com.br": "example.com.br",
		"www.example.co.jp":       "example.co.jp",
	}
	for input, want := range cases {
		if got := domainname.BaseDomain(input); got != want {
			t.Errorf("BaseDomain(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRDAPBootstrapFetchedOnceConcurrently(t *testing.T) {
	m := newRDAPMock(t, nil)
	m.bootstrapDelay = 100 * time.Millisecond
	checker := newRDAPChecker(m)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, err := checker.Check(context.Background(), "far.test")
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Check: %v", err)
		}
	}
	if got := m.bootstrapHits.Load(); got != 1 {
		t.Errorf("bootstrap fetches = %d, want 1 shared fetch for concurrent callers", got)
	}
}

func TestRDAPWhoisFormatVariants(t *testing.T) {
	cases := []struct {
		name     string
		response string
		check    func(t *testing.T, reg *rdap.Registration)
	}{
		{
			name:     "jprs .jp",
			response: fixture(t, "whois_jprs.txt"),
			check: func(t *testing.T, reg *rdap.Registration) {
				if !reg.Found {
					t.Fatal("rakuten.co.jp style record must be found")
				}
				if reg.Expires == nil || !reg.Expires.Equal(time.Date(2027, 2, 28, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("Expires = %v, want 2027-02-28", reg.Expires)
				}
				if reg.Registered == nil || !reg.Registered.Equal(time.Date(1997, 2, 7, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("Registered = %v, want 1997-02-07", reg.Registered)
				}
			},
		},
		{
			name:     "trabis .tr",
			response: fixture(t, "whois_tr.txt"),
			check: func(t *testing.T, reg *rdap.Registration) {
				if reg.Expires == nil || !reg.Expires.Equal(time.Date(2027, 8, 22, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("Expires = %v, want 2027-08-22", reg.Expires)
				}
				if reg.Registered == nil || !reg.Registered.Equal(time.Date(2001, 8, 23, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("Registered = %v, want 2001-08-23", reg.Registered)
				}
				if !strings.Contains(reg.Registrar, "ODTÜ") {
					t.Errorf("Registrar = %q, want ODTÜ organization from the Registrar section", reg.Registrar)
				}
				if len(reg.Statuses) != 1 || reg.Statuses[0] != "Active" {
					t.Errorf("Statuses = %v, want [Active]", reg.Statuses)
				}
			},
		},
		{
			name:     "dns belgium .be",
			response: fixture(t, "whois_be.txt"),
			check: func(t *testing.T, reg *rdap.Registration) {
				if !reg.Found {
					t.Fatal(".be record must be found")
				}
				if reg.Registrar != "BELNET" {
					t.Errorf("Registrar = %q, want BELNET from the Registrar section", reg.Registrar)
				}
				if reg.Registered == nil || !reg.Registered.Equal(time.Date(1996, 2, 22, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("Registered = %v, want 1996-02-22", reg.Registered)
				}
				if len(reg.Statuses) != 1 || reg.Statuses[0] != "NOT AVAILABLE" {
					t.Errorf("Statuses = %v, want [NOT AVAILABLE]", reg.Statuses)
				}
			},
		},
		{
			name:     "dns pt .pt",
			response: fixture(t, "whois_pt.txt"),
			check: func(t *testing.T, reg *rdap.Registration) {
				if reg.Expires == nil || !reg.Expires.Equal(time.Date(2027, 11, 2, 23, 59, 0, 0, time.UTC)) {
					t.Errorf("Expires = %v, want 2027-11-02 23:59", reg.Expires)
				}
				if reg.Registered == nil || !reg.Registered.Equal(time.Date(2002, 10, 30, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("Registered = %v, want 2002-10-30", reg.Registered)
				}
				if len(reg.Statuses) != 1 || reg.Statuses[0] != "Registered" {
					t.Errorf("Statuses = %v, want [Registered]", reg.Statuses)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := lookupWhoisFixture(t, tc.response)
			tc.check(t, reg)
		})
	}
}

func lookupWhoisFixture(t *testing.T, response string) *rdap.Registration {
	t.Helper()
	m := newRDAPMock(t, nil)
	iana := startWhoisServer(t, "domain: ZZ\nrefer: whois.nic.zz\n")
	whois := startWhoisServer(t, response)
	checker := newRDAPChecker(m)
	checker.Dial = mappedDial(map[string]string{
		"whois.iana.org:43": iana,
		"whois.nic.zz:43":   whois,
	})
	reg, err := checker.Check(context.Background(), "example.zz")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return reg
}

func TestRDAPWhoisBlockedReplyIsError(t *testing.T) {
	m := newRDAPMock(t, nil)
	iana := startWhoisServer(t, "domain: ZZ\nrefer: whois.nic.zz\n")
	whois := startWhoisServer(t, fixture(t, "whois_blocked.txt"))
	checker := newRDAPChecker(m)
	checker.Dial = mappedDial(map[string]string{
		"whois.iana.org:43": iana,
		"whois.nic.zz:43":   whois,
	})
	_, err := checker.Check(context.Background(), "sbb.zz")
	if err == nil {
		t.Fatal("an access-denied WHOIS reply must be an error, not 'not registered'")
	}
	if !strings.Contains(err.Error(), "unrecognised WHOIS reply") {
		t.Errorf("error = %v, want unrecognised reply context", err)
	}
}

func TestRDAPWhoisNotFoundTextInsideFieldIsStillRegistered(t *testing.T) {
	response := "Domain Name: EXAMPLE.ZZ\nRegistrar Organization: Not Found\nRegistry Expiry Date: 2028-01-01T00:00:00Z\n"
	reg := lookupWhoisFixture(t, response)
	if !reg.Found {
		t.Fatal("a field value reading 'Not Found' must not mark the domain as unregistered")
	}
	if reg.Registrar != "Not Found" {
		t.Errorf("Registrar = %q, want %q", reg.Registrar, "Not Found")
	}
	if f := findCode(reg.Findings, "rdap.not_registered"); f != nil {
		t.Errorf("unexpected not_registered finding: %+v", f)
	}
}
