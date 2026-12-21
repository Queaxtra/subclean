// Package test holds subclean's offline test suite: a mock resolver, mock DNS
// and WHOIS TCP servers, httptest payload servers and shared fixtures.
package test

import (
	"context"
	"embed"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/resolver"
)

//go:embed fixtures/*
var fixtures embed.FS

// fixture returns the contents of test/fixtures/<name>.
func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := fixtures.ReadFile("fixtures/" + name)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(data)
}

// dnsNotFound builds the same kind of error net.Resolver returns for NXDOMAIN
// or NODATA.
func dnsNotFound(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// dnsTimeout builds a non-definitive DNS failure (timeout) that checkers must
// treat as an execution error, not as a negative answer.
func dnsTimeout(host string) error {
	return &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// mockResolver is an offline, concurrency-safe resolver.Resolver.
//
// LookupCNAME semantics: cname[host] == "" means host exists without a CNAME
// (the lookup returns host itself); a missing entry means NXDOMAIN. Every
// lookup kind has an optional error map to inject failures.
type mockResolver struct {
	mu sync.Mutex

	cname    map[string]string
	cnameErr map[string]error

	txt         map[string][]string
	txtWildcard map[string][]string // keyed by host suffix, e.g. "._domainkey.example.test"
	txtErr      map[string]error

	ns    map[string][]*net.NS
	nsErr map[string]error

	ip    map[string][]net.IP
	ipErr map[string]error

	calls atomic.Int64
}

func newMockResolver() *mockResolver {
	return &mockResolver{
		cname:       make(map[string]string),
		cnameErr:    make(map[string]error),
		txt:         make(map[string][]string),
		txtWildcard: make(map[string][]string),
		txtErr:      make(map[string]error),
		ns:          make(map[string][]*net.NS),
		nsErr:       make(map[string]error),
		ip:          make(map[string][]net.IP),
		ipErr:       make(map[string]error),
	}
}

func (m *mockResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.calls.Add(1)
	host = normalizeHost(host)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.cnameErr[host]; ok {
		return "", err
	}
	if target, ok := m.cname[host]; ok {
		if target == "" {
			return host + ".", nil
		}
		if !strings.HasSuffix(target, ".") {
			target += "."
		}
		return target, nil
	}
	return "", dnsNotFound(host)
}

func (m *mockResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.calls.Add(1)
	host = normalizeHost(host)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.txtErr[host]; ok {
		return nil, err
	}
	if records, ok := m.txt[host]; ok {
		return append([]string(nil), records...), nil
	}
	for suffix, records := range m.txtWildcard {
		if strings.HasSuffix(host, normalizeHost(suffix)) {
			return append([]string(nil), records...), nil
		}
	}
	return nil, dnsNotFound(host)
}

func (m *mockResolver) LookupNS(ctx context.Context, domain string) ([]*net.NS, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.calls.Add(1)
	domain = normalizeHost(domain)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.nsErr[domain]; ok {
		return nil, err
	}
	if servers, ok := m.ns[domain]; ok {
		return append([]*net.NS(nil), servers...), nil
	}
	return nil, dnsNotFound(domain)
}

func (m *mockResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.calls.Add(1)
	host = normalizeHost(host)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.ipErr[host]; ok {
		return nil, err
	}
	if ips, ok := m.ip[host]; ok {
		return append([]net.IP(nil), ips...), nil
	}
	return nil, dnsNotFound(host)
}

// rewriteTransport sends every request to the local httptest server while
// preserving the original Host header and path, so takeover probes for
// https://unclaimed.vercel-dns.com/ hit the mock handler keyed by host.
type rewriteTransport struct {
	scheme string
	host   string
	base   http.RoundTripper
}

func (t *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Host = req.URL.Host
	clone.URL.Scheme = t.scheme
	clone.URL.Host = t.host
	return t.base.RoundTrip(clone)
}

// rewriteClient returns an http.Client that routes all traffic to srv.
func rewriteClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	base := srv.Client().Transport
	if base == nil {
		base = http.DefaultTransport
	}
	return &http.Client{
		Transport: &rewriteTransport{scheme: u.Scheme, host: u.Host, base: base},
	}
}

// mappedDial returns a Dial function that rewrites configured addresses to
// local test listeners and dials everything else normally.
func mappedDial(mapping map[string]string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if target, ok := mapping[addr]; ok {
			addr = target
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

func findCode(findings []finding.Finding, code string) *finding.Finding {
	for i := range findings {
		if findings[i].Code == code {
			return &findings[i]
		}
	}
	return nil
}

func requireFinding(t *testing.T, findings []finding.Finding, code string, wantSeverity finding.Severity) finding.Finding {
	t.Helper()
	f := findCode(findings, code)
	if f == nil {
		var codes []string
		for _, x := range findings {
			codes = append(codes, x.Code+"("+x.Severity.String()+")")
		}
		t.Fatalf("expected finding %q, got%v", code, codes)
	}
	if f.Severity != wantSeverity {
		t.Fatalf("finding %q severity = %s, want %s", code, f.Severity, wantSeverity)
	}
	return *f
}

func filterCodes(findings []finding.Finding, prefix string) []finding.Finding {
	var out []finding.Finding
	for _, f := range findings {
		if strings.HasPrefix(f.Code, prefix) {
			out = append(out, f)
		}
	}
	return out
}

func TestResolverDefaults(t *testing.T) {
	r := resolver.New(0)
	if r.Timeout != 5*time.Second {
		t.Errorf("Timeout = %v, want 5s default", r.Timeout)
	}
	if r.Resolver == nil || !r.Resolver.PreferGo {
		t.Error("New must wire a net.Resolver with PreferGo enabled")
	}
	if custom := resolver.New(2 * time.Second); custom.Timeout != 2*time.Second {
		t.Errorf("Timeout = %v, want 2s", custom.Timeout)
	}
}
