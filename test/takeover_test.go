package test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/takeover"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTakeoverServer starts an httptest.Server that plays every provider's edge
// and returns a client that routes all probe hosts to it.
func newTakeoverServer(t *testing.T) (*httptest.Server, *http.Client) {
	t.Helper()
	vercel := fixture(t, "vercel_404.html")
	github := fixture(t, "github_pages_404.html")
	heroku := fixture(t, "heroku_404.html")
	s3 := fixture(t, "s3_nosuchbucket.xml")
	netlify := fixture(t, "netlify_404.html")
	cloudfront := fixture(t, "cloudfront_403.html")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "unclaimed.vercel-dns.com":
			w.Header().Set("X-Vercel-Error", "DEPLOYMENT_NOT_FOUND")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, vercel)
		case "healthy.vercel-dns.com":
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, "<h1>welcome to my app</h1>")
		case "unclaimed.github.io":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, github)
		case "live404.vercel-dns.com":
			// A real, deployed Vercel project returning its own 404 page.
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html><head><title>404: NOT_FOUND</title></head><body><h1>404: NOT_FOUND</h1><p>Code: NOT_FOUND</p></body></html>")
		case "unclaimed.herokuapp.com":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, heroku)
		case "unclaimed.bitbucket.io":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "Repository not found")
		case "unclaimed.ghost.io":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "Site unavailable")
		case "unclaimed.youtrack.cloud":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "team.example is not a registered InCloud YouTrack")
		case "unclaimed.helpscoutdocs.com":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "No settings were found for this company:")
		case "unclaimed.s3-website-us-east-1.amazonaws.com":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, s3)
		case "unclaimed.netlify.app":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, netlify)
		case "unclaimed.cloudfront.net":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, cloudfront)
		case "unclaimed.local.test":
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, "This site is UNCLAIMED LOCAL")
		default:
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, "ok")
		}
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, rewriteClient(t, srv)
}

func addCNAME(m *mockResolver, host, target string) {
	m.cname[normalizeHost(host)] = target
}

func addIP(m *mockResolver, host, ip string) {
	m.ip[normalizeHost(host)] = []net.IP{net.ParseIP(ip)}
}

func TestTakeoverFingerprintVulnerable(t *testing.T) {
	_, client := newTakeoverServer(t)
	cases := []struct {
		name     string
		host     string
		target   string
		provider string
		status   int
	}{
		{"vercel", "sub.example.test", "unclaimed.vercel-dns.com", "Vercel", 404},
		{"github pages", "blog.example.test", "unclaimed.github.io", "GitHub Pages", 404},
		{"heroku", "app.example.test", "unclaimed.herokuapp.com", "Heroku", 404},
		{"aws s3", "static.example.test", "unclaimed.s3-website-us-east-1.amazonaws.com", "AWS S3", 404},
		{"netlify", "docs.example.test", "unclaimed.netlify.app", "Netlify", 404},
		{"cloudfront", "cdn.example.test", "unclaimed.cloudfront.net", "CloudFront", 403},
		{"bitbucket", "code.example.test", "unclaimed.bitbucket.io", "Bitbucket", 404},
		{"ghost", "blog.example.test", "unclaimed.ghost.io", "Ghost", 404},
		{"youtrack", "issues.example.test", "unclaimed.youtrack.cloud", "JetBrains YouTrack", 404},
		{"help scout", "docs.example.test", "unclaimed.helpscoutdocs.com", "Help Scout", 404},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := newMockResolver()
			addCNAME(res, tc.host, tc.target)
			addCNAME(res, tc.target, "") // target exists
			addIP(res, tc.target, "203.0.113.10")

			c := &takeover.Checker{Resolver: res, HTTP: client}
			got, err := c.Check(context.Background(), tc.host)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if !got.Vulnerable || !got.FingerprintMatched || got.Dangling {
				t.Fatalf("unexpected result: %+v", got)
			}
			if got.Provider != tc.provider {
				t.Errorf("Provider = %q, want %q", got.Provider, tc.provider)
			}
			if got.ProbeStatus != tc.status {
				t.Errorf("ProbeStatus = %d, want %d", got.ProbeStatus, tc.status)
			}
			if got.Target != tc.target || len(got.Chain) != 1 || got.Chain[0] != tc.target {
				t.Errorf("target/chain = %q %v, want %q", got.Target, got.Chain, tc.target)
			}
			if !strings.HasPrefix(got.ProbeURL, "https://"+tc.target+"/") {
				t.Errorf("ProbeURL = %q", got.ProbeURL)
			}
			requireFinding(t, got.Findings, "takeover.fingerprint", finding.Critical)
		})
	}
}

func TestTakeoverHealthyProvider(t *testing.T) {
	_, client := newTakeoverServer(t)
	res := newMockResolver()
	addCNAME(res, "www.example.test", "healthy.vercel-dns.com")
	addCNAME(res, "healthy.vercel-dns.com", "")
	addIP(res, "healthy.vercel-dns.com", "203.0.113.20")

	c := &takeover.Checker{Resolver: res, HTTP: client}
	got, err := c.Check(context.Background(), "www.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Vulnerable || got.FingerprintMatched || got.Dangling || !got.TargetResolved {
		t.Fatalf("unexpected result: %+v", got)
	}
	if got.Provider != "Vercel" || got.ProbeStatus != 200 {
		t.Errorf("provider/status = %q/%d, want Vercel/200", got.Provider, got.ProbeStatus)
	}
	requireFinding(t, got.Findings, "takeover.provider_cname", finding.Info)
}

func TestTakeoverLiveVercel404IsNotVulnerable(t *testing.T) {
	_, client := newTakeoverServer(t)
	res := newMockResolver()
	addCNAME(res, "app.example.test", "live404.vercel-dns.com")
	addCNAME(res, "live404.vercel-dns.com", "")
	addIP(res, "live404.vercel-dns.com", "203.0.113.21")

	c := &takeover.Checker{Resolver: res, HTTP: client}
	got, err := c.Check(context.Background(), "app.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Vulnerable || got.FingerprintMatched {
		t.Fatalf("a deployed Vercel site returning 404 must not be flagged as takeover: %+v", got)
	}
	if got.ProbeStatus != 404 || got.Provider != "Vercel" {
		t.Errorf("provider/status = %q/%d, want Vercel/404", got.Provider, got.ProbeStatus)
	}
	requireFinding(t, got.Findings, "takeover.provider_cname", finding.Info)
}

func TestTakeoverNoCNAME(t *testing.T) {
	_, client := newTakeoverServer(t)
	res := newMockResolver()
	addCNAME(res, "example.test", "")

	c := &takeover.Checker{Resolver: res, HTTP: client}
	got, err := c.Check(context.Background(), "EXAMPLE.test.")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Host != "example.test" {
		t.Errorf("Host = %q, want normalized example.test", got.Host)
	}
	if got.Target != "" || got.Vulnerable || len(got.Findings) != 0 || got.ProbeURL != "" {
		t.Fatalf("unexpected result for host without CNAME: %+v", got)
	}
}

func TestTakeoverCNAMEChain(t *testing.T) {
	_, client := newTakeoverServer(t)
	res := newMockResolver()
	addCNAME(res, "a.example.test", "b.example.test")
	addCNAME(res, "b.example.test", "unclaimed.vercel-dns.com")
	addCNAME(res, "unclaimed.vercel-dns.com", "")
	addIP(res, "unclaimed.vercel-dns.com", "203.0.113.10")

	c := &takeover.Checker{Resolver: res, HTTP: client}
	got, err := c.Check(context.Background(), "a.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	wantChain := []string{"b.example.test", "unclaimed.vercel-dns.com"}
	if len(got.Chain) != len(wantChain) || got.Chain[0] != wantChain[0] || got.Chain[1] != wantChain[1] {
		t.Errorf("Chain = %v, want %v", got.Chain, wantChain)
	}
	if !got.Vulnerable || got.Provider != "Vercel" {
		t.Fatalf("unexpected result: %+v", got)
	}
	requireFinding(t, got.Findings, "takeover.fingerprint", finding.Critical)
}

func TestTakeoverDanglingProvider(t *testing.T) {
	t.Run("elastic beanstalk nxdomain is critical", func(t *testing.T) {
		res := newMockResolver()
		addCNAME(res, "old.example.test", "gone.us-east-1.elasticbeanstalk.com")

		c := &takeover.Checker{Resolver: res}
		got, err := c.Check(context.Background(), "old.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !got.Dangling || !got.Vulnerable || got.Provider != "AWS Elastic Beanstalk" || got.TargetResolved {
			t.Fatalf("unexpected result: %+v", got)
		}
		requireFinding(t, got.Findings, "takeover.dangling", finding.Critical)
		if got.ProbeURL != "" {
			t.Errorf("no HTTP probe should run for an NXDOMAIN target, got %q", got.ProbeURL)
		}
	})

	t.Run("s3 website without bucket is high", func(t *testing.T) {
		res := newMockResolver()
		addCNAME(res, "bucket.example.test", "ghost.s3-website-us-east-1.amazonaws.com")

		c := &takeover.Checker{Resolver: res}
		got, err := c.Check(context.Background(), "bucket.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !got.Dangling || !got.Vulnerable || got.Provider != "AWS S3" {
			t.Fatalf("unexpected result: %+v", got)
		}
		requireFinding(t, got.Findings, "takeover.dangling", finding.High)
	})

	t.Run("discourse nxdomain is critical", func(t *testing.T) {
		res := newMockResolver()
		addCNAME(res, "forum.example.test", "gone.trydiscourse.com")

		c := &takeover.Checker{Resolver: res}
		got, err := c.Check(context.Background(), "forum.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !got.Dangling || !got.Vulnerable || got.Provider != "Discourse" {
			t.Fatalf("unexpected result: %+v", got)
		}
		requireFinding(t, got.Findings, "takeover.dangling", finding.Critical)
	})

	t.Run("unknown provider is a dangling CNAME", func(t *testing.T) {
		res := newMockResolver()
		addCNAME(res, "stale.example.test", "old.dangling.test")

		c := &takeover.Checker{Resolver: res}
		got, err := c.Check(context.Background(), "stale.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !got.Dangling || !got.Vulnerable || got.Provider != "" {
			t.Fatalf("unexpected result: %+v", got)
		}
		if got.Target != "old.dangling.test" {
			t.Errorf("Target = %q, want old.dangling.test", got.Target)
		}
		requireFinding(t, got.Findings, "takeover.dangling_unknown", finding.High)
	})
}

func TestTakeoverCNAMELoop(t *testing.T) {
	res := newMockResolver()
	addCNAME(res, "a.example.test", "b.example.test")
	addCNAME(res, "b.example.test", "a.example.test")

	c := &takeover.Checker{Resolver: res}
	got, err := c.Check(context.Background(), "a.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Vulnerable || got.Dangling {
		t.Fatalf("loop must not be vulnerable: %+v", got)
	}
	requireFinding(t, got.Findings, "takeover.cname_loop", finding.Low)
	if got.Chain[0] != "b.example.test" || len(got.Chain) != 1 {
		t.Errorf("Chain = %v, want [b.example.test]", got.Chain)
	}
}

func TestTakeoverCNAMETargetWithoutSignature(t *testing.T) {
	res := newMockResolver()
	addCNAME(res, "www.example.test", "hosting.example.net")
	addCNAME(res, "hosting.example.net", "")
	addIP(res, "hosting.example.net", "198.51.100.7")

	c := &takeover.Checker{Resolver: res}
	got, err := c.Check(context.Background(), "www.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Vulnerable || got.Dangling || !got.TargetResolved || got.Provider != "" {
		t.Fatalf("unexpected result: %+v", got)
	}
	requireFinding(t, got.Findings, "takeover.cname", finding.Info)
	if got.ProbeURL != "" {
		t.Errorf("unknown signatures must not be probed, got %q", got.ProbeURL)
	}
}

func TestTakeoverLookupErrors(t *testing.T) {
	t.Run("cname lookup failure", func(t *testing.T) {
		res := newMockResolver()
		res.cnameErr["broken.example.test"] = dnsTimeout("broken.example.test")

		c := &takeover.Checker{Resolver: res}
		got, err := c.Check(context.Background(), "broken.example.test")
		if err == nil {
			t.Fatal("expected an error for a timed-out CNAME lookup")
		}
		if got == nil || got.Host != "broken.example.test" {
			t.Fatalf("partial result should still identify the host: %+v", got)
		}
		if !strings.Contains(err.Error(), "lookup CNAME") {
			t.Errorf("error = %v, want lookup CNAME context", err)
		}
	})

	t.Run("target ip lookup failure", func(t *testing.T) {
		res := newMockResolver()
		addCNAME(res, "sub.example.test", "unclaimed.vercel-dns.com")
		addCNAME(res, "unclaimed.vercel-dns.com", "")
		res.ipErr["unclaimed.vercel-dns.com"] = dnsTimeout("unclaimed.vercel-dns.com")

		c := &takeover.Checker{Resolver: res}
		got, err := c.Check(context.Background(), "sub.example.test")
		if err == nil {
			t.Fatal("expected an error for a timed-out IP lookup")
		}
		if got == nil || got.Target != "unclaimed.vercel-dns.com" {
			t.Fatalf("partial result should keep the CNAME target: %+v", got)
		}
	})
}

func TestTakeoverProbeFailureIsInconclusive(t *testing.T) {
	res := newMockResolver()
	addCNAME(res, "www.example.test", "healthy.vercel-dns.com")
	addCNAME(res, "healthy.vercel-dns.com", "")
	addIP(res, "healthy.vercel-dns.com", "203.0.113.20")

	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection reset by peer")
	})}
	c := &takeover.Checker{Resolver: res, HTTP: failing}
	got, err := c.Check(context.Background(), "www.example.test")
	if err != nil {
		t.Fatalf("probe failure must not fail the check: %v", err)
	}
	if got.Vulnerable || got.FingerprintMatched || got.ProbeStatus != 0 {
		t.Fatalf("unexpected result: %+v", got)
	}
	f := requireFinding(t, got.Findings, "takeover.provider_cname", finding.Info)
	if !strings.Contains(f.Detail, "connection reset by peer") {
		t.Errorf("detail = %q, want probe error context", f.Detail)
	}
}

func TestTakeoverHTTPFallbackForHTTPSFailure(t *testing.T) {
	s3 := fixture(t, "s3_nosuchbucket.xml")
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme == "https" {
			return nil, errors.New("tls: handshake failure")
		}
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusNotFound)
		io.WriteString(rec, s3)
		return rec.Result(), nil
	})
	res := newMockResolver()
	addCNAME(res, "static.example.test", "gone.s3-website-us-east-1.amazonaws.com")
	addCNAME(res, "gone.s3-website-us-east-1.amazonaws.com", "")
	addIP(res, "gone.s3-website-us-east-1.amazonaws.com", "203.0.113.40")

	c := &takeover.Checker{Resolver: res, HTTP: &http.Client{Transport: transport}}
	got, err := c.Check(context.Background(), "static.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !got.Vulnerable || !got.FingerprintMatched || got.Provider != "AWS S3" {
		t.Fatalf("expected HTTP fallback to confirm the takeover: %+v", got)
	}
	if got.ProbeURL != "http://gone.s3-website-us-east-1.amazonaws.com/" {
		t.Errorf("ProbeURL = %q, want the HTTP fallback URL", got.ProbeURL)
	}
	requireFinding(t, got.Findings, "takeover.fingerprint", finding.Critical)
}

func TestTakeoverCustomSignatureScheme(t *testing.T) {
	_, client := newTakeoverServer(t)
	res := newMockResolver()
	addCNAME(res, "site.example.test", "unclaimed.local.test")
	addCNAME(res, "unclaimed.local.test", "")
	addIP(res, "unclaimed.local.test", "203.0.113.30")

	c := &takeover.Checker{
		Resolver: res,
		HTTP:     client,
		Signatures: []takeover.Signature{{
			Provider: "Local Test Cloud",
			Patterns: []string{"*.local.test"},
			Scheme:   "http",
			Fingerprints: []takeover.Fingerprint{
				{Status: 200, BodyContains: "unclaimed local"},
			},
		}},
	}
	got, err := c.Check(context.Background(), "site.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !got.Vulnerable || got.Provider != "Local Test Cloud" {
		t.Fatalf("unexpected result: %+v", got)
	}
	if got.ProbeURL != "http://unclaimed.local.test/" {
		t.Errorf("ProbeURL = %q, want http scheme from signature", got.ProbeURL)
	}
	requireFinding(t, got.Findings, "takeover.fingerprint", finding.Critical)
}

func TestTakeoverSignatureHostMatching(t *testing.T) {
	byProvider := make(map[string]takeover.Signature)
	for _, sig := range takeover.DefaultSignatures {
		byProvider[sig.Provider] = sig
	}
	cases := []struct {
		provider string
		host     string
		want     bool
	}{
		{"Vercel", "cname.vercel-dns.com", true},
		{"Vercel", "my-app.vercel-dns.com", true},
		{"Vercel", "evil-vercel-dns.com", false},
		{"Vercel", "vercel-dns.com.evil.test", false},
		{"AWS S3", "bucket.s3.amazonaws.com", true},
		{"AWS S3", "bucket.s3.eu-west-1.amazonaws.com", true},
		{"AWS S3", "bucket.s3-website-us-east-1.amazonaws.com", true},
		{"AWS S3", "bucket.s3-website.eu-west-1.amazonaws.com", true},
		{"AWS S3", "nots3.amazonaws.com", false},
		{"GitHub Pages", "user.github.io", true},
		{"GitHub Pages", "user.github.io.evil.test", false},
		{"CloudFront", "d111111abcdef8.cloudfront.net", true},
		{"Heroku", "app.herokudns.com", true},
		{"Netlify", "site.netlify.app", true},
		{"Bitbucket", "team.bitbucket.io", true},
		{"Bitbucket", "evilbitbucket.io", false},
		{"Ghost", "blog.ghost.io", true},
		{"Ngrok", "abc.ngrok.io", true},
		{"Readme.io", "docs.readme.io", true},
		{"JetBrains YouTrack", "team.youtrack.cloud", true},
		{"Help Scout", "docs.helpscoutdocs.com", true},
		{"UptimeRobot", "stats.uptimerobot.com", true},
		{"Discourse", "forum.trydiscourse.com", true},
		{"WordPress.com", "wordpress.com", true},
		{"WordPress.com", "myblog.wordpress.com", true},
		{"Worksites", "site.worksites.net", true},
	}
	for _, tc := range cases {
		sig, ok := byProvider[tc.provider]
		if !ok {
			t.Fatalf("provider %q missing from DefaultSignatures", tc.provider)
		}
		if got := sig.MatchHost(tc.host); got != tc.want {
			t.Errorf("%s.MatchHost(%q) = %v, want %v", tc.provider, tc.host, got, tc.want)
		}
	}
	if got := byProvider["Vercel"].ProbeScheme(); got != "https" {
		t.Errorf("default probe scheme = %q, want https", got)
	}
}

func TestFingerprintMatches(t *testing.T) {
	header := http.Header{}
	header.Set("X-Vercel-Error", "DEPLOYMENT_NOT_FOUND")
	body := strings.ToLower("<h1>404: not_found</h1> code: deployment_not_found")

	if !(takeover.Fingerprint{Status: 404, BodyContains: "DEPLOYMENT_NOT_FOUND"}).Matches(404, header, body) {
		t.Error("status + body fingerprint should match")
	}
	if (takeover.Fingerprint{Status: 200, BodyContains: "DEPLOYMENT_NOT_FOUND"}).Matches(404, header, body) {
		t.Error("wrong status must not match")
	}
	if !(takeover.Fingerprint{Header: "X-Vercel-Error", HeaderContains: "deployment_not_found"}).Matches(404, header, body) {
		t.Error("header fingerprint should match case-insensitively")
	}
	if (takeover.Fingerprint{Header: "X-Missing"}).Matches(404, header, body) {
		t.Error("missing header must not match")
	}
	if (takeover.Fingerprint{}).Matches(404, header, body) {
		t.Error("empty fingerprint must never match")
	}
}

func TestDefaultSignaturesWellFormed(t *testing.T) {
	seen := make(map[string]bool)
	for _, sig := range takeover.DefaultSignatures {
		if sig.Provider == "" {
			t.Error("signature with empty provider")
		}
		if seen[sig.Provider] {
			t.Errorf("duplicate provider %q", sig.Provider)
		}
		seen[sig.Provider] = true
		if len(sig.Patterns) == 0 {
			t.Errorf("%s: no CNAME patterns", sig.Provider)
		}
		for _, pattern := range sig.Patterns {
			if pattern == "" {
				t.Errorf("%s: empty CNAME pattern", sig.Provider)
			}
		}
		if len(sig.Fingerprints) == 0 && !sig.NXDomainUnclaimed {
			t.Errorf("%s: neither fingerprints nor NXDomainUnclaimed", sig.Provider)
		}
		for _, fp := range sig.Fingerprints {
			if fp.Status == 0 && fp.Header == "" && fp.BodyContains == "" {
				t.Errorf("%s: empty fingerprint", sig.Provider)
			}
		}
	}
	if len(takeover.DefaultSignatures) < 30 {
		t.Errorf("signature table has %d providers, want at least 30", len(takeover.DefaultSignatures))
	}
}
