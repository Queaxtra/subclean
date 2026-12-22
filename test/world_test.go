package test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/audit"
)

// worldNow is the fixed clock every mock uses so expiry math never depends on
// the wall clock.
var worldNow = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

// testWorld bundles an offline mock DNS resolver, one httptest server that
// plays takeover providers and RDAP/WHOIS HTTP endpoints, and two local AXFR
// listeners (one refusing, one leaking).
type testWorld struct {
	res          *mockResolver
	srv          *httptest.Server
	client       *http.Client
	zoneAddr     string // REFUSED responder
	openZoneAddr string // open AXFR responder
	rdapExtra    map[string]http.HandlerFunc
	crtExtra     map[string]http.HandlerFunc
	certExtra    map[string]http.HandlerFunc
}

func newTestWorld(t *testing.T) *testWorld {
	t.Helper()
	w := &testWorld{
		res:       newMockResolver(),
		rdapExtra: make(map[string]http.HandlerFunc),
		crtExtra:  make(map[string]http.HandlerFunc),
		certExtra: make(map[string]http.HandlerFunc),
	}
	vercel := fixture(t, "vercel_404.html")
	github := fixture(t, "github_pages_404.html")
	bootstrap := fixture(t, "rdap_bootstrap.json")
	far := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/bootstrap/dns.json", func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, strings.ReplaceAll(bootstrap, "__BASE__", srv.URL))
	})
	mux.HandleFunc("/crt.sh", func(wr http.ResponseWriter, r *http.Request) {
		domain := strings.TrimPrefix(r.URL.Query().Get("q"), "%.")
		if handler, ok := w.crtExtra[domain]; ok {
			handler(wr, r)
			return
		}
		wr.Header().Set("Content-Type", "application/json")
		io.WriteString(wr, "[]")
	})
	mux.HandleFunc("/v1/issuances", func(wr http.ResponseWriter, r *http.Request) {
		domain := r.URL.Query().Get("domain")
		if handler, ok := w.certExtra[domain]; ok {
			handler(wr, r)
			return
		}
		wr.Header().Set("Content-Type", "application/json")
		io.WriteString(wr, "[]")
	})
	mux.HandleFunc("/rdap/domain/", func(wr http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/rdap/domain/")
		if handler, ok := w.rdapExtra[name]; ok {
			handler(wr, r)
			return
		}
		wr.Header().Set("Content-Type", "application/rdap+json")
		io.WriteString(wr, rdapDomainJSON(name, far))
	})
	mux.HandleFunc("/", func(wr http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "unclaimed.vercel-dns.com":
			wr.Header().Set("X-Vercel-Error", "DEPLOYMENT_NOT_FOUND")
			wr.WriteHeader(http.StatusNotFound)
			io.WriteString(wr, vercel)
		case "unclaimed.github.io":
			wr.WriteHeader(http.StatusNotFound)
			io.WriteString(wr, github)
		default:
			wr.WriteHeader(http.StatusOK)
			io.WriteString(wr, "ok")
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	w.srv = srv
	w.client = rewriteClient(t, srv)

	w.zoneAddr = startAXFRServer(t, func(string) [][]byte {
		return [][]byte{wireResponse(0, 5, "clean.test")} // REFUSED
	})
	w.openZoneAddr = startAXFRServer(t, func(string) [][]byte {
		return openTransferResponses(2026122101)
	})
	return w
}

// setupCleanDomain registers everything a domain needs to pass every check
// with zero findings.
func (w *testWorld) setupCleanDomain(t *testing.T, domain string) {
	t.Helper()
	w.res.cname[domain] = "" // exists, no CNAME
	w.res.txt[domain] = []string{"v=spf1 include:_spf." + domain + " -all"}
	w.res.txt["_dmarc."+domain] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@" + domain}
	w.res.txt["google._domainkey."+domain] = []string{dkimRSA2048(t)}
	w.res.ns[domain] = []*net.NS{{Host: "ns1." + domain + "."}}
	w.res.ip["ns1."+domain] = []net.IP{net.ParseIP("127.0.0.1")}
}

// setupHostileDomain configures hostile.test with an open AXFR nameserver, a
// permissive SPF record, no DMARC, no DKIM and an expired registration, plus a
// subdomain CNAME pointing at an unclaimed Vercel deployment.
func (w *testWorld) setupHostileDomain(t *testing.T) {
	t.Helper()
	const domain = "hostile.test"
	w.res.cname["sub."+domain] = "unclaimed.vercel-dns.com"
	w.res.cname["unclaimed.vercel-dns.com"] = ""
	w.res.ip["unclaimed.vercel-dns.com"] = []net.IP{net.ParseIP("203.0.113.10")}

	w.res.cname[domain] = ""
	w.res.txt[domain] = []string{"v=spf1 +all"}
	// No _dmarc.hostile.test, no DKIM keys.
	w.res.ns[domain] = []*net.NS{{Host: "ns2." + domain + "."}}
	w.res.ip["ns2."+domain] = []net.IP{net.ParseIP("127.0.0.2")} // routes to the open AXFR listener

	expired := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	w.rdapExtra[domain] = func(wr http.ResponseWriter, r *http.Request) {
		io.WriteString(wr, rdapDomainJSON(domain, expired))
	}
}

func (w *testWorld) dialMap() map[string]string {
	return map[string]string{
		"127.0.0.1:53": w.zoneAddr,
		"127.0.0.2:53": w.openZoneAddr,
	}
}

func (w *testWorld) auditOptions() audit.Options {
	return audit.Options{
		Resolver:           w.res,
		HTTP:               w.client,
		RDAPBootstrapURL:   w.srv.URL + "/bootstrap/dns.json",
		CRTShURL:           w.srv.URL + "/crt.sh",
		CertSpotterURL:     w.srv.URL,
		DiscoverRetryDelay: time.Millisecond,
		ZoneDial:           mappedDial(w.dialMap()),
		Now:                func() time.Time { return worldNow },
		Timeout:            5 * time.Second,
	}
}

func (w *testWorld) auditor() *audit.Auditor {
	return audit.New(w.auditOptions())
}
