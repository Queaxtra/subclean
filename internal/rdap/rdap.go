// Package rdap audits domain registration status and expiry using the IANA
// RDAP bootstrap registry over HTTP/JSON, with a raw WHOIS (port 43) fallback.
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/queaxtra/subclean/internal/domainname"
	"github.com/queaxtra/subclean/internal/finding"
)

const (
	defaultBootstrapURL = "https://data.iana.org/rdap/dns.json"
	defaultTimeout      = 8 * time.Second
	defaultExpiryWarn   = 30 * 24 * time.Hour
	userAgent           = "subclean/1.0 (+https://github.com/queaxtra/subclean)"
	maxResponseBytes    = 4 << 20
)

var errRDAPNotFound = errors.New("rdap: domain not found")

// Checker queries RDAP and WHOIS for domain registration data.
type Checker struct {
	HTTP         *http.Client
	BootstrapURL string                                                            // default https://data.iana.org/rdap/dns.json
	Dial         func(ctx context.Context, network, addr string) (net.Conn, error) // WHOIS dialer
	Timeout      time.Duration                                                     // per request or WHOIS exchange, default 8s
	ExpiryWarn   time.Duration                                                     // default 30 days
	Now          func() time.Time
	Logger       *slog.Logger

	mu        sync.Mutex
	bootstrap map[string]string // lower-case TLD -> RDAP base URL
	fetching  *bootstrapFetch
}

// bootstrapFetch lets concurrent callers share one in-flight bootstrap fetch.
type bootstrapFetch struct {
	done  chan struct{}
	table map[string]string
	err   error
}

// Registration is the registration state of one domain and the findings
// derived from it.
type Registration struct {
	Domain     string            `json:"domain"`
	Source     string            `json:"source,omitempty"` // "rdap" or "whois"
	Found      bool              `json:"found"`
	Registrar  string            `json:"registrar,omitempty"`
	Statuses   []string          `json:"statuses,omitempty"`
	Registered *time.Time        `json:"registered,omitempty"`
	Updated    *time.Time        `json:"updated,omitempty"`
	Expires    *time.Time        `json:"expires,omitempty"`
	DaysLeft   *int              `json:"days_left,omitempty"`
	DNSSEC     *bool             `json:"dnssec,omitempty"`
	Findings   []finding.Finding `json:"findings,omitempty"`
}

func (c *Checker) log() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (c *Checker) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultTimeout
	}
	return c.Timeout
}

func (c *Checker) expiryWarn() time.Duration {
	if c.ExpiryWarn <= 0 {
		return defaultExpiryWarn
	}
	return c.ExpiryWarn
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Checker) dial() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial
	}
	d := &net.Dialer{}
	return d.DialContext
}

func (c *Checker) bootstrapURL() string {
	if c.BootstrapURL != "" {
		return c.BootstrapURL
	}
	return defaultBootstrapURL
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func tldOf(domain string) string {
	if i := strings.LastIndexByte(domain, '.'); i >= 0 && i+1 < len(domain) {
		return domain[i+1:]
	}
	return domain
}

// Check returns the registration state for domain. A nil error with
// Found=false means the registry definitively reported the domain as
// unregistered. A non-nil error means neither RDAP nor WHOIS could answer.
func (c *Checker) Check(ctx context.Context, domain string) (*Registration, error) {
	domain = normalizeDomain(domain)
	if domain == "" {
		return nil, fmt.Errorf("rdap: empty domain")
	}
	// Registration records exist for registrable domains, so a scanned
	// subdomain (www.example.com) is looked up through its base domain.
	domain = domainname.BaseDomain(domain)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tld := tldOf(domain)

	base, bootErr := c.lookupBase(ctx, tld)
	if bootErr != nil {
		c.log().Debug("RDAP bootstrap unavailable; using WHOIS", "err", bootErr)
	}

	var rdapErr error
	if base != "" {
		reg, err := c.queryRDAP(ctx, base, domain)
		switch {
		case err == nil:
			c.assess(reg)
			return reg, nil
		case errors.Is(err, errRDAPNotFound):
			reg = &Registration{Domain: domain, Source: "rdap", Found: false}
			c.assess(reg)
			return reg, nil
		default:
			rdapErr = err
			c.log().Debug("RDAP query failed; trying WHOIS", "domain", domain, "err", err)
		}
	}

	whoisReg, whoisErr := c.queryWhois(ctx, domain)
	if whoisErr != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch {
		case rdapErr != nil && bootErr != nil:
			return nil, fmt.Errorf("rdap: bootstrap: %v; query: %v; whois: %w", bootErr, rdapErr, whoisErr)
		case rdapErr != nil:
			return nil, fmt.Errorf("rdap: %v; whois fallback: %w", rdapErr, whoisErr)
		case bootErr != nil:
			return nil, fmt.Errorf("rdap: %v; whois: %w", bootErr, whoisErr)
		default:
			return nil, fmt.Errorf("rdap: no RDAP endpoint for .%s; whois: %w", tld, whoisErr)
		}
	}
	c.assess(whoisReg)
	return whoisReg, nil
}

// lookupBase returns the RDAP base URL for tld, fetching and caching the IANA
// bootstrap registry on first use. Failures are not cached. Concurrent callers
// share a single in-flight fetch instead of each downloading the registry.
func (c *Checker) lookupBase(ctx context.Context, tld string) (string, error) {
	tld = strings.ToLower(tld)
	c.mu.Lock()
	if c.bootstrap != nil {
		base := c.bootstrap[tld]
		c.mu.Unlock()
		return base, nil
	}
	if inflight := c.fetching; inflight != nil {
		c.mu.Unlock()
		select {
		case <-inflight.done:
			if inflight.err != nil {
				return "", inflight.err
			}
			return inflight.table[tld], nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return "", err
	}
	inflight := &bootstrapFetch{done: make(chan struct{})}
	c.fetching = inflight
	c.mu.Unlock()

	// The shared fetch must not be aborted by one caller's cancellation;
	// waiters still return early through their own ctx and the fetch is
	// bounded by the checker timeout.
	table, err := c.fetchBootstrap(context.WithoutCancel(ctx))
	inflight.table, inflight.err = table, err

	c.mu.Lock()
	if err == nil {
		c.bootstrap = table
	}
	c.fetching = nil
	c.mu.Unlock()
	close(inflight.done)
	if err != nil {
		return "", err
	}
	return table[tld], nil
}

type bootstrapDocument struct {
	Services [][][]string `json:"services"`
}

func (c *Checker) fetchBootstrap(ctx context.Context) (map[string]string, error) {
	bctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(bctx, http.MethodGet, c.bootstrapURL(), nil)
	if err != nil {
		return nil, fmt.Errorf("fetch RDAP bootstrap: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch RDAP bootstrap: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch RDAP bootstrap: HTTP %d", resp.StatusCode)
	}
	var doc bootstrapDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode RDAP bootstrap: %w", err)
	}
	table := make(map[string]string)
	for _, service := range doc.Services {
		if len(service) < 2 || len(service[0]) == 0 || len(service[1]) == 0 {
			continue
		}
		base := service[1][0]
		if base == "" {
			continue
		}
		for _, tld := range service[0] {
			table[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))] = base
		}
	}
	if len(table) == 0 {
		return nil, fmt.Errorf("RDAP bootstrap contained no services")
	}
	return table, nil
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapEntity struct {
	Roles      []string        `json:"roles"`
	VCardArray json.RawMessage `json:"vcardArray"`
	Entities   []rdapEntity    `json:"entities"`
}

type rdapDomain struct {
	LdhName   string       `json:"ldhName"`
	Status    []string     `json:"status"`
	Events    []rdapEvent  `json:"events"`
	Entities  []rdapEntity `json:"entities"`
	SecureDNS *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

type rdapProblem struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

func (c *Checker) queryRDAP(ctx context.Context, base, domain string) (*Registration, error) {
	endpoint := strings.TrimRight(base, "/") + "/domain/" + url.PathEscape(domain)
	rctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build RDAP request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/rdap+json, application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errRDAPNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d%s", endpoint, resp.StatusCode, problemSuffix(resp.Body))
	}

	var payload rdapDomain
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode RDAP response for %s: %w", domain, err)
	}

	reg := &Registration{Domain: domain, Source: "rdap", Found: true}
	reg.Statuses = append(reg.Statuses, payload.Status...)
	for _, event := range payload.Events {
		t, ok := parseTime(event.Date)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(event.Action)) {
		case "registration":
			if reg.Registered == nil {
				reg.Registered = &t
			}
		case "expiration":
			if reg.Expires == nil {
				reg.Expires = &t
			}
		case "last changed", "last update of rdap database":
			if reg.Updated == nil {
				reg.Updated = &t
			}
		}
	}
	reg.Registrar = findRegistrar(payload.Entities, 0)
	if payload.SecureDNS != nil {
		signed := payload.SecureDNS.DelegationSigned
		reg.DNSSEC = &signed
	}
	if reg.Registrar == "" {
		c.log().Debug("RDAP response had no registrar entity", "domain", domain)
	}
	return reg, nil
}

func problemSuffix(body io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil || len(data) == 0 {
		return ""
	}
	var problem rdapProblem
	if err := json.Unmarshal(data, &problem); err != nil {
		return ""
	}
	parts := append([]string{problem.Title}, problem.Description...)
	parts = compactStrings(parts)
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ": ") + ")"
}

func compactStrings(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// findRegistrar walks the entity tree looking for the registrar's formatted
// name in its vCard.
func findRegistrar(entities []rdapEntity, depth int) string {
	if depth > 4 {
		return ""
	}
	for _, entity := range entities {
		for _, role := range entity.Roles {
			if strings.EqualFold(strings.TrimSpace(role), "registrar") {
				if name := vcardFN(entity.VCardArray); name != "" {
					return name
				}
			}
		}
	}
	for _, entity := range entities {
		if name := findRegistrar(entity.Entities, depth+1); name != "" {
			return name
		}
	}
	return ""
}

// vcardFN extracts the "fn" (formatted name) property from a jCard value.
func vcardFN(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var array []json.RawMessage
	if err := json.Unmarshal(raw, &array); err != nil || len(array) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(array[1], &props); err != nil {
		return ""
	}
	for _, prop := range props {
		if len(prop) < 4 {
			continue
		}
		var name string
		if err := json.Unmarshal(prop[0], &name); err != nil || !strings.EqualFold(name, "fn") {
			continue
		}
		var value string
		if err := json.Unmarshal(prop[3], &value); err == nil {
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return ""
}

var timeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"02-Jan-2006",
	"2006-Jan-02",
	"02.01.2006",
	"2006/01/02",
	"20060102",
	"02/01/2006 15:04:05",
	"02/01/2006",
	"02-01-2006",
	time.ANSIC,
	"Mon Jan 2 2006",
}

func parseTime(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	value = strings.TrimSpace(strings.TrimRight(value, "."))
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, value); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// normalizeStatus folds EPP status spellings such as "pending delete",
// "pendingDelete" and "PENDING_DELETE" into one comparable token.
func normalizeStatus(status string) string {
	var b strings.Builder
	b.Grow(len(status))
	for _, r := range strings.ToLower(status) {
		switch r {
		case ' ', '-', '_', '\t':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// assess derives expiry and status findings from a registration record.
func (c *Checker) assess(reg *Registration) {
	if !reg.Found {
		reg.Findings = append(reg.Findings, finding.Finding{
			Code:     "rdap.not_registered",
			Severity: finding.High,
			Title:    fmt.Sprintf("Domain %s is not registered", reg.Domain),
			Detail:   "No registration record exists; the domain is available to be claimed by anyone.",
		})
		return
	}
	now := c.now()
	if reg.Expires != nil {
		remaining := reg.Expires.Sub(now)
		days := int(math.Floor(remaining.Hours() / 24))
		reg.DaysLeft = &days
		warn := c.expiryWarn()
		switch {
		case remaining <= 0:
			reg.Findings = append(reg.Findings, finding.Finding{
				Code:     "rdap.expired",
				Severity: finding.Critical,
				Title:    fmt.Sprintf("Domain registration expired on %s", reg.Expires.UTC().Format("2006-01-02")),
				Detail:   "An expired registration can be deleted or snapped up by a third party, taking every attached service with it.",
			})
		case remaining <= warn:
			reg.Findings = append(reg.Findings, finding.Finding{
				Code:     "rdap.expiring_soon",
				Severity: finding.High,
				Title:    fmt.Sprintf("Domain registration expires in %d day(s) on %s", days, reg.Expires.UTC().Format("2006-01-02")),
				Detail:   fmt.Sprintf("Renew before the warning threshold of %s to prevent a lapse.", warn),
			})
		}
	}
	for _, status := range reg.Statuses {
		s := normalizeStatus(status)
		switch {
		case strings.Contains(s, "pendingdelete") || strings.Contains(s, "redemption"):
			reg.Findings = append(reg.Findings, finding.Finding{
				Code:     "rdap.pending_delete",
				Severity: finding.High,
				Title:    fmt.Sprintf("Domain is in delete/redemption status (%s)", status),
				Detail:   "The registration is being torn down and can be re-registered by anyone once released.",
			})
		case strings.Contains(s, "clienthold") || strings.Contains(s, "serverhold"):
			reg.Findings = append(reg.Findings, finding.Finding{
				Code:     "rdap.on_hold",
				Severity: finding.Medium,
				Title:    fmt.Sprintf("Domain is on hold (%s)", status),
				Detail:   "Registries and registrars put domains on hold when there is billing or legal trouble; resolution is suspended.",
			})
		case strings.Contains(s, "pendingtransfer"):
			reg.Findings = append(reg.Findings, finding.Finding{
				Code:     "rdap.pending_transfer",
				Severity: finding.Low,
				Title:    fmt.Sprintf("Domain has a transfer in progress (%s)", status),
				Detail:   "Confirm the transfer was expected; an unexpected transfer can indicate registrar compromise.",
			})
		}
	}
}
