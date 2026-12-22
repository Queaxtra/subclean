// Package audit orchestrates every subclean check concurrently, aggregates
// findings and grades the overall security hygiene of each domain.
package audit

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/queaxtra/subclean/internal/discover"
	"github.com/queaxtra/subclean/internal/domainname"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/mailsec"
	"github.com/queaxtra/subclean/internal/rdap"
	"github.com/queaxtra/subclean/internal/resolver"
	"github.com/queaxtra/subclean/internal/takeover"
	"github.com/queaxtra/subclean/internal/zonexfr"
)

// Check names accepted in Options.Checks and used as Errors map keys.
const (
	CheckTakeover = "takeover"
	CheckMailsec  = "mailsec"
	CheckZoneXFR  = "zonexfr"
	CheckRDAP     = "rdap"
)

// AllChecks lists every check in execution order.
var AllChecks = []string{CheckTakeover, CheckMailsec, CheckZoneXFR, CheckRDAP}

const (
	defaultTimeout    = 15 * time.Second
	defaultExpiryWarn = 30 * 24 * time.Hour
)

// Options configures an Auditor. Zero values pick production defaults.
type Options struct {
	// Checks limits which checks run. Empty means AllChecks.
	Checks []string
	// Resolver overrides DNS lookups (tests inject a mock).
	Resolver resolver.Resolver
	// HTTP overrides the client used for takeover fingerprints and RDAP.
	HTTP *http.Client
	// Timeout is the total per-domain budget.
	Timeout time.Duration
	// ExpiryWarn is the RDAP expiry warning threshold.
	ExpiryWarn time.Duration
	// DKIMSelectors overrides the selectors probed by mailsec.
	DKIMSelectors []string
	// ZoneXFRPort overrides the TCP port used for AXFR probes.
	ZoneXFRPort int
	// ZoneDial overrides the dialer used for AXFR probes (tests use it to
	// route nameserver traffic to local listeners).
	ZoneDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// RDAPBootstrapURL overrides the IANA RDAP bootstrap URL.
	RDAPBootstrapURL string
	// Discover enables passive subdomain discovery via crt.sh and a takeover
	// scan of the discovered hostnames.
	Discover bool
	// DiscoverLimit caps the number of discovered subdomains scanned. Zero
	// means no limit.
	DiscoverLimit int
	// CRTShURL overrides the crt.sh base URL used for discovery.
	CRTShURL string
	// CertSpotterURL overrides the Cert Spotter base URL used for discovery.
	CertSpotterURL string
	// DiscoverSource selects passive sources: crt.sh (default), certspotter or all.
	DiscoverSource string
	// DiscoverRetryDelay overrides the delay between discovery retries.
	DiscoverRetryDelay time.Duration
	// WhoisDial overrides the dialer used for WHOIS port 43 fallback.
	WhoisDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now overrides the clock used for RDAP expiry assessment (tests set it
	// to a fixed instant).
	Now func() time.Time
	// Logger receives structured debug logs. Nil discards them.
	Logger *slog.Logger
}

// Auditor runs the configured checks for domains, concurrently.
type Auditor struct {
	checks        []string
	timeout       time.Duration
	logger        *slog.Logger
	takeover      *takeover.Checker
	mailsec       *mailsec.Checker
	zonexfr       *zonexfr.Checker
	rdap          *rdap.Checker
	rdapActive    bool
	discover      bool
	discoverLimit int
	discoverer    *discover.Checker
}

// Result is the aggregated audit outcome for one domain.
type Result struct {
	Domain     string              `json:"domain"`
	Score      string              `json:"score"`
	Points     int                 `json:"points"`
	Vulnerable bool                `json:"vulnerable"`
	DurationMs int64               `json:"duration_ms"`
	Findings   []finding.Finding   `json:"findings"`
	Takeover   *takeover.Result    `json:"takeover,omitempty"`
	Mail       *mailsec.Result     `json:"mail,omitempty"`
	ZoneXFR    *zonexfr.Result     `json:"zonexfr,omitempty"`
	RDAP       *rdap.Registration  `json:"rdap,omitempty"`
	Dangling   []rdap.Registration `json:"dangling_domains,omitempty"`
	Discovery  *discover.Result    `json:"discovery,omitempty"`
	Errors     map[string]string   `json:"errors,omitempty"`
	Canceled   bool                `json:"canceled,omitempty"`
}

// New builds an Auditor, wiring the default resolver, HTTP client and checkers
// unless Options overrides them.
func New(opts Options) *Auditor {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	res := opts.Resolver
	if res == nil {
		res = resolver.New(5 * time.Second)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	httpClient := opts.HTTP
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
	}
	expiryWarn := opts.ExpiryWarn
	if expiryWarn <= 0 {
		expiryWarn = defaultExpiryWarn
	}
	checks := normalizeChecks(opts.Checks)

	a := &Auditor{
		checks:  checks,
		timeout: timeout,
		logger:  logger,
		takeover: &takeover.Checker{
			Resolver: res,
			HTTP:     httpClient,
			Logger:   logger,
		},
		mailsec: &mailsec.Checker{
			Resolver:  res,
			Selectors: opts.DKIMSelectors,
			Logger:    logger,
		},
		zonexfr: &zonexfr.Checker{
			Resolver: res,
			Port:     opts.ZoneXFRPort,
			Dial:     opts.ZoneDial,
			Logger:   logger,
		},
		rdap: &rdap.Checker{
			HTTP:         httpClient,
			BootstrapURL: opts.RDAPBootstrapURL,
			Dial:         opts.WhoisDial,
			ExpiryWarn:   expiryWarn,
			Now:          opts.Now,
			Logger:       logger,
		},
		discover:      opts.Discover && slices.Contains(checks, CheckTakeover),
		discoverLimit: max(opts.DiscoverLimit, 0),
		discoverer: &discover.Checker{
			HTTP:           httpClient,
			BaseURL:        opts.CRTShURL,
			CertSpotterURL: opts.CertSpotterURL,
			Source:         opts.DiscoverSource,
			RetryDelay:     opts.DiscoverRetryDelay,
			Logger:         logger,
		},
	}
	a.rdapActive = slices.Contains(checks, CheckRDAP)
	return a
}

func normalizeChecks(checks []string) []string {
	if len(checks) == 0 {
		return slices.Clone(AllChecks)
	}
	var out []string
	for _, c := range AllChecks {
		if slices.Contains(checks, c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		// Unknown check names only (programmer error): run the full audit
		// rather than silently reporting an empty, "clean" result.
		return slices.Clone(AllChecks)
	}
	return out
}

func (a *Auditor) enabled(check string) bool {
	return slices.Contains(a.checks, check)
}

// Checks returns the check names this Auditor runs.
func (a *Auditor) Checks() []string {
	return slices.Clone(a.checks)
}

// Discover runs passive subdomain discovery for one domain under the per-domain
// timeout and applies the configured discovery limit.
func (a *Auditor) Discover(ctx context.Context, domain string) (*discover.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	res, err := a.discoverer.Discover(tctx, domain)
	if err != nil {
		return nil, err
	}
	a.applyDiscoverLimit(res)
	return res, nil
}

func (a *Auditor) applyDiscoverLimit(res *discover.Result) {
	if a.discoverLimit > 0 && len(res.Subdomains) > a.discoverLimit {
		res.Subdomains = res.Subdomains[:a.discoverLimit]
		res.Stats.Accepted = len(res.Subdomains)
	}
}

// Audit runs the enabled checks for one domain concurrently under a per-domain
// timeout. Check failures are recorded in Result.Errors; Audit only marks
// Result.Canceled when the parent context is canceled.
func (a *Auditor) Audit(ctx context.Context, domain string) Result {
	start := time.Now()
	res := Result{Domain: domain}
	if err := ctx.Err(); err != nil {
		res.Canceled = true
		res.Errors = map[string]string{"scan": err.Error()}
		return res
	}

	tctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	var mu sync.Mutex
	var wg sync.WaitGroup
	recordErr := func(check string, err error) {
		if err == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if res.Errors == nil {
			res.Errors = make(map[string]string)
		}
		res.Errors[check] = err.Error()
	}

	if a.enabled(CheckTakeover) {
		wg.Go(func() {
			r, err := a.takeover.Check(tctx, domain)
			mu.Lock()
			res.Takeover = r
			mu.Unlock()
			recordErr(CheckTakeover, err)
		})
	}
	if a.enabled(CheckMailsec) {
		wg.Go(func() {
			r, err := a.mailsec.Check(tctx, domain)
			mu.Lock()
			res.Mail = r
			mu.Unlock()
			recordErr(CheckMailsec, err)
		})
	}
	if a.enabled(CheckZoneXFR) {
		wg.Go(func() {
			r, err := a.zonexfr.Check(tctx, domain)
			mu.Lock()
			res.ZoneXFR = r
			mu.Unlock()
			recordErr(CheckZoneXFR, err)
		})
	}
	if a.enabled(CheckRDAP) {
		wg.Go(func() {
			r, err := a.rdap.Check(tctx, domain)
			mu.Lock()
			res.RDAP = r
			mu.Unlock()
			recordErr(CheckRDAP, err)
		})
	}
	if a.discover {
		wg.Go(func() {
			r, err := a.discoverer.Discover(tctx, domain)
			if err != nil {
				recordErr("discover", err)
				return
			}
			a.applyDiscoverLimit(r)
			mu.Lock()
			res.Discovery = r
			mu.Unlock()
		})
	}
	wg.Wait()

	// The RDAP auditor also inspects dangling CNAME destination domains once
	// the takeover check knows where a CNAME points.
	if a.rdapActive && res.Takeover != nil && res.Takeover.Dangling && res.Takeover.Target != "" {
		base := domainname.BaseDomain(res.Takeover.Target)
		scanBase := domainname.BaseDomain(domain)
		// Skip the extra lookup when the main RDAP check already audited the
		// same registrable domain (for example a subdomain whose dangling
		// CNAME points at a sibling host).
		if base != "" && base != scanBase {
			if ctx.Err() != nil {
				mu.Lock()
				res.Canceled = true
				mu.Unlock()
			} else {
				reg, err := a.rdap.Check(tctx, base)
				mu.Lock()
				if reg != nil {
					res.Dangling = append(res.Dangling, *reg)
				}
				mu.Unlock()
				if err != nil {
					recordErr("rdap:dangling", err)
				}
			}
		}
	}

	if ctx.Err() != nil {
		res.Canceled = true
	}

	res.Findings = collectFindings(&res)
	finding.Sort(res.Findings)
	if res.Canceled {
		res.Points = 0
		res.Score = ""
	} else {
		res.Points = ScorePoints(res.Findings)
		res.Score = Grade(res.Points)
	}
	res.Vulnerable = false
	for _, f := range res.Findings {
		if f.Severity >= finding.High {
			res.Vulnerable = true
			break
		}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	a.logger.Debug("audit finished", "domain", domain, "score", res.Score, "points", res.Points, "findings", len(res.Findings), "vulnerable", res.Vulnerable)
	return res
}

func collectFindings(res *Result) []finding.Finding {
	var out []finding.Finding
	if res.Takeover != nil {
		out = append(out, res.Takeover.Findings...)
	}
	if res.Mail != nil {
		out = append(out, res.Mail.Findings...)
	}
	if res.ZoneXFR != nil {
		out = append(out, res.ZoneXFR.Findings...)
	}
	if res.RDAP != nil {
		out = append(out, res.RDAP.Findings...)
	}
	for _, dangling := range res.Dangling {
		out = append(out, dangling.Findings...)
	}
	if out == nil {
		out = []finding.Finding{}
	}
	return out
}

// AuditAll scans domains using a fixed-size worker pool and returns results in
// input order. Jobs not started before ctx is canceled are returned with
// Canceled=true. When discovery is enabled, subdomains found via crt.sh that
// were not already targets are appended and scanned for takeover only.
func (a *Auditor) AuditAll(ctx context.Context, domains []string, concurrency int) []Result {
	results := a.auditAll(ctx, domains, concurrency)
	if !a.discover {
		return results
	}

	seen := make(map[string]bool, len(domains))
	for _, domain := range domains {
		seen[domain] = true
	}
	var extra []string
	for _, res := range results {
		if res.Discovery == nil {
			continue
		}
		for _, host := range res.Discovery.Subdomains {
			if seen[host] {
				continue
			}
			seen[host] = true
			extra = append(extra, host)
		}
	}
	if len(extra) == 0 {
		return results
	}

	sub := *a
	sub.checks = []string{CheckTakeover}
	sub.discover = false
	sub.rdapActive = false
	return append(results, sub.auditAll(ctx, extra, concurrency)...)
}

func (a *Auditor) auditAll(ctx context.Context, domains []string, concurrency int) []Result {
	if concurrency < 1 {
		concurrency = 1
	}
	results := make([]Result, len(domains))
	for i, d := range domains {
		results[i].Domain = d
	}
	if len(domains) == 0 {
		return results
	}

	workers := min(concurrency, len(domains))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				results[i] = a.Audit(ctx, domains[i])
			}
		})
	}

dispatch:
	for i := range domains {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(jobs)
	wg.Wait()

	// Mark anything the pool never started as canceled.
	reason := "scan canceled"
	if err := ctx.Err(); err != nil {
		reason = err.Error()
	}
	for i := range results {
		if results[i].Score == "" && !results[i].Canceled && results[i].Errors == nil {
			results[i].Canceled = true
			results[i].Errors = map[string]string{"scan": reason}
		}
	}
	return results
}

// Penalties deducted from the 100-point baseline for each finding severity.
var penalties = map[finding.Severity]int{
	finding.Info:     0,
	finding.Low:      3,
	finding.Medium:   10,
	finding.High:     25,
	finding.Critical: 50,
}

// ScorePoints converts findings into a 0-100 hygiene score. Each distinct
// finding code is penalized once at its highest severity, so a family of
// related observations (for example several weak DKIM selectors) counts as one
// issue rather than compounding without bound.
func ScorePoints(findings []finding.Finding) int {
	points := 100
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		if seen[f.Code] {
			continue
		}
		seen[f.Code] = true
		points -= penalties[f.Severity]
	}
	return max(0, min(100, points))
}

// Grade maps a point score to a letter grade.
func Grade(points int) string {
	switch {
	case points >= 95:
		return "A+"
	case points >= 85:
		return "A"
	case points >= 70:
		return "B"
	case points >= 55:
		return "C"
	case points >= 40:
		return "D"
	default:
		return "F"
	}
}

// SummaryError reports whether any result needs an execution-error exit code,
// i.e. a canceled scan or a failed check without a confirmed vulnerability.
func SummaryError(results []Result) bool {
	for _, r := range results {
		if r.Canceled {
			return true
		}
		if !r.Vulnerable && len(r.Errors) > 0 {
			return true
		}
	}
	return false
}
