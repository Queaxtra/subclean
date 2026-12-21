// Package takeover detects subdomain takeovers: CNAME records that point at
// cloud resources nobody has claimed.
package takeover

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/resolver"
)

const (
	defaultMaxHops      = 8
	defaultProbeTimeout = 6 * time.Second
	defaultMaxBodyBytes = 128 << 10
	userAgent           = "subclean/1.0 (+https://github.com/queaxtra/subclean)"
)

// Checker resolves CNAME chains and probes provider fingerprints over HTTP.
type Checker struct {
	Resolver     resolver.Resolver
	HTTP         *http.Client
	Signatures   []Signature   // nil selects DefaultSignatures
	MaxHops      int           // default 8
	ProbeTimeout time.Duration // default 6s
	MaxBodyBytes int64         // default 128 KiB
	Logger       *slog.Logger
}

// Result is the takeover assessment for one host.
type Result struct {
	Host               string            `json:"host"`
	Chain              []string          `json:"cname_chain,omitempty"`
	Target             string            `json:"target,omitempty"`
	Provider           string            `json:"provider,omitempty"`
	TargetResolved     bool              `json:"target_resolved"`
	Dangling           bool              `json:"dangling"`
	ProbeURL           string            `json:"probe_url,omitempty"`
	ProbeStatus        int               `json:"probe_status,omitempty"`
	FingerprintMatched bool              `json:"fingerprint_matched"`
	Vulnerable         bool              `json:"vulnerable"`
	Findings           []finding.Finding `json:"findings,omitempty"`
}

func (c *Checker) signatures() []Signature {
	if c.Signatures != nil {
		return c.Signatures
	}
	return DefaultSignatures
}

func (c *Checker) log() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (c *Checker) maxHops() int {
	if c.MaxHops <= 0 {
		return defaultMaxHops
	}
	return c.MaxHops
}

func (c *Checker) probeTimeout() time.Duration {
	if c.ProbeTimeout <= 0 {
		return defaultProbeTimeout
	}
	return c.ProbeTimeout
}

func (c *Checker) maxBodyBytes() int64 {
	if c.MaxBodyBytes <= 0 {
		return defaultMaxBodyBytes
	}
	return c.MaxBodyBytes
}

func (c *Checker) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// Check evaluates host for dangling CNAMEs and unclaimed provider resources.
// A non-nil error means the DNS state could not be determined reliably.
func (c *Checker) Check(ctx context.Context, host string) (*Result, error) {
	if c.Resolver == nil {
		return nil, fmt.Errorf("takeover: resolver is required")
	}
	host = normalizeHost(host)
	res := &Result{Host: host}

	target, chain, loop, err := c.followChain(ctx, host)
	if err != nil {
		return res, err
	}
	if len(chain) == 0 {
		// No CNAME record: nothing can dangle.
		return res, nil
	}
	res.Chain = chain
	res.Target = target
	if loop {
		res.Findings = append(res.Findings, finding.Finding{
			Code:     "takeover.cname_loop",
			Severity: finding.Low,
			Title:    "CNAME loop detected",
			Detail:   fmt.Sprintf("%s → %s", strings.Join(append([]string{host}, chain...), " → "), host),
		})
		return res, nil
	}

	// Decide whether the final target still exists in DNS.
	ips, ipErr := c.Resolver.LookupIP(ctx, target)
	switch {
	case ipErr == nil && len(ips) > 0:
		res.TargetResolved = true
	case ipErr == nil || resolver.IsNotFound(ipErr):
		res.Dangling = true
	default:
		return res, fmt.Errorf("takeover: resolve CNAME target %s: %w", target, ipErr)
	}

	sig := c.matchSignature(target)
	if sig != nil {
		res.Provider = sig.Provider
	}

	if sig != nil && !res.Dangling {
		outcome, probeErr := c.probe(ctx, sig, target)
		res.ProbeURL = outcome.URL
		res.ProbeStatus = outcome.Status
		res.FingerprintMatched = outcome.Matched
		if outcome.Matched {
			res.Vulnerable = true
			res.Findings = append(res.Findings, finding.Finding{
				Code:     "takeover.fingerprint",
				Severity: finding.Critical,
				Title:    fmt.Sprintf("Subdomain takeover: %s serves an unclaimed %s resource", host, sig.Provider),
				Detail: fmt.Sprintf("CNAME → %s; GET %s returned HTTP %d matching a %s unclaimed-resource fingerprint",
					target, outcome.URL, outcome.Status, sig.Provider),
			})
			c.log().Debug("takeover fingerprint matched", "host", host, "provider", sig.Provider, "target", target, "status", outcome.Status)
			return res, nil
		}
		detail := fmt.Sprintf("GET %s returned HTTP %d without an unclaimed-resource fingerprint", outcome.URL, outcome.Status)
		if probeErr != nil {
			detail = fmt.Sprintf("fingerprint probe %s failed: %v", outcome.URL, probeErr)
		}
		res.Findings = append(res.Findings, finding.Finding{
			Code:     "takeover.provider_cname",
			Severity: finding.Info,
			Title:    fmt.Sprintf("CNAME targets %s (%s)", sig.Provider, target),
			Detail:   detail,
		})
		return res, nil
	}

	if res.Dangling {
		res.Vulnerable = true
		if sig != nil {
			// Target does not resolve, yet points at a known provider: claimable.
			severity := finding.High
			note := "CNAME target does not resolve"
			if sig.NXDomainUnclaimed {
				severity = finding.Critical
				note = "provider removes DNS for unclaimed resources (NXDOMAIN)"
			}
			res.Findings = append(res.Findings, finding.Finding{
				Code:     "takeover.dangling",
				Severity: severity,
				Title:    fmt.Sprintf("Dangling CNAME to unclaimed %s resource: %s", sig.Provider, host),
				Detail:   fmt.Sprintf("CNAME → %s; %s", target, note),
			})
			return res, nil
		}
		// No provider signature, but the destination does not resolve.
		res.Findings = append(res.Findings, finding.Finding{
			Code:     "takeover.dangling_unknown",
			Severity: finding.High,
			Title:    fmt.Sprintf("Dangling CNAME: %s points at non-resolving target %s", host, target),
			Detail:   "The destination does not resolve and does not match a known provider signature; if its domain registration lapsed, it can be claimed.",
		})
		return res, nil
	}

	// Live target without a known provider signature: record for visibility.
	res.Findings = append(res.Findings, finding.Finding{
		Code:     "takeover.cname",
		Severity: finding.Info,
		Title:    fmt.Sprintf("CNAME targets %s (no known takeover signature)", target),
	})
	return res, nil
}

// followChain walks CNAME hops until the canonical name, a lookup failure, a
// loop, or the hop limit. A missing (NXDOMAIN) current name ends the chain with
// the last known target, which the caller then verifies via LookupIP.
func (c *Checker) followChain(ctx context.Context, host string) (target string, chain []string, loop bool, err error) {
	current := host
	seen := map[string]bool{current: true}
	for range c.maxHops() {
		next, lerr := c.Resolver.LookupCNAME(ctx, current)
		if lerr != nil {
			if resolver.IsNotFound(lerr) {
				return current, chain, false, nil
			}
			return current, chain, false, fmt.Errorf("takeover: lookup CNAME %s: %w", current, lerr)
		}
		next = normalizeHost(next)
		if next == "" || next == current {
			return current, chain, false, nil
		}
		if seen[next] {
			return current, chain, true, nil
		}
		seen[next] = true
		chain = append(chain, next)
		current = next
	}
	c.log().Debug("CNAME chain reached hop limit", "host", host, "last", current)
	return current, chain, false, nil
}

func (c *Checker) matchSignature(target string) *Signature {
	sigs := c.signatures()
	for i := range sigs {
		if sigs[i].MatchHost(target) {
			return &sigs[i]
		}
	}
	return nil
}

type probeOutcome struct {
	URL     string
	Status  int
	Matched bool
}

func (c *Checker) probe(ctx context.Context, sig *Signature, target string) (probeOutcome, error) {
	out, err := c.probeOnce(ctx, sig, target, sig.ProbeScheme())
	if err == nil || sig.Scheme != "" || ctx.Err() != nil {
		return out, err
	}
	// Some provider endpoints (notably S3 static website hosting) only serve
	// plain HTTP. If the default HTTPS attempt fails at the transport level,
	// retry once over HTTP before giving up.
	c.log().Debug("HTTPS fingerprint probe failed, retrying over HTTP", "target", target, "err", err)
	fallback, fallbackErr := c.probeOnce(ctx, sig, target, "http")
	if fallbackErr != nil {
		return out, err
	}
	return fallback, nil
}

func (c *Checker) probeOnce(ctx context.Context, sig *Signature, target, scheme string) (probeOutcome, error) {
	probeURL := scheme + "://" + target + "/"
	out := probeOutcome{URL: probeURL}

	pctx, cancel := context.WithTimeout(ctx, c.probeTimeout())
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	out.Status = resp.StatusCode

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes()))
	if err != nil {
		return out, err
	}
	lower := strings.ToLower(string(body))
	for _, fp := range sig.Fingerprints {
		if fp.Matches(resp.StatusCode, resp.Header, lower) {
			out.Matched = true
			break
		}
	}
	return out, nil
}
