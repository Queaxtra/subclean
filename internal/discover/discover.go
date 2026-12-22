// Package discover enumerates subdomains from passive certificate
// transparency logs (crt.sh and Cert Spotter).
package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the public crt.sh certificate transparency endpoint.
	DefaultBaseURL = "https://crt.sh"
	// DefaultCertSpotterURL is the public Cert Spotter API endpoint.
	DefaultCertSpotterURL = "https://api.certspotter.com"
	defaultMaxBody        = 8 << 20
	defaultRetries        = 2
	defaultRetryDelay     = 300 * time.Millisecond
	userAgent             = "subclean/1.0 (+https://github.com/queaxtra/subclean)"
)

// Source names accepted by ValidSource and Checker.Source.
const (
	SourceCRTSh       = "crt.sh"
	SourceCertSpotter = "certspotter"
	SourceAll         = "all"
)

// ValidSource reports whether source selects a supported passive source.
func ValidSource(source string) bool {
	switch normalizeSource(source) {
	case SourceCRTSh, SourceCertSpotter, SourceAll:
		return true
	}
	return false
}

func normalizeSource(source string) string {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		return SourceCRTSh
	}
	return source
}

// Stats summarizes how raw certificate names were processed during discovery.
type Stats struct {
	RawNames   int `json:"raw_names"`
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
	Apex       int `json:"apex"`
	OutOfScope int `json:"out_of_scope"`
	Invalid    int `json:"invalid"`
}

// Checker queries certificate transparency logs for subdomains of a domain.
type Checker struct {
	HTTP           *http.Client
	BaseURL        string // crt.sh base URL override
	CertSpotterURL string // Cert Spotter base URL override
	Source         string // "crt.sh" (default), "certspotter" or "all"
	Retries        int    // retries after the first attempt (default 2)
	RetryDelay     time.Duration
	MaxBodyBytes   int64
	Logger         *slog.Logger
}

// Result is the passive discovery result for one domain.
type Result struct {
	Domain     string   `json:"domain"`
	Source     string   `json:"source"`
	Subdomains []string `json:"subdomains"`
	Stats      Stats    `json:"stats"`
}

type statusError struct {
	source string
	code   int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("returned HTTP %d", e.code)
}

func isRetryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	var ue *url.Error
	return errors.As(err, &ue)
}

func (c *Checker) log() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (c *Checker) baseURL() string {
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return DefaultBaseURL
	}
	return base
}

func (c *Checker) certSpotterURL() string {
	base := strings.TrimRight(strings.TrimSpace(c.CertSpotterURL), "/")
	if base == "" {
		return DefaultCertSpotterURL
	}
	return base
}

func (c *Checker) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Checker) maxBodyBytes() int64 {
	if c.MaxBodyBytes <= 0 {
		return defaultMaxBody
	}
	return c.MaxBodyBytes
}

func (c *Checker) retries() int {
	if c.Retries < 0 {
		return 0
	}
	if c.Retries == 0 {
		return defaultRetries
	}
	return c.Retries
}

func (c *Checker) retryDelay() time.Duration {
	if c.RetryDelay <= 0 {
		return defaultRetryDelay
	}
	return c.RetryDelay
}

func (c *Checker) sources() []string {
	switch normalizeSource(c.Source) {
	case SourceCertSpotter:
		return []string{SourceCertSpotter}
	case SourceAll:
		return []string{SourceCRTSh, SourceCertSpotter}
	default:
		return []string{SourceCRTSh}
	}
}

// Discover returns sorted, deduplicated subdomains of domain found in the
// configured passive sources. The apex domain itself is not included.
func (c *Checker) Discover(ctx context.Context, domain string) (*Result, error) {
	domain = normalizeHost(domain)
	if domain == "" {
		return nil, fmt.Errorf("discover: empty domain")
	}

	selected := c.sources()
	var rawNames []string
	var succeeded []string
	var errs []error
	for _, source := range selected {
		names, err := c.fetchWithRetry(ctx, source, domain)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("discover: %w", ctx.Err())
			}
			errs = append(errs, fmt.Errorf("discover: %s: %w", source, err))
			c.log().Debug("discovery source failed", "domain", domain, "source", source, "err", err)
			continue
		}
		succeeded = append(succeeded, source)
		rawNames = append(rawNames, names...)
	}
	if len(succeeded) == 0 {
		return nil, errors.Join(errs...)
	}

	stats := Stats{}
	seen := make(map[string]bool, len(rawNames))
	subdomains := make([]string, 0, len(rawNames))
	for _, raw := range rawNames {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		stats.RawNames++
		host, reason := classifyCandidate(raw, domain)
		if reason == "" {
			if seen[host] {
				stats.Duplicates++
				continue
			}
			seen[host] = true
			subdomains = append(subdomains, host)
			continue
		}
		switch reason {
		case "apex":
			stats.Apex++
		case "out_of_scope":
			stats.OutOfScope++
		default:
			stats.Invalid++
		}
	}
	slices.Sort(subdomains)
	stats.Accepted = len(subdomains)
	source := strings.Join(succeeded, "+")
	c.log().Debug("subdomain discovery finished",
		"domain", domain,
		"source", source,
		"raw_names", stats.RawNames,
		"subdomains", stats.Accepted,
		"duplicates", stats.Duplicates,
		"apex", stats.Apex,
		"out_of_scope", stats.OutOfScope,
		"invalid", stats.Invalid,
	)
	return &Result{Domain: domain, Source: source, Subdomains: subdomains, Stats: stats}, nil
}

func (c *Checker) fetchWithRetry(ctx context.Context, source, domain string) ([]string, error) {
	attempts := 1 + c.retries()
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		names, err := c.fetch(ctx, source, domain)
		if err == nil {
			return names, nil
		}
		lastErr = err
		if attempt == attempts || !isRetryable(err) {
			break
		}
		c.log().Debug("retrying discovery request", "domain", domain, "source", source, "attempt", attempt, "err", err)
		if err := sleep(ctx, c.retryDelay()*time.Duration(attempt)); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Checker) fetch(ctx context.Context, source, domain string) ([]string, error) {
	var endpoint string
	var err error
	switch source {
	case SourceCertSpotter:
		endpoint, err = c.certSpotterEndpoint(domain)
	default:
		endpoint, err = c.crtShEndpoint(domain)
	}
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{source: source, code: resp.StatusCode}
	}

	limit := c.maxBodyBytes()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}

	switch source {
	case SourceCertSpotter:
		return parseCertSpotter(body)
	default:
		return parseCRTSh(body)
	}
}

func (c *Checker) crtShEndpoint(domain string) (string, error) {
	query := url.Values{}
	query.Set("q", "%."+domain)
	query.Set("output", "json")
	base, err := url.Parse(c.baseURL())
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("invalid crt.sh URL %q", c.baseURL())
	}
	if base.Path == "" {
		base.Path = "/"
	}
	base.RawQuery = query.Encode()
	return base.String(), nil
}

func (c *Checker) certSpotterEndpoint(domain string) (string, error) {
	base, err := url.Parse(c.certSpotterURL())
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("invalid Cert Spotter URL %q", c.certSpotterURL())
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/v1/issuances"
	query := url.Values{}
	query.Set("domain", domain)
	query.Set("include_subdomains", "true")
	query.Set("expand", "dns_names")
	base.RawQuery = query.Encode()
	return base.String(), nil
}

func parseCRTSh(body []byte) ([]string, error) {
	var entries []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.NameValue != "" {
			names = append(names, strings.Split(entry.NameValue, "\n")...)
		}
		if entry.CommonName != "" {
			names = append(names, entry.CommonName)
		}
	}
	return names, nil
}

func parseCertSpotter(body []byte) ([]string, error) {
	var entries []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.DNSNames...)
	}
	return names, nil
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// classifyCandidate returns the normalized strict subdomain and an empty reason
// when accepted, or a filter reason (apex, out_of_scope, invalid) otherwise.
func classifyCandidate(raw, domain string) (host, reason string) {
	host = normalizeHost(raw)
	host = strings.TrimPrefix(host, "*.")
	switch {
	case host == "":
		return "", "invalid"
	case host == domain:
		return "", "apex"
	case !strings.HasSuffix(host, "."+domain):
		return "", "out_of_scope"
	case !validHost(host):
		return "", "invalid"
	default:
		return host, ""
	}
}

func validHost(host string) bool {
	if len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			return false
		}
	}
	return true
}
