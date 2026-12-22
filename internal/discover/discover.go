// Package discover enumerates subdomains from passive certificate
// transparency logs served by crt.sh.
package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	// DefaultBaseURL is the public crt.sh certificate transparency endpoint.
	DefaultBaseURL = "https://crt.sh"
	defaultMaxBody = 8 << 20
	userAgent      = "subclean/1.0 (+https://github.com/queaxtra/subclean)"
)

// Checker queries certificate transparency logs for subdomains of a domain.
type Checker struct {
	HTTP         *http.Client
	BaseURL      string
	MaxBodyBytes int64
	Logger       *slog.Logger
}

// Result is the passive discovery result for one domain.
type Result struct {
	Domain     string   `json:"domain"`
	Source     string   `json:"source"`
	Subdomains []string `json:"subdomains"`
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

// Discover returns sorted, deduplicated subdomains of domain found in crt.sh
// certificate transparency logs. The apex domain itself is not included.
func (c *Checker) Discover(ctx context.Context, domain string) (*Result, error) {
	domain = normalizeHost(domain)
	if domain == "" {
		return nil, fmt.Errorf("discover: empty domain")
	}
	query := url.Values{}
	query.Set("q", "%."+domain)
	query.Set("output", "json")
	base, err := url.Parse(c.baseURL())
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("discover: invalid base URL %q", c.baseURL())
	}
	if base.Path == "" {
		base.Path = "/"
	}
	base.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("discover: build request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("discover: query crt.sh: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discover: crt.sh returned HTTP %d", resp.StatusCode)
	}

	limit := c.maxBodyBytes()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("discover: read crt.sh response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("discover: crt.sh response exceeds %d bytes", limit)
	}

	var entries []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("discover: parse crt.sh response: %w", err)
	}

	seen := make(map[string]bool, len(entries))
	subdomains := make([]string, 0, len(entries))
	for _, entry := range entries {
		for _, raw := range append(strings.Split(entry.NameValue, "\n"), entry.CommonName) {
			host := normalizeCandidate(raw, domain)
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			subdomains = append(subdomains, host)
		}
	}
	slices.Sort(subdomains)
	c.log().Debug("subdomain discovery finished", "domain", domain, "subdomains", len(subdomains))
	return &Result{Domain: domain, Source: "crt.sh", Subdomains: subdomains}, nil
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// normalizeCandidate accepts a certificate name and keeps it only when it is a
// valid strict subdomain of domain (wildcards become the bare hostname).
func normalizeCandidate(raw, domain string) string {
	host := normalizeHost(raw)
	host = strings.TrimPrefix(host, "*.")
	if host == "" || host == domain || !strings.HasSuffix(host, "."+domain) {
		return ""
	}
	if !validHost(host) {
		return ""
	}
	return host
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
