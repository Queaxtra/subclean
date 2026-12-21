package rdap

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
)

// whoisServers holds the bootstrap host and port for WHOIS referrals.
// Tests redirect traffic through Checker.Dial, so these stay constant.
const (
	whoisIANA = "whois.iana.org:43"
	whoisPort = "43"
)

// queryWhois resolves the TLD's WHOIS server through IANA and then asks it
// about domain, returning a Registration with Source="whois".
func (c *Checker) queryWhois(ctx context.Context, domain string) (*Registration, error) {
	tld := tldOf(domain)
	iana, err := c.whoisExchange(ctx, whoisIANA, tld)
	if err != nil {
		return nil, fmt.Errorf("whois.iana.org: %w", err)
	}
	server := parseWhoisReferral(iana)
	if server == "" {
		return nil, fmt.Errorf("whois: IANA gave no referral for .%s", tld)
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, whoisPort)
	}
	text, err := c.whoisExchange(ctx, server, domain)
	if err != nil {
		return nil, fmt.Errorf("whois %s: %w", server, err)
	}
	return parseWhois(domain, text), nil
}

func (c *Checker) whoisExchange(ctx context.Context, addr, query string) (string, error) {
	wctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	conn, err := c.dial()(wctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stopClose := context.AfterFunc(wctx, func() { _ = conn.Close() })
	defer stopClose()
	if deadline, ok := wctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", fmt.Errorf("send query: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	return string(data), nil
}

// parseWhoisReferral extracts the referral server from an IANA WHOIS reply.
func parseWhoisReferral(text string) string {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "refer", "whois":
			fields := strings.Fields(strings.TrimSpace(value))
			if len(fields) > 0 {
				return strings.TrimSuffix(strings.ToLower(fields[0]), ".")
			}
		}
	}
	return ""
}

var notFoundMarkers = []string{
	"no match for",
	"no entries found",
	"no data found",
	"domain not found",
	"no object found",
	"nothing found",
	"is available for registration",
	"status: free",
	"status: available",
	"not found",
}

// parseWhois turns raw WHOIS text into a Registration. It returns
// Found=false for any of the common "no match" replies.
func parseWhois(domain, text string) *Registration {
	reg := &Registration{Domain: domain, Source: "whois"}
	lowerAll := strings.ToLower(text)
	for _, marker := range notFoundMarkers {
		if strings.Contains(lowerAll, marker) {
			return reg
		}
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			continue
		}
		switch key {
		case "registrar", "sponsoring registrar", "registrar name":
			if reg.Registrar == "" {
				reg.Registrar = value
			}
		case "domain status", "status":
			if fields := strings.Fields(value); len(fields) > 0 {
				reg.Statuses = append(reg.Statuses, fields[0])
			}
		case "registry expiry date", "registrar registration expiration date",
			"expiration date", "expiry date", "expire date", "expires on",
			"paid-till", "expire", "renewal date", "expiration time":
			if t, ok := parseTime(value); ok && reg.Expires == nil {
				reg.Expires = &t
			}
		case "creation date", "registered on", "registration date", "created on", "created":
			if t, ok := parseTime(value); ok && reg.Registered == nil {
				reg.Registered = &t
			}
		case "updated date", "last updated", "last modified", "changed", "modified":
			if t, ok := parseTime(value); ok && reg.Updated == nil {
				reg.Updated = &t
			}
		case "dnssec":
			lower := strings.ToLower(value)
			if strings.Contains(lower, "unsigned") {
				signed := false
				reg.DNSSEC = &signed
			} else if strings.Contains(lower, "signed") {
				signed := true
				reg.DNSSEC = &signed
			}
		}
	}

	reg.Found = reg.Expires != nil || reg.Registered != nil || reg.Registrar != "" || len(reg.Statuses) > 0
	return reg
}
