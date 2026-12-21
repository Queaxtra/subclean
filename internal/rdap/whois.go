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
	reg, err := parseWhois(domain, text)
	if err != nil {
		return nil, fmt.Errorf("whois %s: %w", server, err)
	}
	return reg, nil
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

// whoisNotFound reports whether a WHOIS reply is a "no match" answer. The
// checks are line-oriented so that ordinary field values (for example a
// registrant organization literally named "Not Found") cannot mark a
// registered domain as absent.
func whoisNotFound(text string) bool {
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.ToLower(strings.TrimSpace(strings.TrimRight(rawLine, "\r")))
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		for _, marker := range []string{
			"no match for",
			"no entries found",
			"no object found",
			"nothing found",
			"domain not found",
			"no matching record",
			"no such domain",
			"is available for registration",
		} {
			if strings.Contains(line, marker) {
				return true
			}
		}
		key, value, hasColon := strings.Cut(line, ":")
		if hasColon {
			if normalizeWhoisKey(key) == "status" {
				switch strings.TrimSpace(value) {
				case "free", "available", "not found":
					return true
				}
			}
			continue
		}
		switch strings.Trim(line, ".! ") {
		case "not found", "no data found", "no match", "available":
			return true
		}
	}
	return false
}

// normalizeWhoisKey folds decorations used by registries such as "** Domain
// Name" or "Expires on..............:" into a plain lower-case key.
func normalizeWhoisKey(key string) string {
	key = strings.TrimSpace(key)
	key = strings.TrimLeft(key, "* ")
	key = strings.TrimRight(key, ". ")
	return strings.ToLower(key)
}

// sectionHeader reports whether the line opens a WHOIS section (for example
// "** Registrar:" or a bare "Registrar:") and returns its normalized name.
// Sections let nested keys such as "Name:" or "Organization:" be attributed
// to the right entity.
func sectionHeader(key string) (string, bool) {
	key = normalizeWhoisKey(key)
	if key == "" {
		return "", false
	}
	return key, true
}

// parseWhois turns raw WHOIS text into a Registration. A definitive "no
// match" reply yields Found=false and a nil error; a reply that has neither
// registration fields nor a not-found marker (for example an access-denied
// notice) is reported as an error so the domain is never mislabelled as
// unregistered.
func parseWhois(domain, text string) (*Registration, error) {
	reg := &Registration{Domain: domain, Source: "whois"}
	if whoisNotFound(text) {
		return reg, nil
	}

	foundEvidence := false
	section := ""
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// JPRS (.jp) reports the contract renewal date as "Connected (YYYY/MM/DD)".
		if idx := strings.Index(line, "Connected ("); idx >= 0 {
			rest := line[idx+len("Connected ("):]
			if end := strings.IndexByte(rest, ')'); end > 0 {
				if t, ok := parseTime(rest[:end]); ok && reg.Expires == nil {
					reg.Expires = &t
				}
			}
		}
		// JPRS registration date line: "[登録年月日] 1997/02/07".
		if strings.Contains(line, "登録年月日") {
			if fields := strings.Fields(trimmed); len(fields) > 0 {
				if t, ok := parseTime(fields[len(fields)-1]); ok && reg.Registered == nil {
					reg.Registered = &t
				}
			}
		}

		key, value, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}
		if name, ok := sectionHeader(key); ok && strings.TrimSpace(value) == "" {
			section = name
			continue
		}
		keyNorm := normalizeWhoisKey(key)
		value = strings.TrimSpace(value)
		if keyNorm == "" || value == "" {
			continue
		}

		switch keyNorm {
		case "domain", "domain name", "domainname":
			foundEvidence = true
		case "registrar", "sponsoring registrar", "registrar name", "registrar organization":
			if reg.Registrar == "" {
				reg.Registrar = value
			}
		case "organization name", "organisation", "name":
			if section == "registrar" && reg.Registrar == "" {
				reg.Registrar = value
			}
		case "domain status":
			if fields := strings.Fields(value); len(fields) > 0 {
				reg.Statuses = append(reg.Statuses, fields[0])
			}
		case "status":
			reg.Statuses = append(reg.Statuses, strings.Join(strings.Fields(value), " "))
		case "registry expiry date", "registrar registration expiration date",
			"expiration date", "expiration", "expiry date", "expiry", "expire date", "expire on",
			"expires", "expires on", "expiration on", "expiry on", "valid until",
			"paid-till", "expire", "renewal date", "expiration time":
			if t, ok := parseTime(value); ok && reg.Expires == nil {
				reg.Expires = &t
			}
		case "creation date", "created on", "created", "registered on", "registered",
			"registration date", "registration time", "domain registration date":
			if t, ok := parseTime(value); ok && reg.Registered == nil {
				reg.Registered = &t
			}
		case "updated date", "updated on", "updated", "last updated", "last update",
			"last update time", "last modified", "changed", "modified":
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
	// JPRS localizes the domain field: "a. [ドメイン名] RAKUTEN.CO.JP".
	if !foundEvidence && strings.Contains(text, "ドメイン名") {
		foundEvidence = true
	}

	reg.Found = foundEvidence || reg.Expires != nil || reg.Registered != nil || reg.Registrar != "" || len(reg.Statuses) > 0
	if !reg.Found {
		return nil, fmt.Errorf("unrecognised WHOIS reply for %s (no registration fields)", domain)
	}
	return reg, nil
}
