package mailsec

import (
	"fmt"
	"strconv"
	"strings"
)

// DMARC is a parsed DMARC record (RFC 7489).
type DMARC struct {
	Record                     string   `json:"record"`
	SourceDomain               string   `json:"source_domain,omitempty"`
	Inherited                  bool     `json:"inherited,omitempty"`
	EffectivePolicy            string   `json:"effective_policy,omitempty"`
	Valid                      bool     `json:"valid"`
	Policy                     string   `json:"policy,omitempty"`
	SubdomainPolicy            string   `json:"subdomain_policy,omitempty"`
	NonExistentSubdomainPolicy string   `json:"np,omitempty"`
	Pct                        int      `json:"pct"`
	RUA                        []string `json:"rua,omitempty"`
	RUF                        []string `json:"ruf,omitempty"`
	ADKIM                      string   `json:"adkim,omitempty"`
	ASPF                       string   `json:"aspf,omitempty"`
	Issues                     []string `json:"issues,omitempty"`
}

// ParseDMARC parses and validates a DMARC record.
func ParseDMARC(record string) DMARC {
	dmarc := DMARC{Record: record, Pct: 100}
	seen := map[string]bool{}
	first := true
	for _, raw := range strings.Split(record, ";") {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		name, value, ok := strings.Cut(tag, "=")
		if !ok {
			dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("tag %q is not name=value", tag))
			first = false
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if first {
			first = false
			if name != "v" || value != "DMARC1" {
				dmarc.Issues = append(dmarc.Issues, "record must start with v=DMARC1")
			}
		}
		if seen[name] {
			dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("tag %q appears more than once", name))
			continue
		}
		seen[name] = true
		switch name {
		case "v":
			if value != "DMARC1" {
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("unsupported version %q", value))
			}
		case "p":
			switch strings.ToLower(value) {
			case "none", "quarantine", "reject":
				dmarc.Policy = strings.ToLower(value)
			default:
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("invalid policy p=%q", value))
			}
		case "sp":
			switch strings.ToLower(value) {
			case "none", "quarantine", "reject":
				dmarc.SubdomainPolicy = strings.ToLower(value)
			default:
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("invalid subdomain policy sp=%q", value))
			}
		case "np":
			switch strings.ToLower(value) {
			case "none", "quarantine", "reject":
				dmarc.NonExistentSubdomainPolicy = strings.ToLower(value)
			default:
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("invalid non-existent subdomain policy np=%q", value))
			}
		case "pct":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 100 {
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("invalid pct=%q", value))
			} else {
				dmarc.Pct = n
			}
		case "rua":
			dmarc.RUA = splitURIs(value)
			if len(dmarc.RUA) == 0 {
				dmarc.Issues = append(dmarc.Issues, "rua has no reporting URIs")
			}
		case "ruf":
			dmarc.RUF = splitURIs(value)
		case "adkim":
			if v := strings.ToLower(value); v == "r" || v == "s" {
				dmarc.ADKIM = v
			} else {
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("invalid adkim=%q", value))
			}
		case "aspf":
			if v := strings.ToLower(value); v == "r" || v == "s" {
				dmarc.ASPF = v
			} else {
				dmarc.Issues = append(dmarc.Issues, fmt.Sprintf("invalid aspf=%q", value))
			}
		}
	}
	if !seen["p"] {
		dmarc.Issues = append(dmarc.Issues, "required policy tag p= is missing")
	}
	dmarc.Valid = len(dmarc.Issues) == 0
	return dmarc
}

func splitURIs(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
