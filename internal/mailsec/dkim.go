package mailsec

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/resolver"
)

// DKIM summarizes the selector probe results for one domain.
type DKIM struct {
	SourceDomain    string         `json:"source_domain,omitempty"`
	SelectorsProbed int            `json:"selectors_probed"`
	Selectors       []DKIMSelector `json:"selectors,omitempty"`
	// Wildcard is a DKIM record that answers for a random, unpublished
	// selector (for example a domain-wide null key at *._domainkey).
	Wildcard     *DKIMSelector `json:"wildcard,omitempty"`
	LookupErrors int           `json:"lookup_errors,omitempty"`
	LookupError  string        `json:"lookup_error,omitempty"`
}

// DKIMSelector is the parsed state of one selector's public key.
type DKIMSelector struct {
	Selector string `json:"selector"`
	KeyType  string `json:"key_type,omitempty"`
	KeyBits  int    `json:"key_bits,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
	Valid    bool   `json:"valid"`
	Error    string `json:"error,omitempty"`
}

// DefaultSelectors are the DKIM selectors probed when none are configured.
var DefaultSelectors = []string{
	"default",
	"google",
	"selector1",
	"selector2",
	"k1",
	"k2",
	"s1",
	"s2",
	"mail",
	"dkim",
	"mandrill",
	"protonmail",
	"amazonses",
	"20230601",
}

// parseDKIMRecord parses one TXT record at <selector>._domainkey.<domain>.
// ok is false when the record does not look like a DKIM key record at all.
func parseDKIMRecord(record string) (DKIMSelector, bool) {
	out := DKIMSelector{}
	tags := map[string]string{}
	var problems []string
	for _, raw := range strings.Split(record, ";") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			problems = append(problems, fmt.Sprintf("tag %q is not name=value", part))
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if _, dup := tags[name]; dup {
			problems = append(problems, fmt.Sprintf("duplicate tag %q", name))
			continue
		}
		tags[name] = value
	}
	p, hasP := tags["p"]
	if !hasP && tags["v"] == "" && len(tags) == 0 {
		return out, false
	}
	if !hasP {
		out.Error = "missing p= public key tag"
		return out, true
	}
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		problems = append(problems, fmt.Sprintf("unsupported version %q", v))
	}
	keyType := strings.ToLower(tags["k"])
	if keyType == "" {
		keyType = "rsa"
	}
	if q := strings.ToLower(tags["q"]); q != "" && !strings.Contains(q, "dns/txt") {
		problems = append(problems, fmt.Sprintf("unsupported query method %q", tags["q"]))
	}
	out.KeyType = keyType

	if p == "" {
		out.Revoked = true
		out.Error = "public key is empty (key revoked)"
		return out, true
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p), ""))
	if err != nil {
		out.Error = fmt.Sprintf("p= is not valid base64: %v", err)
		return out, true
	}
	switch keyType {
	case "rsa":
		var rsaKey *rsa.PublicKey
		if pub, err := x509.ParsePKIXPublicKey(raw); err == nil {
			if rk, ok := pub.(*rsa.PublicKey); ok {
				rsaKey = rk
			}
		}
		if rsaKey == nil {
			if pk, err := x509.ParsePKCS1PublicKey(raw); err == nil {
				rsaKey = pk
			}
		}
		if rsaKey == nil {
			out.Error = "p= does not contain a valid RSA public key"
			return out, true
		}
		out.KeyBits = rsaKey.N.BitLen()
	case "ed25519":
		valid := false
		if len(raw) == ed25519.PublicKeySize {
			valid = true
		} else if pub, err := x509.ParsePKIXPublicKey(raw); err == nil {
			if _, ok := pub.(ed25519.PublicKey); ok {
				valid = true
			}
		}
		if !valid {
			out.Error = "p= does not contain a valid Ed25519 public key"
			return out, true
		}
		out.KeyBits = ed25519.PublicKeySize * 8
	default:
		problems = append(problems, fmt.Sprintf("unsupported key type k=%s", keyType))
	}
	if len(problems) > 0 {
		out.Error = strings.Join(problems, "; ")
		return out, true
	}
	out.Valid = true
	return out, true
}

// checkDKIM probes every configured selector concurrently, plus one random
// unpublished selector to detect wildcard records, and evaluates the keys it
// finds. A non-nil error means the probe itself could not complete (every
// selector lookup failed with a non-NXDOMAIN error).
func (c *Checker) checkDKIM(ctx context.Context, domain string) (*DKIM, []finding.Finding, error) {
	selectors := dedupeSelectors(c.Selectors)
	if len(selectors) == 0 {
		selectors = DefaultSelectors
	}
	out := &DKIM{SourceDomain: domain, SelectorsProbed: len(selectors)}
	perSelector := make([][]DKIMSelector, len(selectors))
	var lookupErrs []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	// First usable DKIM-looking record returned for a random selector. A
	// wildcard at *._domainkey answers this probe.
	wildcardCh := make(chan DKIMSelector, 1)
	wg.Go(func() {
		records, err := c.Resolver.LookupTXT(ctx, "subclean-probe-"+randomLabel()+"._domainkey."+domain)
		if err != nil {
			return
		}
		if sel, ok := firstDKIMRecord(records); ok {
			sel.Selector = "*"
			wildcardCh <- sel
		}
	})

	for i, selector := range selectors {
		wg.Go(func() {
			host := selector + "._domainkey." + domain
			records, err := c.Resolver.LookupTXT(ctx, host)
			if err != nil {
				if !resolver.IsNotFound(err) {
					mu.Lock()
					lookupErrs = append(lookupErrs, fmt.Sprintf("%s: %v", selector, err))
					mu.Unlock()
				}
				return
			}
			chosen, ok := firstDKIMRecord(records)
			if !ok {
				return
			}
			chosen.Selector = selector
			perSelector[i] = []DKIMSelector{chosen}
		})
	}
	wg.Wait()

	select {
	case sel := <-wildcardCh:
		out.Wildcard = &sel
	default:
	}

	var findings []finding.Finding
	validKeys := 0
	invalidKeys := 0
	for _, sels := range perSelector {
		for _, sel := range sels {
			// Echoes of the wildcard record are not real per-selector keys.
			if out.Wildcard != nil && sameKey(*out.Wildcard, sel) {
				continue
			}
			out.Selectors = append(out.Selectors, sel)
			switch {
			case sel.Valid:
				validKeys++
			case !sel.Revoked:
				invalidKeys++
			}
			switch {
			case sel.Revoked:
				findings = append(findings, finding.Finding{
					Code:     "mailsec.dkim_revoked",
					Severity: finding.Info,
					Title:    fmt.Sprintf("DKIM selector %q is revoked", sel.Selector),
					Detail:   "The key record has an empty p= tag (a retired key from selector rotation). This is normal after rotation and only a problem if mail is still signed with it.",
				})
			case !sel.Valid:
				findings = append(findings, finding.Finding{
					Code:     "mailsec.dkim_invalid",
					Severity: finding.Medium,
					Title:    fmt.Sprintf("DKIM selector %q has an invalid key record", sel.Selector),
					Detail:   sel.Error,
				})
			case sel.KeyType == "rsa" && sel.KeyBits < 1024:
				findings = append(findings, finding.Finding{
					Code:     "mailsec.dkim_weak_key",
					Severity: finding.Medium,
					Title:    fmt.Sprintf("DKIM selector %q uses a %d-bit RSA key", sel.Selector, sel.KeyBits),
					Detail:   "RSA keys below 1024 bits are considered breakable; use 2048 bits.",
				})
			case sel.KeyType == "rsa" && sel.KeyBits < 2048:
				findings = append(findings, finding.Finding{
					Code:     "mailsec.dkim_weak_key",
					Severity: finding.Low,
					Title:    fmt.Sprintf("DKIM selector %q uses a %d-bit RSA key", sel.Selector, sel.KeyBits),
					Detail:   "RFC 8301 requires at least 1024 bits; 2048 bits is the current best practice.",
				})
			}
		}
	}

	if len(out.Selectors) > 0 && validKeys == 0 && invalidKeys == 0 && (out.Wildcard == nil || !out.Wildcard.Valid) {
		findings = append(findings, finding.Finding{
			Code:     "mailsec.dkim_no_valid_key",
			Severity: finding.Low,
			Title:    fmt.Sprintf("No usable DKIM key among %d discovered selector(s)", len(out.Selectors)),
			Detail:   "Every DKIM record found was revoked or invalid; mail may be unsigned or signed with an unpublished selector.",
		})
	}

	if wc := out.Wildcard; wc != nil {
		switch {
		case wc.Revoked:
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dkim_wildcard_revoked",
				Severity: finding.Info,
				Title:    "Wildcard null DKIM key: every selector is revoked by policy",
				Detail:   fmt.Sprintf("*._domainkey.%s answers with an empty p= tag, so no selector can be used to verify signatures.", domain),
			})
		case wc.Valid:
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dkim_wildcard_key",
				Severity: finding.Info,
				Title:    "Wildcard DKIM key answers for every selector",
				Detail:   fmt.Sprintf("*._domainkey.%s returns a %s %d-bit key; selector enumeration is not meaningful.", domain, wc.KeyType, wc.KeyBits),
			})
		default:
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dkim_invalid",
				Severity: finding.Medium,
				Title:    "Wildcard DKIM record is invalid",
				Detail:   fmt.Sprintf("*._domainkey.%s: %s", domain, wc.Error),
			})
		}
	}

	out.LookupErrors = len(lookupErrs)
	if out.LookupErrors > 0 {
		out.LookupError = strings.Join(lookupErrs, "; ")
	}
	switch {
	case len(out.Selectors) > 0 || out.Wildcard != nil:
		// Found at least one key record; isolated lookup errors do not hide that.
	case out.LookupErrors >= out.SelectorsProbed:
		return out, findings, fmt.Errorf("mailsec: every DKIM selector lookup failed: %s", out.LookupError)
	case out.LookupErrors > 0:
		findings = append(findings, finding.Finding{
			Code:     "mailsec.dkim_inconclusive",
			Severity: finding.Info,
			Title:    "No DKIM key found, but some selector lookups failed",
			Detail:   fmt.Sprintf("%d of %d selector lookups failed: %s", out.LookupErrors, out.SelectorsProbed, out.LookupError),
		})
	default:
		findings = append(findings, finding.Finding{
			Code:     "mailsec.dkim_missing",
			Severity: finding.Low,
			Title:    "No DKIM public key found for common selectors",
			Detail:   fmt.Sprintf("Probed %d common selectors (use -selectors to add more); mail may be unsigned or use an uncommon selector.", out.SelectorsProbed),
		})
	}
	return out, findings, nil
}

// firstDKIMRecord picks the best DKIM-looking record: a valid key first, then
// a revoked one, then the first parseable record.
func firstDKIMRecord(records []string) (DKIMSelector, bool) {
	var parsed []DKIMSelector
	for _, record := range records {
		lower := strings.ToLower(record)
		if !strings.Contains(lower, "p=") && !strings.Contains(lower, "v=dkim1") {
			continue
		}
		sel, ok := parseDKIMRecord(record)
		if !ok {
			continue
		}
		parsed = append(parsed, sel)
	}
	if len(parsed) == 0 {
		return DKIMSelector{}, false
	}
	chosen := parsed[0]
	for _, p := range parsed {
		if p.Valid {
			return p, true
		}
		if p.Revoked && !chosen.Valid {
			chosen = p
		}
	}
	return chosen, true
}

func sameKey(a, b DKIMSelector) bool {
	return a.KeyType == b.KeyType && a.KeyBits == b.KeyBits && a.Revoked == b.Revoked &&
		a.Valid == b.Valid && a.Error == b.Error
}

// randomLabel returns a short random hex string for the wildcard probe.
func randomLabel() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// dedupeSelectors lowercases selectors, trims whitespace and trailing dots,
// drops empty entries, and removes duplicates while preserving order.
func dedupeSelectors(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, selector := range in {
		selector = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(selector)), ".")
		if selector == "" || seen[selector] {
			continue
		}
		seen[selector] = true
		out = append(out, selector)
	}
	return out
}
