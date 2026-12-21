// Package mailsec validates the email authentication posture of a domain:
// SPF syntax and qualifiers, DMARC policy strength, and DKIM key records.
package mailsec

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/queaxtra/subclean/internal/domainname"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/resolver"
)

// Checker evaluates SPF, DMARC and DKIM for a domain.
type Checker struct {
	Resolver  resolver.Resolver
	Selectors []string // nil selects DefaultSelectors
	Logger    *slog.Logger
}

// Result is the combined email authentication result for one domain.
type Result struct {
	Domain   string            `json:"domain"`
	SPF      *SPF              `json:"spf,omitempty"`
	DMARC    *DMARC            `json:"dmarc,omitempty"`
	DKIM     *DKIM             `json:"dkim,omitempty"`
	Findings []finding.Finding `json:"findings,omitempty"`
}

func (c *Checker) log() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Check inspects SPF, DMARC and DKIM. When domain is a subdomain and publishes
// no records of its own, DMARC policy discovery walks the parent chain (RFC
// 9989) and applies the selected record's np/sp/p tags; SPF and DKIM fall back
// to the organizational base domain and report their source domain explicitly.
// A non-nil error is returned alongside the partial Result when a required
// lookup could not be completed.
func (c *Checker) Check(ctx context.Context, domain string) (*Result, error) {
	if c.Resolver == nil {
		return nil, fmt.Errorf("mailsec: resolver is required")
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	base := domainname.BaseDomain(domain)
	res := &Result{Domain: domain}
	var errs []error

	// SPF lives in the apex TXT records.
	records, source, err := c.txtWithFallback(ctx, domain, base, func(r []string) bool { return len(spfRecords(r)) > 0 })
	if err != nil {
		errs = append(errs, fmt.Errorf("mailsec: SPF lookup: %w", err))
	} else {
		spf, findings := evaluateSPF(records)
		spf.SourceDomain = source
		res.SPF = spf
		res.Findings = append(res.Findings, findings...)
	}

	// DMARC policy discovery: exact record first, otherwise walk up the
	// parent chain (RFC 9989 tree walk) and use the highest (fewest-label)
	// name that publishes a DMARC record.
	records, sourceDomain, err := c.findDMARC(ctx, domain)
	if err != nil {
		errs = append(errs, fmt.Errorf("mailsec: DMARC lookup: %w", err))
	} else {
		inherited := sourceDomain != domain
		// RFC 9989: for a subdomain that does not exist in DNS, the
		// organizational record's np= tag applies instead of sp=/p=. The
		// existence check only runs when an inherited record actually
		// carries np=.
		subdomainExists := true
		if inherited {
			if recs := dmarcRecords(records); len(recs) == 1 {
				if parsed := ParseDMARC(recs[0]); parsed.Valid && parsed.NonExistentSubdomainPolicy != "" {
					ips, ipErr := c.Resolver.LookupIP(ctx, domain)
					if (ipErr == nil && len(ips) == 0) || resolver.IsNotFound(ipErr) {
						subdomainExists = false
					}
				}
			}
		}
		dmarc, findings := evaluateDMARC(records, inherited, subdomainExists)
		dmarc.SourceDomain = sourceDomain
		dmarc.Inherited = inherited
		res.DMARC = dmarc
		res.Findings = append(res.Findings, findings...)
	}

	// DKIM selectors are probed concurrently. A subdomain with no keys of its
	// own falls back to the organizational domain's selectors.
	dkimResult, findings, err := c.checkDKIM(ctx, domain)
	if err == nil && len(dkimResult.Selectors) == 0 && dkimResult.Wildcard == nil && base != domain {
		baseResult, baseFindings, baseErr := c.checkDKIM(ctx, base)
		if baseErr == nil && (len(baseResult.Selectors) > 0 || baseResult.Wildcard != nil) {
			dkimResult, findings, err = baseResult, baseFindings, nil
		}
	}
	res.DKIM = dkimResult
	res.Findings = append(res.Findings, findings...)
	if err != nil {
		errs = append(errs, err)
	}

	finding.Sort(res.Findings)
	c.log().Debug("mailsec evaluated", "domain", domain, "findings", len(res.Findings))
	if len(errs) > 0 {
		return res, errors.Join(errs...)
	}
	return res, nil
}

// maxDMARCWalkQueries bounds the DNS tree walk per RFC 9989.
const maxDMARCWalkQueries = 8

// findDMARC locates the DMARC TXT records that apply to domain. It queries
// _dmarc.<domain>, then walks up one label at a time (never into a single-label
// TLD) and keeps the highest name with a DMARC record. The returned source is
// the domain whose _dmarc record was selected, or domain itself when none was
// found.
func (c *Checker) findDMARC(ctx context.Context, domain string) (records []string, source string, err error) {
	// A record published at the exact author domain always wins.
	exact, lookupErr := c.Resolver.LookupTXT(ctx, "_dmarc."+domain)
	if lookupErr != nil && !resolver.IsNotFound(lookupErr) {
		return nil, domain, lookupErr
	}
	if lookupErr == nil && len(dmarcRecords(exact)) > 0 {
		return exact, domain, nil
	}
	// No record at the exact name: walk up the parent chain, keeping the
	// highest (fewest-label) name that publishes a DMARC record.
	labels := strings.Split(domain, ".")
	for step := 1; step < len(labels)-1 && step < maxDMARCWalkQueries; step++ {
		candidate := strings.Join(labels[step:], ".")
		found, lookupErr := c.Resolver.LookupTXT(ctx, "_dmarc."+candidate)
		if lookupErr != nil && !resolver.IsNotFound(lookupErr) {
			return nil, source, lookupErr
		}
		if lookupErr == nil && len(dmarcRecords(found)) > 0 {
			records, source = found, candidate
		}
	}
	if source == "" {
		return nil, domain, nil
	}
	return records, source, nil
}

// txtWithFallback looks up TXT records at host. When match rejects the result
// (for example no SPF record) and fallback differs from host, it retries at
// fallback and returns the domain the records came from.
func (c *Checker) txtWithFallback(ctx context.Context, host, fallback string, match func([]string) bool) ([]string, string, error) {
	records, err := c.Resolver.LookupTXT(ctx, host)
	if err != nil && !resolver.IsNotFound(err) {
		return nil, host, err
	}
	if match(records) || fallback == host {
		return records, host, nil
	}
	fallbackRecords, err := c.Resolver.LookupTXT(ctx, fallback)
	if err != nil && !resolver.IsNotFound(err) {
		return nil, fallback, err
	}
	if match(fallbackRecords) {
		return fallbackRecords, fallback, nil
	}
	// Neither host nor fallback has a matching record; keep the original
	// (empty) answer so findings describe the scanned domain.
	return records, host, nil
}

const maxSPFRecommendedLength = 450

func spfRecords(records []string) []string {
	var out []string
	for _, record := range records {
		fields := strings.Fields(record)
		if len(fields) > 0 && strings.EqualFold(fields[0], "v=spf1") {
			out = append(out, record)
		}
	}
	return out
}

func evaluateSPF(records []string) (*SPF, []finding.Finding) {
	var findings []finding.Finding
	spfRecords := spfRecords(records)
	switch len(spfRecords) {
	case 0:
		spf := &SPF{}
		findings = append(findings, finding.Finding{
			Code:     "mailsec.spf_missing",
			Severity: finding.High,
			Title:    "No SPF record: anyone can send mail claiming to be this domain",
		})
		return spf, findings
	case 1:
		spf := ParseSPF(spfRecords[0])
		if len(spfRecords[0]) > maxSPFRecommendedLength {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.spf_too_long",
				Severity: finding.Low,
				Title:    fmt.Sprintf("SPF record is %d characters; RFC 7208 recommends staying under %d", len(spfRecords[0]), maxSPFRecommendedLength),
				Detail:   "Long records must be split across TXT strings and may hit UDP truncation or strict receiver limits.",
			})
		}
		if spf.Lookups > maxSPFLookups {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.spf_lookup_limit",
				Severity: finding.High,
				Title:    fmt.Sprintf("SPF exceeds the %d DNS-lookup limit (%d terms)", maxSPFLookups, spf.Lookups),
				Detail:   strings.Join(spf.Issues, "; "),
			})
		} else if !spf.Valid {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.spf_invalid",
				Severity: finding.High,
				Title:    "SPF record has syntax or semantic errors",
				Detail:   strings.Join(spf.Issues, "; "),
			})
		}
		if spf.All {
			switch spf.AllQualifier {
			case "+":
				findings = append(findings, finding.Finding{
					Code:     "mailsec.spf_allow_all",
					Severity: finding.Critical,
					Title:    "SPF ends with +all, authorizing every sender on the internet",
					Detail:   spf.Record,
				})
			case "?":
				findings = append(findings, finding.Finding{
					Code:     "mailsec.spf_neutral_all",
					Severity: finding.High,
					Title:    "SPF ends with ?all (neutral), which makes no claim about unauthorized senders",
					Detail:   spf.Record,
				})
			case "~":
				findings = append(findings, finding.Finding{
					Code:     "mailsec.spf_softfail",
					Severity: finding.Low,
					Title:    "SPF ends with ~all (softfail); -all is the strict setting",
					Detail:   spf.Record,
				})
			}
		} else if !spf.Redirect {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.spf_no_all",
				Severity: finding.Medium,
				Title:    "SPF record has no 'all' mechanism and no redirect",
				Detail:   spf.Record,
			})
		}
		return &spf, findings
	default:
		spf := ParseSPF(spfRecords[0])
		findings = append(findings, finding.Finding{
			Code:     "mailsec.spf_multiple",
			Severity: finding.High,
			Title:    fmt.Sprintf("Multiple SPF records (%d) cause a PermError at receivers", len(spfRecords)),
			Detail:   strings.Join(spfRecords, " | "),
		})
		return &spf, findings
	}
}

func dmarcRecords(records []string) []string {
	var out []string
	for _, record := range records {
		trimmed := strings.TrimSpace(record)
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "v=dmarc1") {
			continue
		}
		if rest := trimmed[len("v=DMARC1"):]; rest == "" || strings.ContainsAny(rest[:1], " \t;") {
			out = append(out, trimmed)
		}
	}
	return out
}

func evaluateDMARC(records []string, inherited, subdomainExists bool) (*DMARC, []finding.Finding) {
	var findings []finding.Finding
	dmarcRecords := dmarcRecords(records)
	switch len(dmarcRecords) {
	case 0:
		dmarc := &DMARC{}
		findings = append(findings, finding.Finding{
			Code:     "mailsec.dmarc_missing",
			Severity: finding.High,
			Title:    "No DMARC record: receivers have no policy for unauthenticated mail",
		})
		return dmarc, findings
	case 1:
		dmarc := ParseDMARC(dmarcRecords[0])
		if !dmarc.Valid {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dmarc_invalid",
				Severity: finding.High,
				Title:    "DMARC record is invalid and will be ignored by receivers",
				Detail:   strings.Join(dmarc.Issues, "; "),
			})
			return &dmarc, findings
		}
		effective := dmarc.Policy
		effectiveTag := "p"
		if inherited {
			switch {
			case !subdomainExists && dmarc.NonExistentSubdomainPolicy != "":
				effective = dmarc.NonExistentSubdomainPolicy
				effectiveTag = "np"
			case dmarc.SubdomainPolicy != "":
				effective = dmarc.SubdomainPolicy
				effectiveTag = "sp"
			}
		}
		dmarc.EffectivePolicy = effective
		switch {
		case effective == "none":
			var title string
			switch effectiveTag {
			case "np":
				title = "DMARC non-existent subdomain policy np=none only monitors; spoofed subdomain mail is still delivered"
			case "sp":
				title = "DMARC subdomain policy sp=none only monitors; spoofed subdomain mail is still delivered"
			default:
				title = "DMARC policy p=none only monitors; spoofed mail is still delivered"
			}
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dmarc_none",
				Severity: finding.High,
				Title:    title,
				Detail:   dmarc.Record,
			})
		case dmarc.Pct == 0:
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dmarc_none",
				Severity: finding.High,
				Title:    "DMARC pct=0 applies the policy to 0% of mail; spoofed mail is still delivered",
				Detail:   dmarc.Record,
			})
		}
		if dmarc.Pct < 100 && dmarc.Pct > 0 && effective != "none" {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dmarc_pct",
				Severity: finding.Low,
				Title:    fmt.Sprintf("DMARC pct=%d applies policy to only part of the mail", dmarc.Pct),
				Detail:   dmarc.Record,
			})
		}
		if len(dmarc.RUA) == 0 {
			findings = append(findings, finding.Finding{
				Code:     "mailsec.dmarc_no_rua",
				Severity: finding.Info,
				Title:    "DMARC record has no rua= aggregate reporting address",
			})
		}
		return &dmarc, findings
	default:
		dmarc := ParseDMARC(dmarcRecords[0])
		findings = append(findings, finding.Finding{
			Code:     "mailsec.dmarc_multiple",
			Severity: finding.High,
			Title:    fmt.Sprintf("Multiple DMARC records (%d) cause receivers to ignore DMARC", len(dmarcRecords)),
			Detail:   strings.Join(dmarcRecords, " | "),
		})
		return &dmarc, findings
	}
}
