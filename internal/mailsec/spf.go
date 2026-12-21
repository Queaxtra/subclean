package mailsec

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// SPF is a parsed and validated SPF record (RFC 7208).
type SPF struct {
	Record       string   `json:"record"`
	SourceDomain string   `json:"source_domain,omitempty"`
	Valid        bool     `json:"valid"`
	All          bool     `json:"all"`
	AllQualifier string   `json:"all_qualifier,omitempty"`
	Lookups      int      `json:"lookups"`
	Redirect     bool     `json:"redirect,omitempty"`
	Mechanisms   []string `json:"mechanisms,omitempty"`
	Issues       []string `json:"issues,omitempty"`
}

const maxSPFLookups = 10

// ParseSPF parses an SPF record, collecting syntax and limit problems in
// Issues. Valid is true when no issues were found.
func ParseSPF(record string) SPF {
	spf := SPF{Record: record}
	fields := strings.Fields(record)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		spf.Issues = append(spf.Issues, "record must start with v=spf1")
		return spf
	}
	seenAll := false
	seenModifiers := make(map[string]bool)
	for _, rawTerm := range fields[1:] {
		term := rawTerm
		qualifier := "+"
		hasQualifier := false
		if len(term) > 0 && strings.ContainsRune("+-~?", rune(term[0])) {
			qualifier = term[:1]
			hasQualifier = true
			term = term[1:]
		}
		if term == "" {
			spf.Issues = append(spf.Issues, fmt.Sprintf("term %q has no mechanism", rawTerm))
			continue
		}
		spf.Mechanisms = append(spf.Mechanisms, rawTerm)

		// Modifiers are name=value and never carry a qualifier. They are
		// collected independently of mechanism order, so appearing after
		// "all" is fine, but a modifier may only appear once.
		if name, value, isModifier := strings.Cut(term, "="); isModifier && name != "" && !strings.ContainsAny(name, ":/") {
			if hasQualifier {
				spf.Issues = append(spf.Issues, fmt.Sprintf("modifier %q must not have a qualifier", rawTerm))
			}
			modName := strings.ToLower(name)
			if seenModifiers[modName] {
				spf.Issues = append(spf.Issues, fmt.Sprintf("modifier %q appears more than once", modName))
			}
			seenModifiers[modName] = true
			switch modName {
			case "redirect":
				if value == "" {
					spf.Issues = append(spf.Issues, "redirect modifier requires a domain")
					break
				}
				if err := validateDomainSpec(value); err != nil {
					spf.Issues = append(spf.Issues, fmt.Sprintf("redirect=%s: %v", value, err))
				}
				spf.Redirect = true
				spf.Lookups++
			case "exp":
				if value == "" {
					spf.Issues = append(spf.Issues, "exp modifier requires a domain")
				} else if err := validateDomainSpec(value); err != nil {
					spf.Issues = append(spf.Issues, fmt.Sprintf("exp=%s: %v", value, err))
				}
			default:
				if !validModifierName(name) {
					spf.Issues = append(spf.Issues, fmt.Sprintf("invalid modifier name %q", name))
				}
				// Unknown modifiers are syntactically valid and ignored by receivers.
			}
			continue
		}

		if seenAll {
			spf.Issues = append(spf.Issues, fmt.Sprintf("mechanism %q appears after 'all' and is ignored", rawTerm))
		}
		name := term
		arg := ""
		if i := strings.IndexAny(term, ":/"); i >= 0 {
			name, arg = term[:i], term[i:]
		}
		switch strings.ToLower(name) {
		case "all":
			if arg != "" {
				spf.Issues = append(spf.Issues, fmt.Sprintf("'all' takes no argument: %q", rawTerm))
			}
			if seenAll {
				spf.Issues = append(spf.Issues, "duplicate 'all' mechanism")
			}
			seenAll = true
			spf.All = true
			spf.AllQualifier = qualifier
		case "include":
			domain, ok := strings.CutPrefix(arg, ":")
			if !ok || domain == "" {
				spf.Issues = append(spf.Issues, fmt.Sprintf("include requires :domain: %q", rawTerm))
				break
			}
			if err := validateDomainSpec(domain); err != nil {
				spf.Issues = append(spf.Issues, fmt.Sprintf("include:%s: %v", domain, err))
			}
			spf.Lookups++
		case "a", "mx":
			if err := validateDomainCIDR(arg); err != nil {
				spf.Issues = append(spf.Issues, fmt.Sprintf("%s: %v", rawTerm, err))
			}
			spf.Lookups++
		case "ptr":
			if arg != "" {
				domain, ok := strings.CutPrefix(arg, ":")
				if !ok || domain == "" {
					spf.Issues = append(spf.Issues, fmt.Sprintf("ptr takes an optional :domain: %q", rawTerm))
				} else if err := validateDomainSpec(domain); err != nil {
					spf.Issues = append(spf.Issues, fmt.Sprintf("ptr:%s: %v", domain, err))
				}
			}
			spf.Lookups++
		case "exists":
			domain, ok := strings.CutPrefix(arg, ":")
			if !ok || domain == "" {
				spf.Issues = append(spf.Issues, fmt.Sprintf("exists requires :domain: %q", rawTerm))
				break
			}
			if err := validateDomainSpec(domain); err != nil {
				spf.Issues = append(spf.Issues, fmt.Sprintf("exists:%s: %v", domain, err))
			}
			spf.Lookups++
		case "ip4":
			if err := validateIPMechanism(arg, false); err != nil {
				spf.Issues = append(spf.Issues, fmt.Sprintf("%s: %v", rawTerm, err))
			}
		case "ip6":
			if err := validateIPMechanism(arg, true); err != nil {
				spf.Issues = append(spf.Issues, fmt.Sprintf("%s: %v", rawTerm, err))
			}
		default:
			spf.Issues = append(spf.Issues, fmt.Sprintf("unknown mechanism %q", name))
		}
	}

	if spf.Lookups > maxSPFLookups {
		spf.Issues = append(spf.Issues, fmt.Sprintf("%d DNS-querying terms exceed the RFC 7208 limit of %d", spf.Lookups, maxSPFLookups))
	}
	// A record without "all" and without redirect is syntactically valid (it
	// simply returns Neutral for unmatched senders); evaluateSPF reports the
	// missing "all" as a hygiene finding instead.
	spf.Valid = len(spf.Issues) == 0
	return spf
}

func validModifierName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

// validateDomainSpec accepts a domain-spec, including macro syntax such as
// %{ir}.%{v}.%{d}, without trying to expand it.
func validateDomainSpec(domain string) error {
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return fmt.Errorf("empty domain")
	}
	if len(domain) > 253 {
		return fmt.Errorf("domain exceeds 253 characters")
	}
	if strings.Contains(domain, "..") {
		return fmt.Errorf("empty label")
	}
	for _, r := range domain {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("-._%{}+=/,:", r):
		default:
			return fmt.Errorf("invalid character %q in domain", r)
		}
	}
	return nil
}

// validateDomainCIDR validates the optional argument of "a" and "mx":
// [:domain][/cidr4][//cidr6].
func validateDomainCIDR(arg string) error {
	rest := arg
	if strings.HasPrefix(rest, ":") {
		rest = rest[1:]
		if rest == "" {
			return fmt.Errorf("missing domain after ':'")
		}
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			domain := rest[:i]
			if err := validateDomainSpec(domain); err != nil {
				return err
			}
			rest = rest[i:]
		} else {
			if err := validateDomainSpec(rest); err != nil {
				return err
			}
			rest = ""
		}
	} else if rest != "" && !strings.HasPrefix(rest, "/") {
		return fmt.Errorf("unexpected argument %q", arg)
	}
	if rest == "" {
		return nil
	}
	// rest is "/24", "//64" or "/24//64".
	if strings.HasPrefix(rest, "//") {
		return validateCIDRLen(rest[2:], 128)
	}
	rest = strings.TrimPrefix(rest, "/")
	if first, second, dual := strings.Cut(rest, "//"); dual {
		if err := validateCIDRLen(first, 32); err != nil {
			return err
		}
		return validateCIDRLen(second, 128)
	}
	return validateCIDRLen(rest, 32)
}

func validateCIDRLen(value string, maxBits int) error {
	if value == "" {
		return fmt.Errorf("empty CIDR length")
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 || n > maxBits {
		return fmt.Errorf("invalid CIDR length %q (want 0..%d)", value, maxBits)
	}
	return nil
}

func validateIPMechanism(arg string, v6 bool) error {
	value, ok := strings.CutPrefix(arg, ":")
	if !ok || value == "" {
		return fmt.Errorf("missing :address")
	}
	addrStr, bitsStr, hasPrefix := strings.Cut(value, "/")
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return fmt.Errorf("invalid IP address %q", addrStr)
	}
	if v6 && !addr.Is6() {
		return fmt.Errorf("%q is not an IPv6 address", addrStr)
	}
	if !v6 && !addr.Is4() {
		return fmt.Errorf("%q is not an IPv4 address", addrStr)
	}
	if hasPrefix {
		maxBits := 32
		if v6 {
			maxBits = 128
		}
		bits, err := strconv.Atoi(bitsStr)
		if err != nil || bits < 0 || bits > maxBits {
			return fmt.Errorf("invalid prefix length %q", bitsStr)
		}
	}
	return nil
}
