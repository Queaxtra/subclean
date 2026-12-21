package test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"maps"
	"net"
	"strings"
	"testing"

	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/mailsec"
)

func dkimRSA2048(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(fixture(t, "dkim_rsa2048.txt"))
}

func dkimRSA1024(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(fixture(t, "dkim_rsa1024.txt"))
}

func dkimEd25519(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal ed25519 key: %v", err)
	}
	return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(der)
}

// newCleanMailResolver returns a domain that passes SPF, DMARC and DKIM.
func newCleanMailResolver(t *testing.T) *mockResolver {
	t.Helper()
	res := newMockResolver()
	res.txt["example.test"] = []string{"v=spf1 include:_spf.example.net -all"}
	res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"}
	res.txt["google._domainkey.example.test"] = []string{dkimRSA2048(t)}
	return res
}

func mailChecker(res *mockResolver) *mailsec.Checker {
	return &mailsec.Checker{Resolver: res, Selectors: []string{"google", "default"}}
}

func codesWithSeverity(findings []finding.Finding) map[string]finding.Severity {
	out := make(map[string]finding.Severity, len(findings))
	for _, f := range findings {
		out[f.Code] = f.Severity
	}
	return out
}

func TestMailsecClean(t *testing.T) {
	res := newCleanMailResolver(t)
	got, err := mailChecker(res).Check(context.Background(), "Example.Test.")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Domain != "example.test" {
		t.Errorf("Domain = %q", got.Domain)
	}
	if got.SPF == nil || !got.SPF.Valid || !got.SPF.All || got.SPF.AllQualifier != "-" || got.SPF.Lookups != 1 || got.SPF.SourceDomain != "example.test" {
		t.Errorf("unexpected SPF: %+v", got.SPF)
	}
	if got.DMARC == nil || !got.DMARC.Valid || got.DMARC.Policy != "reject" || got.DMARC.EffectivePolicy != "reject" || got.DMARC.Pct != 100 || len(got.DMARC.RUA) != 1 || got.DMARC.Inherited {
		t.Errorf("unexpected DMARC: %+v", got.DMARC)
	}
	if got.DKIM == nil || got.DKIM.SelectorsProbed != 2 || len(got.DKIM.Selectors) != 1 {
		t.Fatalf("unexpected DKIM summary: %+v", got.DKIM)
	}
	sel := got.DKIM.Selectors[0]
	if sel.Selector != "google" || sel.KeyType != "rsa" || sel.KeyBits != 2048 || !sel.Valid || sel.Revoked {
		t.Errorf("unexpected DKIM selector: %+v", sel)
	}
	if len(got.Findings) != 0 {
		t.Fatalf("clean domain should have no findings, got %+v", got.Findings)
	}
}

func TestMailsecSPFFindings(t *testing.T) {
	tooManyIncludes := "v=spf1 " + strings.Repeat("include:_spf.example.net ", 11) + "-all"
	cases := []struct {
		name    string
		records []string // nil removes the record entirely
		want    map[string]finding.Severity
	}{
		{"missing", nil, map[string]finding.Severity{"mailsec.spf_missing": finding.High}},
		{"plus all", []string{"v=spf1 ip4:192.0.2.0/24 +all"}, map[string]finding.Severity{"mailsec.spf_allow_all": finding.Critical}},
		{"implicit plus all", []string{"v=spf1 all"}, map[string]finding.Severity{"mailsec.spf_allow_all": finding.Critical}},
		{"neutral all", []string{"v=spf1 ?all"}, map[string]finding.Severity{"mailsec.spf_neutral_all": finding.High}},
		{"softfail all", []string{"v=spf1 ~all"}, map[string]finding.Severity{"mailsec.spf_softfail": finding.Low}},
		{"no all", []string{"v=spf1 ip4:192.0.2.0/24"}, map[string]finding.Severity{"mailsec.spf_no_all": finding.Medium}},
		{"multiple", []string{"v=spf1 -all", "v=spf1 ~all"}, map[string]finding.Severity{"mailsec.spf_multiple": finding.High}},
		{"lookup limit", []string{tooManyIncludes}, map[string]finding.Severity{"mailsec.spf_lookup_limit": finding.High}},
		{"long but valid", []string{"v=spf1 " + strings.Repeat("ip4:192.0.2.0/24 ", 30) + "-all"}, map[string]finding.Severity{"mailsec.spf_too_long": finding.Low}},
		{"bad ip4", []string{"v=spf1 ip4:999.1.1.1 -all"}, map[string]finding.Severity{"mailsec.spf_invalid": finding.High}},
		{"unknown mechanism", []string{"v=spf1 frobnicate -all"}, map[string]finding.Severity{"mailsec.spf_invalid": finding.High}},
		{"term after all", []string{"v=spf1 -all include:_spf.example.net"}, map[string]finding.Severity{"mailsec.spf_invalid": finding.High}},
		{"strict all", []string{"v=spf1 include:_spf.example.net -all"}, map[string]finding.Severity{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := newCleanMailResolver(t)
			if tc.records == nil {
				delete(res.txt, "example.test")
			} else {
				res.txt["example.test"] = tc.records
			}
			got, err := mailChecker(res).Check(context.Background(), "example.test")
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got.SPF == nil {
				t.Fatal("SPF result missing")
			}
			gotCodes := codesWithSeverity(filterCodes(got.Findings, "mailsec.spf_"))
			if !maps.Equal(gotCodes, tc.want) {
				t.Errorf("SPF findings = %v, want %v", gotCodes, tc.want)
			}
		})
	}
}

func TestParseSPF(t *testing.T) {
	t.Run("complex valid record", func(t *testing.T) {
		record := "v=spf1 a mx:mail.example.test/24 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net exists:%{ir}._spf.example.net ptr:example.test ~all"
		spf := mailsec.ParseSPF(record)
		if !spf.Valid || len(spf.Issues) != 0 {
			t.Fatalf("expected valid record, issues: %v", spf.Issues)
		}
		if !spf.All || spf.AllQualifier != "~" {
			t.Errorf("all = %v qualifier = %q, want ~", spf.All, spf.AllQualifier)
		}
		if spf.Lookups != 5 {
			t.Errorf("Lookups = %d, want 5 (a, mx, include, exists, ptr)", spf.Lookups)
		}
		if len(spf.Mechanisms) != 8 {
			t.Errorf("Mechanisms = %d, want 8", len(spf.Mechanisms))
		}
	})

	t.Run("long records are valid", func(t *testing.T) {
		record := "v=spf1 " + strings.Repeat("ip4:192.0.2.0/24 ", 30) + "-all"
		if len(record) <= 450 {
			t.Fatalf("test record length = %d, want > 450", len(record))
		}
		spf := mailsec.ParseSPF(record)
		if !spf.Valid || len(spf.Issues) != 0 {
			t.Fatalf("RFC 7208 treats the 450-character limit as a SHOULD; got issues %v", spf.Issues)
		}
	})

	t.Run("redirect without all", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 redirect=_spf.example.net")
		if !spf.Valid || !spf.Redirect || spf.All || spf.Lookups != 1 {
			t.Fatalf("unexpected parse: %+v", spf)
		}
	})

	t.Run("dual CIDR argument on a and mx", func(t *testing.T) {
		for _, record := range []string{
			"v=spf1 a/24//64 -all",
			"v=spf1 a:mail.example.test/24//64 -all",
			"v=spf1 mx//64 -all",
			"v=spf1 mx:mail.example.test//64 -all",
		} {
			if spf := mailsec.ParseSPF(record); !spf.Valid {
				t.Errorf("%q should be valid, issues: %v", record, spf.Issues)
			}
		}
		for _, record := range []string{"v=spf1 a/33 -all", "v=spf1 mx//129 -all", "v=spf1 a:mail.example.test/24//129 -all", "v=spf1 a/ -all"} {
			if spf := mailsec.ParseSPF(record); spf.Valid {
				t.Errorf("%q should be invalid", record)
			}
		}
	})

	t.Run("invalid prefix length", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 ip4:192.0.2.0/33 -all")
		if spf.Valid || !strings.Contains(strings.Join(spf.Issues, ";"), "invalid prefix length") {
			t.Fatalf("expected prefix length issue, got %v", spf.Issues)
		}
	})

	t.Run("ipv6 mechanism with ipv4 address", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 ip6:192.0.2.1 -all")
		if spf.Valid || !strings.Contains(strings.Join(spf.Issues, ";"), "not an IPv6") {
			t.Fatalf("expected IPv6 issue, got %v", spf.Issues)
		}
	})

	t.Run("unknown modifier is ignored", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 ip4:192.0.2.1 exp=explain.example.net mystery=value -all")
		if !spf.Valid {
			t.Fatalf("unknown modifiers are syntactically valid, got issues %v", spf.Issues)
		}
	})

	t.Run("record without all is still valid", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 ip4:192.0.2.0/24")
		if !spf.Valid || len(spf.Issues) != 0 || spf.All {
			t.Fatalf("missing 'all' is a hygiene issue, not a syntax error: %+v", spf)
		}
	})

	t.Run("modifier after all is allowed", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 -all exp=explain.example.net")
		if !spf.Valid {
			t.Fatalf("modifiers are collected independently of 'all': %v", spf.Issues)
		}
	})

	t.Run("duplicate modifier", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 redirect=_spf.example.net redirect=_spf2.example.net")
		if spf.Valid || !strings.Contains(strings.Join(spf.Issues, ";"), "more than once") {
			t.Fatalf("expected duplicate modifier issue, got %v", spf.Issues)
		}
	})

	t.Run("qualifier on modifier", func(t *testing.T) {
		spf := mailsec.ParseSPF("v=spf1 +redirect=_spf.example.net")
		if spf.Valid {
			t.Fatal("expected an issue for a qualified modifier")
		}
	})

	t.Run("not an SPF record", func(t *testing.T) {
		spf := mailsec.ParseSPF("google-site-verification=abc123")
		if spf.Valid || spf.Record == "" {
			t.Fatalf("unexpected parse: %+v", spf)
		}
	})
}

func TestMailsecDMARCFindings(t *testing.T) {
	cases := []struct {
		name    string
		records []string // nil removes the record entirely
		want    map[string]finding.Severity
	}{
		{"missing", nil, map[string]finding.Severity{"mailsec.dmarc_missing": finding.High}},
		{"none", []string{"v=DMARC1; p=none; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{"mailsec.dmarc_none": finding.High}},
		{"quarantine", []string{"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{}},
		{"reject without rua", []string{"v=DMARC1; p=reject"}, map[string]finding.Severity{"mailsec.dmarc_no_rua": finding.Info}},
		{"pct below 100", []string{"v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{"mailsec.dmarc_pct": finding.Low}},
		{"pct zero is not enforced", []string{"v=DMARC1; p=reject; pct=0; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{"mailsec.dmarc_none": finding.High}},
		{"invalid policy", []string{"v=DMARC1; p=bogus; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{"mailsec.dmarc_invalid": finding.High}},
		{"missing policy", []string{"v=DMARC1; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{"mailsec.dmarc_invalid": finding.High}},
		{"invalid pct", []string{"v=DMARC1; p=reject; pct=abc; rua=mailto:dmarc@example.test"}, map[string]finding.Severity{"mailsec.dmarc_invalid": finding.High}},
		{"multiple records", []string{"v=DMARC1; p=reject; rua=mailto:a@example.test", "v=DMARC1; p=none"}, map[string]finding.Severity{"mailsec.dmarc_multiple": finding.High}},
		{"wrong version ignored", []string{"v=DMARC2; p=reject"}, map[string]finding.Severity{"mailsec.dmarc_missing": finding.High}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := newCleanMailResolver(t)
			if tc.records == nil {
				delete(res.txt, "_dmarc.example.test")
			} else {
				res.txt["_dmarc.example.test"] = tc.records
			}
			got, err := mailChecker(res).Check(context.Background(), "example.test")
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got.DMARC == nil {
				t.Fatal("DMARC result missing")
			}
			gotCodes := codesWithSeverity(filterCodes(got.Findings, "mailsec.dmarc_"))
			if !maps.Equal(gotCodes, tc.want) {
				t.Errorf("DMARC findings = %v, want %v", gotCodes, tc.want)
			}
		})
	}
}

func TestMailsecDMARCTabSeparator(t *testing.T) {
	res := newCleanMailResolver(t)
	res.txt["_dmarc.example.test"] = []string{"v=DMARC1\t; p=reject; rua=mailto:dmarc@example.test"}
	got, err := mailChecker(res).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.DMARC == nil || !got.DMARC.Valid || got.DMARC.Policy != "reject" {
		t.Fatalf("tab before the tag separator should parse as a valid record: %+v", got.DMARC)
	}
	if f := findCode(got.Findings, "mailsec.dmarc_missing"); f != nil {
		t.Fatalf("record with tab separator must not be reported missing: %+v", f)
	}
}

func TestMailsecDMARCNonExistentSubdomainPolicy(t *testing.T) {
	t.Run("np applies to a non-existent subdomain", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; sp=quarantine; np=none; rua=mailto:dmarc@example.test"}
		// ghost.example.test does not resolve (LookupIP -> not found).

		got, err := mailChecker(res).Check(context.Background(), "ghost.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.DMARC == nil || !got.DMARC.Inherited {
			t.Fatalf("DMARC should be inherited: %+v", got.DMARC)
		}
		if got.DMARC.NonExistentSubdomainPolicy != "none" || got.DMARC.SubdomainPolicy != "quarantine" {
			t.Fatalf("unexpected parsed tags: %+v", got.DMARC)
		}
		if got.DMARC.EffectivePolicy != "none" {
			t.Errorf("EffectivePolicy = %q, want none from np=", got.DMARC.EffectivePolicy)
		}
		f := requireFinding(t, got.Findings, "mailsec.dmarc_none", finding.High)
		if !strings.Contains(f.Title, "np=none") {
			t.Errorf("title = %q, want np=none mentioned", f.Title)
		}
	})

	t.Run("existing subdomain uses sp instead of np", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; sp=quarantine; np=none; rua=mailto:dmarc@example.test"}
		res.ip["www.example.test"] = []net.IP{net.ParseIP("192.0.2.10")}

		got, err := mailChecker(res).Check(context.Background(), "www.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.DMARC.EffectivePolicy != "quarantine" {
			t.Errorf("EffectivePolicy = %q, want quarantine from sp=", got.DMARC.EffectivePolicy)
		}
		if f := findCode(got.Findings, "mailsec.dmarc_none"); f != nil {
			t.Errorf("quarantine must not produce dmarc_none: %+v", f)
		}
	})

	t.Run("np=reject protects non-existent subdomains", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=none; sp=none; np=reject; rua=mailto:dmarc@example.test"}

		ghost, err := mailChecker(res).Check(context.Background(), "ghost.example.test")
		if err != nil {
			t.Fatalf("Check ghost: %v", err)
		}
		if ghost.DMARC.EffectivePolicy != "reject" {
			t.Errorf("ghost EffectivePolicy = %q, want reject from np=", ghost.DMARC.EffectivePolicy)
		}
		if f := findCode(ghost.Findings, "mailsec.dmarc_none"); f != nil {
			t.Errorf("np=reject must not produce dmarc_none: %+v", f)
		}

		res.ip["www.example.test"] = []net.IP{net.ParseIP("192.0.2.10")}
		www, err := mailChecker(res).Check(context.Background(), "www.example.test")
		if err != nil {
			t.Fatalf("Check www: %v", err)
		}
		if www.DMARC.EffectivePolicy != "none" {
			t.Errorf("www EffectivePolicy = %q, want none from sp=", www.DMARC.EffectivePolicy)
		}
		f := requireFinding(t, www.Findings, "mailsec.dmarc_none", finding.High)
		if !strings.Contains(f.Title, "sp=none") {
			t.Errorf("title = %q, want sp=none mentioned", f.Title)
		}
	})
}

func TestMailsecDMARCTreeWalk(t *testing.T) {
	dmarcCodes := func(t *testing.T, res *mockResolver, domain string) (*mailsec.Result, map[string]finding.Severity) {
		t.Helper()
		got, err := mailChecker(res).Check(context.Background(), domain)
		if err != nil {
			t.Fatalf("Check %s: %v", domain, err)
		}
		return got, codesWithSeverity(filterCodes(got.Findings, "mailsec.dmarc_"))
	}

	t.Run("intermediate parent record is found", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.sub.example.test"] = []string{"v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.test"}

		got, codes := dmarcCodes(t, res, "a.sub.example.test")
		if got.DMARC == nil || !got.DMARC.Inherited || got.DMARC.SourceDomain != "sub.example.test" {
			t.Fatalf("DMARC should come from sub.example.test: %+v", got.DMARC)
		}
		if got.DMARC.EffectivePolicy != "quarantine" {
			t.Errorf("EffectivePolicy = %q, want quarantine from sp=", got.DMARC.EffectivePolicy)
		}
		if len(codes) != 0 {
			t.Errorf("unexpected dmarc findings: %v", codes)
		}
	})

	t.Run("highest record wins", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.sub.example.test"] = []string{"v=DMARC1; p=none; rua=mailto:a@example.test"}
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.test"}

		got, codes := dmarcCodes(t, res, "a.sub.example.test")
		if got.DMARC == nil || got.DMARC.SourceDomain != "example.test" {
			t.Fatalf("the highest record (example.test) should win: %+v", got.DMARC)
		}
		if got.DMARC.EffectivePolicy != "quarantine" {
			t.Errorf("EffectivePolicy = %q, want quarantine", got.DMARC.EffectivePolicy)
		}
		if len(codes) != 0 {
			t.Errorf("unexpected dmarc findings: %v", codes)
		}
	})

	t.Run("exact subdomain record overrides the walk", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=none; rua=mailto:dmarc@example.test"}
		res.txt["_dmarc.a.sub.example.test"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"}

		got, codes := dmarcCodes(t, res, "a.sub.example.test")
		if got.DMARC == nil || got.DMARC.Inherited || got.DMARC.SourceDomain != "a.sub.example.test" {
			t.Fatalf("exact record should be used: %+v", got.DMARC)
		}
		if got.DMARC.EffectivePolicy != "reject" {
			t.Errorf("EffectivePolicy = %q, want reject", got.DMARC.EffectivePolicy)
		}
		if len(codes) != 0 {
			t.Errorf("unexpected dmarc findings: %v", codes)
		}
	})
}

func TestParseDMARC(t *testing.T) {
	record := "v=DMARC1; p=quarantine; sp=reject; pct=25; rua=mailto:a@example.test, mailto:b@example.test; adkim=s; aspf=r"
	d := mailsec.ParseDMARC(record)
	if !d.Valid {
		t.Fatalf("expected valid record, issues: %v", d.Issues)
	}
	if d.Policy != "quarantine" || d.SubdomainPolicy != "reject" || d.Pct != 25 || d.ADKIM != "s" || d.ASPF != "r" {
		t.Fatalf("unexpected parse: %+v", d)
	}
	if np := mailsec.ParseDMARC("v=DMARC1; p=reject; np=quarantine"); !np.Valid || np.NonExistentSubdomainPolicy != "quarantine" {
		t.Fatalf("np= did not parse: %+v", np)
	}
	if bad := mailsec.ParseDMARC("v=DMARC1; p=reject; np=bogus"); bad.Valid {
		t.Fatal("invalid np= must be rejected")
	}
	if len(d.RUA) != 2 {
		t.Errorf("RUA = %v, want 2 entries", d.RUA)
	}

	t.Run("pct out of range", func(t *testing.T) {
		if d := mailsec.ParseDMARC("v=DMARC1; p=reject; pct=150"); d.Valid {
			t.Fatal("pct=150 must be invalid")
		}
	})

	t.Run("case-insensitive tag names", func(t *testing.T) {
		d := mailsec.ParseDMARC("V=DMARC1; P=Reject; RUA=mailto:x@example.test")
		if !d.Valid || d.Policy != "reject" {
			t.Fatalf("unexpected parse: %+v", d)
		}
	})

	t.Run("duplicate tag", func(t *testing.T) {
		if d := mailsec.ParseDMARC("v=DMARC1; p=reject; p=none"); d.Valid {
			t.Fatal("duplicate p= must be invalid")
		}
	})
}

func TestMailsecSubdomainInheritance(t *testing.T) {
	t.Run("records fall back to organizational domain", func(t *testing.T) {
		res := newMockResolver()
		res.txt["example.test"] = []string{"v=spf1 -all"}
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@example.test"}
		res.txt["google._domainkey.example.test"] = []string{dkimRSA2048(t)}

		got, err := mailChecker(res).Check(context.Background(), "www.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.SPF == nil || got.SPF.Record != "v=spf1 -all" || got.SPF.SourceDomain != "example.test" {
			t.Errorf("SPF should come from the base domain: %+v", got.SPF)
		}
		if got.DMARC == nil || !got.DMARC.Inherited || got.DMARC.SourceDomain != "example.test" {
			t.Errorf("DMARC should be inherited: %+v", got.DMARC)
		}
		if got.DMARC.EffectivePolicy != "none" || got.DMARC.Policy != "reject" || got.DMARC.SubdomainPolicy != "none" {
			t.Errorf("effective policy should be sp=none: %+v", got.DMARC)
		}
		requireFinding(t, got.Findings, "mailsec.dmarc_none", finding.High)
		if len(got.DKIM.Selectors) != 1 || got.DKIM.Selectors[0].Selector != "google" || got.DKIM.SourceDomain != "example.test" {
			t.Errorf("DKIM should fall back to the base domain: %+v", got.DKIM)
		}
		if f := findCode(got.Findings, "mailsec.spf_missing"); f != nil {
			t.Errorf("inherited SPF must not be reported missing: %+v", f)
		}
	})

	t.Run("sp=reject protects subdomains", func(t *testing.T) {
		res := newMockResolver()
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=none; sp=reject; rua=mailto:dmarc@example.test"}
		got, err := mailChecker(res).Check(context.Background(), "www.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.DMARC == nil || got.DMARC.EffectivePolicy != "reject" {
			t.Fatalf("EffectivePolicy = %+v, want reject", got.DMARC)
		}
		if f := findCode(got.Findings, "mailsec.dmarc_none"); f != nil {
			t.Errorf("sp=reject must not produce dmarc_none: %+v", f)
		}
	})

	t.Run("subdomain own records win", func(t *testing.T) {
		res := newMockResolver()
		res.txt["example.test"] = []string{"v=spf1 -all"}
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"}
		res.txt["www.example.test"] = []string{"v=spf1 +all"}
		res.txt["_dmarc.www.example.test"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"}
		res.txt["google._domainkey.www.example.test"] = []string{dkimRSA1024(t)}

		got, err := mailChecker(res).Check(context.Background(), "www.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.SPF.SourceDomain != "www.example.test" || got.SPF.AllQualifier != "+" {
			t.Errorf("own SPF should win: %+v", got.SPF)
		}
		requireFinding(t, got.Findings, "mailsec.spf_allow_all", finding.Critical)
		if got.DMARC.Inherited || got.DMARC.SourceDomain != "www.example.test" {
			t.Errorf("own DMARC should win: %+v", got.DMARC)
		}
		if got.DKIM.SourceDomain != "www.example.test" || got.DKIM.Selectors[0].KeyBits != 1024 {
			t.Errorf("own DKIM should win: %+v", got.DKIM)
		}
		requireFinding(t, got.Findings, "mailsec.dkim_weak_key", finding.Low)
	})
}

func TestMailsecDKIM(t *testing.T) {
	cases := []struct {
		name    string
		records []string
		want    map[string]finding.Severity
		wantSel func(t *testing.T, sel mailsec.DKIMSelector)
	}{
		{
			name:    "valid rsa 2048",
			records: []string{dkimRSA2048(t)},
			want:    map[string]finding.Severity{},
			wantSel: func(t *testing.T, sel mailsec.DKIMSelector) {
				if !sel.Valid || sel.KeyType != "rsa" || sel.KeyBits != 2048 {
					t.Errorf("unexpected selector: %+v", sel)
				}
			},
		},
		{
			name:    "rsa 1024 is weak",
			records: []string{dkimRSA1024(t)},
			want:    map[string]finding.Severity{"mailsec.dkim_weak_key": finding.Low},
			wantSel: func(t *testing.T, sel mailsec.DKIMSelector) {
				if !sel.Valid || sel.KeyBits != 1024 {
					t.Errorf("unexpected selector: %+v", sel)
				}
			},
		},
		{
			name:    "valid ed25519",
			records: []string{dkimEd25519(t)},
			want:    map[string]finding.Severity{},
			wantSel: func(t *testing.T, sel mailsec.DKIMSelector) {
				if !sel.Valid || sel.KeyType != "ed25519" || sel.KeyBits != 256 {
					t.Errorf("unexpected selector: %+v", sel)
				}
			},
		},
		{
			name:    "revoked key",
			records: []string{"v=DKIM1; p="},
			want:    map[string]finding.Severity{"mailsec.dkim_revoked": finding.Info, "mailsec.dkim_no_valid_key": finding.Low},
			wantSel: func(t *testing.T, sel mailsec.DKIMSelector) {
				if !sel.Revoked || sel.Valid {
					t.Errorf("unexpected selector: %+v", sel)
				}
			},
		},
		{
			name:    "malformed base64",
			records: []string{"v=DKIM1; k=rsa; p=!!!not-base64!!!"},
			want:    map[string]finding.Severity{"mailsec.dkim_invalid": finding.Medium},
			wantSel: func(t *testing.T, sel mailsec.DKIMSelector) {
				if sel.Valid || sel.Error == "" {
					t.Errorf("unexpected selector: %+v", sel)
				}
			},
		},
		{
			name:    "missing p tag",
			records: []string{"v=DKIM1; k=rsa"},
			want:    map[string]finding.Severity{"mailsec.dkim_invalid": finding.Medium},
		},
		{
			name:    "unsupported key type",
			records: []string{"v=DKIM1; k=dsa; p=AAAA"},
			want:    map[string]finding.Severity{"mailsec.dkim_invalid": finding.Medium},
		},
		{
			name:    "no key for probed selectors",
			records: nil,
			want:    map[string]finding.Severity{"mailsec.dkim_missing": finding.Low},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := newCleanMailResolver(t)
			if tc.records == nil {
				delete(res.txt, "google._domainkey.example.test")
			} else {
				res.txt["google._domainkey.example.test"] = tc.records
			}
			got, err := mailChecker(res).Check(context.Background(), "example.test")
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			gotCodes := codesWithSeverity(filterCodes(got.Findings, "mailsec.dkim_"))
			if !maps.Equal(gotCodes, tc.want) {
				t.Errorf("DKIM findings = %v, want %v", gotCodes, tc.want)
			}
			if tc.wantSel != nil {
				if len(got.DKIM.Selectors) != 1 {
					t.Fatalf("expected exactly one selector, got %+v", got.DKIM.Selectors)
				}
				tc.wantSel(t, got.DKIM.Selectors[0])
			}
		})
	}
}

func TestMailsecDKIMWildcard(t *testing.T) {
	t.Run("wildcard null key is one info finding", func(t *testing.T) {
		res := newCleanMailResolver(t)
		delete(res.txt, "google._domainkey.example.test")
		res.txtWildcard["._domainkey.example.test"] = []string{"v=DKIM1; p="}

		got, err := mailChecker(res).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.DKIM.Wildcard == nil || !got.DKIM.Wildcard.Revoked {
			t.Fatalf("expected revoked wildcard record, got %+v", got.DKIM.Wildcard)
		}
		if len(got.DKIM.Selectors) != 0 {
			t.Errorf("wildcard echoes must not be listed as selectors: %+v", got.DKIM.Selectors)
		}
		gotCodes := codesWithSeverity(filterCodes(got.Findings, "mailsec.dkim_"))
		want := map[string]finding.Severity{"mailsec.dkim_wildcard_revoked": finding.Info}
		if !maps.Equal(gotCodes, want) {
			t.Errorf("DKIM findings = %v, want %v", gotCodes, want)
		}
	})

	t.Run("wildcard plus a real selector", func(t *testing.T) {
		res := newCleanMailResolver(t)
		res.txtWildcard["._domainkey.example.test"] = []string{"v=DKIM1; p="}

		got, err := mailChecker(res).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if len(got.DKIM.Selectors) != 1 || got.DKIM.Selectors[0].Selector != "google" || !got.DKIM.Selectors[0].Valid {
			t.Fatalf("real selector must survive wildcard filtering: %+v", got.DKIM.Selectors)
		}
		gotCodes := codesWithSeverity(filterCodes(got.Findings, "mailsec.dkim_"))
		want := map[string]finding.Severity{"mailsec.dkim_wildcard_revoked": finding.Info}
		if !maps.Equal(gotCodes, want) {
			t.Errorf("DKIM findings = %v, want %v", gotCodes, want)
		}
	})
}

func TestMailsecDKIMLookupFailures(t *testing.T) {
	t.Run("partial lookup failure is inconclusive", func(t *testing.T) {
		res := newCleanMailResolver(t)
		delete(res.txt, "google._domainkey.example.test")
		res.txtErr["google._domainkey.example.test"] = dnsTimeout("google._domainkey.example.test")

		got, err := mailChecker(res).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("partial lookup failure must not fail the check: %v", err)
		}
		if got.DKIM.LookupErrors != 1 {
			t.Errorf("LookupErrors = %d, want 1", got.DKIM.LookupErrors)
		}
		requireFinding(t, got.Findings, "mailsec.dkim_inconclusive", finding.Info)
		if f := findCode(got.Findings, "mailsec.dkim_missing"); f != nil {
			t.Errorf("must not claim DKIM is absent when lookups failed: %+v", f)
		}
	})

	t.Run("all selector lookups fail", func(t *testing.T) {
		res := newMockResolver()
		res.txt["example.test"] = []string{"v=spf1 -all"}
		res.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"}
		res.txtErr["google._domainkey.example.test"] = dnsTimeout("google._domainkey.example.test")
		res.txtErr["default._domainkey.example.test"] = dnsTimeout("default._domainkey.example.test")

		got, err := mailChecker(res).Check(context.Background(), "example.test")
		if err == nil {
			t.Fatal("expected an error when every selector lookup fails")
		}
		if got == nil || got.DKIM == nil || got.DKIM.LookupErrors != 2 {
			t.Fatalf("partial result should count lookup errors: %+v", got)
		}
		if !strings.Contains(err.Error(), "every DKIM selector lookup failed") {
			t.Errorf("error = %v", err)
		}
	})
}

func TestMailsecCustomSelectors(t *testing.T) {
	res := newCleanMailResolver(t)
	delete(res.txt, "google._domainkey.example.test")
	res.txt["customsel._domainkey.example.test"] = []string{dkimRSA2048(t)}

	c := &mailsec.Checker{Resolver: res, Selectors: []string{"customsel"}}
	got, err := c.Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.DKIM.SelectorsProbed != 1 || len(got.DKIM.Selectors) != 1 || got.DKIM.Selectors[0].Selector != "customsel" {
		t.Fatalf("custom selector was not probed: %+v", got.DKIM)
	}
}

func TestMailsecSelectorDedupe(t *testing.T) {
	res := newCleanMailResolver(t)
	res.txt["default._domainkey.example.test"] = []string{dkimRSA2048(t)}

	c := &mailsec.Checker{Resolver: res, Selectors: []string{"Google", " google ", "default", "default.", "", "   "}}
	got, err := c.Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.DKIM.SelectorsProbed != 2 {
		t.Errorf("SelectorsProbed = %d, want 2 after dedupe", got.DKIM.SelectorsProbed)
	}
	if len(got.DKIM.Selectors) != 2 {
		t.Errorf("found selectors = %+v, want google and default", got.DKIM.Selectors)
	}
}
