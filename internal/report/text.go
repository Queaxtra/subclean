package report

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/queaxtra/subclean/internal/audit"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/mailsec"
	"github.com/queaxtra/subclean/internal/rdap"
	"github.com/queaxtra/subclean/internal/zonexfr"
)

const (
	maxCellRunes  = 56
	maxTopFinding = 46
	maxDomainRuns = 40
)

// WriteText renders doc as monochrome terminal output: an optional summary
// table for multi-target runs, one check table per domain, and findings.
func WriteText(w io.Writer, doc Document) error {
	bw := bufio.NewWriter(w)
	version := doc.Version
	if version == "" {
		version = "dev"
	}
	if version != "dev" && !strings.HasPrefix(version, "v") {
		version = "v" + version
	}

	fmt.Fprintf(bw, "subclean %s", version)
	if doc.Summary.Targets > 0 {
		fmt.Fprintf(bw, " · %d target%s · %d vulnerable", doc.Summary.Targets, plural(doc.Summary.Targets), doc.Summary.Vulnerable)
		if doc.Summary.Errored > 0 {
			fmt.Fprintf(bw, " · %d with check errors", doc.Summary.Errored)
		}
		if doc.Summary.Canceled > 0 {
			fmt.Fprintf(bw, " · %d canceled", doc.Summary.Canceled)
		}
		fmt.Fprintf(bw, " · %s", formatDuration(time.Duration(doc.Summary.DurationMs)*time.Millisecond))
	}
	if !doc.GeneratedAt.IsZero() {
		fmt.Fprintf(bw, " · %s", doc.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	fmt.Fprintln(bw)

	if len(doc.Results) == 0 {
		fmt.Fprintln(bw, "no results")
		return bw.Flush()
	}

	if len(doc.Results) > 1 {
		fmt.Fprintln(bw)
		writeSummaryTable(bw, doc.Results)
	}

	for _, res := range doc.Results {
		fmt.Fprintln(bw)
		writeResultBlock(bw, res)
	}
	return bw.Flush()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

func resultHeadline(res audit.Result) string {
	domain := singleLine(res.Domain)
	if res.Canceled {
		return fmt.Sprintf("%s · CANCELED", domain)
	}
	headline := fmt.Sprintf("%s · %s (%d/100)", domain, res.Score, res.Points)
	switch {
	case res.Vulnerable:
		headline += " · VULNERABLE"
	case len(res.Errors) > 0:
		headline += " · INCOMPLETE"
	}
	return headline
}

func writeResultBlock(w *bufio.Writer, res audit.Result) {
	fmt.Fprintln(w, resultHeadline(res))

	rows := checkRows(res)
	if len(rows) > 0 {
		header := []string{"CHECK", "STATUS", "DETAIL"}
		cells := make([][]string, 0, len(rows))
		for _, r := range rows {
			cells = append(cells, []string{r.check, r.status, truncate(r.detail, maxCellRunes)})
		}
		writeTable(w, header, cells)
	}

	if res.Canceled {
		fmt.Fprintln(w, "  scan was canceled before all checks finished")
	}
	if len(res.Findings) > 0 {
		fmt.Fprintln(w, "  Findings:")
		for _, f := range res.Findings {
			fmt.Fprintf(w, "    %-8s  %s  %s\n", strings.ToUpper(f.Severity.String()), f.Code, singleLine(f.Title))
			if f.Detail != "" {
				fmt.Fprintf(w, "              %s\n", singleLine(f.Detail))
			}
		}
	} else if !res.Canceled {
		fmt.Fprintln(w, "  Findings: none")
	}

	if len(res.Errors) > 0 {
		fmt.Fprintln(w, "  Check errors:")
		keys := slices.Sorted(maps.Keys(res.Errors))
		for _, k := range keys {
			fmt.Fprintf(w, "    %-9s %s\n", k, singleLine(res.Errors[k]))
		}
	}
}

type tableRow struct {
	check  string
	status string
	detail string
}

func statusFor(findings []finding.Finding) string {
	switch {
	case finding.MaxSeverity(findings) >= finding.High:
		return "FAIL"
	case finding.MaxSeverity(findings) > finding.Info:
		return "WARN"
	default:
		return "PASS"
	}
}

func filterPrefix(findings []finding.Finding, prefix string) []finding.Finding {
	var out []finding.Finding
	for _, f := range findings {
		if strings.HasPrefix(f.Code, prefix) {
			out = append(out, f)
		}
	}
	return out
}

func checkRows(res audit.Result) []tableRow {
	var rows []tableRow

	// Passive subdomain discovery.
	if res.Discovery != nil || res.Errors["discover"] != "" {
		row := tableRow{check: "Discovery"}
		if msg := res.Errors["discover"]; msg != "" {
			row.status = "ERROR"
			row.detail = msg
		} else {
			row.status = "PASS"
			row.detail = fmt.Sprintf("%d subdomain%s via %s", len(res.Discovery.Subdomains), plural(len(res.Discovery.Subdomains)), res.Discovery.Source)
		}
		rows = append(rows, row)
	}

	// Subdomain takeover.
	if res.Takeover != nil || res.Errors[audit.CheckTakeover] != "" {
		rows = append(rows, takeoverRow(res))
	}

	// Email authentication: SPF, DMARC, DKIM.
	if res.Mail != nil || res.Errors[audit.CheckMailsec] != "" {
		if res.Mail == nil {
			rows = append(rows, tableRow{"Email auth", "ERROR", res.Errors[audit.CheckMailsec]})
		} else {
			rows = append(rows, spfRow(res.Mail), dmarcRow(res.Mail), dkimRow(res.Mail))
			if msg := res.Errors[audit.CheckMailsec]; msg != "" {
				rows = append(rows, tableRow{"Email auth", "ERROR", msg})
			}
		}
	}

	// AXFR zone transfer.
	if res.ZoneXFR != nil || res.Errors[audit.CheckZoneXFR] != "" {
		rows = append(rows, zoneXFRRow(res))
	}

	// Registration (RDAP / WHOIS).
	if res.RDAP != nil || res.Errors[audit.CheckRDAP] != "" {
		rows = append(rows, rdapRow("Registration", res.RDAP, res.Errors[audit.CheckRDAP]))
	}
	for _, dangling := range res.Dangling {
		d := dangling
		rows = append(rows, rdapRow("CNAME target", &d, ""))
	}
	if msg := res.Errors["rdap:dangling"]; msg != "" {
		rows = append(rows, tableRow{"CNAME target", "ERROR", msg})
	}
	return rows
}

func takeoverRow(res audit.Result) tableRow {
	row := tableRow{check: "Takeover"}
	t := res.Takeover
	if t == nil {
		row.status = "ERROR"
		row.detail = res.Errors[audit.CheckTakeover]
		return row
	}
	row.status = statusFor(t.Findings)
	if msg := res.Errors[audit.CheckTakeover]; msg != "" && row.status == "PASS" {
		row.status = "ERROR"
	}
	switch {
	case t.Target == "":
		row.detail = "no CNAME record"
	case len(t.Chain) > 1:
		row.detail = "CNAME → " + strings.Join(t.Chain, " → ")
	default:
		row.detail = "CNAME → " + t.Target
	}
	if t.Provider != "" {
		row.detail += " (" + t.Provider + ")"
	}
	if t.Dangling && t.Target != "" {
		row.detail += "; target does not resolve"
	}
	if t.ProbeStatus != 0 {
		row.detail += fmt.Sprintf("; HTTP %d", t.ProbeStatus)
		if t.FingerprintMatched {
			row.detail += " fingerprint matched"
		}
	}
	if msg := res.Errors[audit.CheckTakeover]; msg != "" && row.status == "ERROR" {
		row.detail = msg
	}
	return row
}

func spfRow(mail *mailsec.Result) tableRow {
	row := tableRow{check: "SPF"}
	row.status = statusFor(filterPrefix(mail.Findings, "mailsec.spf_"))
	if mail.SPF == nil {
		row.status = "ERROR"
		row.detail = "SPF lookup failed"
		return row
	}
	if mail.SPF.Record == "" {
		row.detail = "no SPF record"
		return row
	}
	row.detail = mail.SPF.Record
	if mail.SPF.Lookups > 0 {
		noun := "lookups"
		if mail.SPF.Lookups == 1 {
			noun = "lookup"
		}
		row.detail += fmt.Sprintf(" (%d DNS %s)", mail.SPF.Lookups, noun)
	}
	row.detail += sourceSuffix(mail.SPF.SourceDomain, mail.Domain)
	return row
}

// sourceSuffix notes when a record was read from another domain, typically the
// organizational domain of a subdomain.
func sourceSuffix(source, scanned string) string {
	if source == "" || scanned == "" || source == scanned {
		return ""
	}
	return " [from " + source + "]"
}

func dmarcRow(mail *mailsec.Result) tableRow {
	row := tableRow{check: "DMARC"}
	row.status = statusFor(filterPrefix(mail.Findings, "mailsec.dmarc_"))
	if mail.DMARC == nil {
		row.status = "ERROR"
		row.detail = "DMARC lookup failed"
		return row
	}
	if mail.DMARC.Record == "" {
		row.detail = "no DMARC record"
		return row
	}
	if !mail.DMARC.Valid {
		row.detail = "invalid: " + strings.Join(mail.DMARC.Issues, "; ")
		return row
	}
	parts := []string{"p=" + mail.DMARC.Policy}
	if mail.DMARC.SubdomainPolicy != "" {
		parts = append(parts, "sp="+mail.DMARC.SubdomainPolicy)
	}
	if mail.DMARC.NonExistentSubdomainPolicy != "" {
		parts = append(parts, "np="+mail.DMARC.NonExistentSubdomainPolicy)
	}
	if mail.DMARC.Pct != 100 {
		parts = append(parts, fmt.Sprintf("pct=%d", mail.DMARC.Pct))
	}
	if len(mail.DMARC.RUA) > 0 {
		parts = append(parts, fmt.Sprintf("rua=%d", len(mail.DMARC.RUA)))
	}
	row.detail = strings.Join(parts, " ") + sourceSuffix(mail.DMARC.SourceDomain, mail.Domain)
	return row
}

func dkimRow(mail *mailsec.Result) tableRow {
	row := tableRow{check: "DKIM"}
	row.status = statusFor(filterPrefix(mail.Findings, "mailsec.dkim_"))
	if mail.DKIM == nil {
		row.status = "ERROR"
		row.detail = "DKIM probe did not run"
		return row
	}
	suffix := sourceSuffix(mail.DKIM.SourceDomain, mail.Domain)
	if len(mail.DKIM.Selectors) == 0 {
		switch wc := mail.DKIM.Wildcard; {
		case wc != nil && wc.Revoked:
			row.detail = "wildcard null key (every selector revoked)" + suffix
			return row
		case wc != nil && wc.Valid:
			row.detail = fmt.Sprintf("wildcard key (* %s %d)", wc.KeyType, wc.KeyBits) + suffix
			return row
		case wc != nil:
			row.detail = "wildcard record is invalid" + suffix
			return row
		}
		if mail.DKIM.LookupErrors > 0 {
			row.detail = fmt.Sprintf("no key found; %d of %d lookups failed", mail.DKIM.LookupErrors, mail.DKIM.SelectorsProbed) + suffix
		} else {
			row.detail = fmt.Sprintf("no key in %d probed selectors", mail.DKIM.SelectorsProbed) + suffix
		}
		return row
	}
	var parts []string
	for _, sel := range mail.DKIM.Selectors {
		switch {
		case sel.Revoked:
			parts = append(parts, fmt.Sprintf("%s (revoked)", sel.Selector))
		case sel.Valid && sel.KeyBits > 0:
			parts = append(parts, fmt.Sprintf("%s (%s %d)", sel.Selector, sel.KeyType, sel.KeyBits))
		case sel.Valid:
			parts = append(parts, fmt.Sprintf("%s (%s)", sel.Selector, sel.KeyType))
		default:
			parts = append(parts, fmt.Sprintf("%s (invalid)", sel.Selector))
		}
	}
	row.detail = strings.Join(parts, ", ") + suffix
	return row
}

func zoneXFRRow(res audit.Result) tableRow {
	row := tableRow{check: "Zone transfer"}
	z := res.ZoneXFR
	if z == nil {
		row.status = "ERROR"
		row.detail = res.Errors[audit.CheckZoneXFR]
		return row
	}
	if z.Vulnerable {
		row.status = "FAIL"
		var open []string
		for _, nr := range z.Nameservers {
			if nr.AXFRAllowed {
				open = append(open, fmt.Sprintf("%s (%d records)", nr.Host, nr.Records))
			}
		}
		row.detail = "OPEN AXFR: " + strings.Join(open, ", ") + zoneSuffix(z)
		return row
	}
	if len(z.Nameservers) == 0 {
		row.status = "FAIL"
		row.detail = "no authoritative nameservers"
		if msg := res.Errors[audit.CheckZoneXFR]; msg != "" {
			row.status = "ERROR"
			row.detail = msg
		}
		return row
	}
	if msg := res.Errors[audit.CheckZoneXFR]; msg != "" {
		row.status = "ERROR"
		row.detail = msg
		return row
	}
	reachable, unreachable := 0, 0
	for _, nr := range z.Nameservers {
		if nr.Reachable {
			reachable++
		} else {
			unreachable++
		}
	}
	row.status = "PASS"
	if unreachable > 0 {
		row.status = "WARN"
	}
	row.detail = fmt.Sprintf("%d/%d nameserver(s) answered, no open transfer", reachable, len(z.Nameservers))
	if unreachable > 0 {
		row.detail = fmt.Sprintf("%d/%d nameserver(s) answered, %d unreachable", reachable, len(z.Nameservers), unreachable)
	}
	row.detail += zoneSuffix(z)
	return row
}

// zoneSuffix notes when a subdomain's AXFR probe used its parent zone's
// nameservers.
func zoneSuffix(z *zonexfr.Result) string {
	if z.ZoneDomain != "" && z.ZoneDomain != z.Domain {
		return " [zone " + z.ZoneDomain + "]"
	}
	return ""
}

func rdapRow(check string, reg *rdap.Registration, errMsg string) tableRow {
	row := tableRow{check: check}
	if reg == nil {
		row.status = "ERROR"
		row.detail = errMsg
		if row.detail == "" {
			row.detail = "registration lookup failed"
		}
		return row
	}
	row.status = statusFor(reg.Findings)
	if errMsg != "" && row.status == "PASS" {
		row.status = "ERROR"
	}
	row.detail = registrationDetail(reg)
	return row
}

func registrationDetail(reg *rdap.Registration) string {
	if !reg.Found {
		return "not registered"
	}
	var parts []string
	if reg.Expires != nil {
		when := fmt.Sprintf("expires %s", reg.Expires.UTC().Format("2006-01-02"))
		if reg.DaysLeft != nil {
			days := *reg.DaysLeft
			switch {
			case days < 0:
				when += fmt.Sprintf(" (%d %s ago)", -days, pluralDays(-days))
			case days == 0:
				when += " (today)"
			default:
				when += fmt.Sprintf(" (%d %s left)", days, pluralDays(days))
			}
		}
		parts = append(parts, when)
	}
	if reg.Registrar != "" {
		parts = append(parts, reg.Registrar)
	}
	if len(parts) == 0 {
		parts = append(parts, "registered")
	}
	if reg.Source != "" {
		parts[len(parts)-1] += " via " + strings.ToUpper(reg.Source)
	}
	return strings.Join(parts, ", ")
}

func pluralDays(n int) string {
	if n == 1 {
		return "day"
	}
	return "days"
}

func writeSummaryTable(w *bufio.Writer, results []audit.Result) {
	header := []string{"DOMAIN", "SCORE", "PTS", "CR", "HI", "ME", "LO", "TOP FINDING"}
	rows := make([][]string, 0, len(results))
	for _, res := range results {
		counts := [finding.Critical + 1]int{}
		for _, f := range res.Findings {
			counts[f.Severity]++
		}
		score := res.Score
		pts := strconv.Itoa(res.Points)
		if res.Canceled {
			score = "CANCELED"
			pts = "-"
		}
		top := "-"
		if len(res.Findings) > 0 {
			top = res.Findings[0].Code + ": " + res.Findings[0].Title
		} else if len(res.Errors) > 0 {
			top = "check error"
		}
		rows = append(rows, []string{
			truncate(res.Domain, maxDomainRuns),
			score,
			pts,
			strconv.Itoa(counts[finding.Critical]),
			strconv.Itoa(counts[finding.High]),
			strconv.Itoa(counts[finding.Medium]),
			strconv.Itoa(counts[finding.Low]),
			truncate(top, maxTopFinding),
		})
	}
	writeTable(w, header, rows)
}

func writeTable(w *bufio.Writer, header []string, rows [][]string) {
	cols := len(header)
	widths := make([]int, cols)
	for i, h := range header {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i := 0; i < cols && i < len(row); i++ {
			if n := utf8.RuneCountInString(row[i]); n > widths[i] {
				widths[i] = n
			}
		}
	}

	border := func(left, mid, right string) {
		var b strings.Builder
		b.WriteString(left)
		for i, width := range widths {
			if i > 0 {
				b.WriteString(mid)
			}
			b.WriteString(strings.Repeat("─", width+2))
		}
		b.WriteString(right)
		fmt.Fprintln(w, b.String())
	}

	writeRow := func(cells []string) {
		var b strings.Builder
		b.WriteString("│")
		for i := 0; i < cols; i++ {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			b.WriteString(" ")
			b.WriteString(cell)
			b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell)))
			b.WriteString(" │")
		}
		fmt.Fprintln(w, b.String())
	}

	border("┌", "┬", "┐")
	writeRow(header)
	border("├", "┼", "┤")
	for _, row := range rows {
		writeRow(row)
	}
	border("└", "┴", "┘")
}

// singleLine collapses whitespace and drops control characters (C0/C1, DEL)
// so multi-line details never break layout and data from DNS, WHOIS or HTTP
// cannot inject terminal escape sequences into the monochrome output.
func singleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		case unicode.IsControl(r):
			// Drop ESC, BEL, CSI/OSC introducers and other control runes.
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// truncate shortens s to at most maxRunes runes, appending an ellipsis when
// characters were dropped.
func truncate(s string, maxRunes int) string {
	s = singleLine(s)
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}
