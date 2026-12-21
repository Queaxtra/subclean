// Package zonexfr audits authoritative nameservers for open AXFR zone
// transfers by speaking the DNS wire protocol over TCP directly.
package zonexfr

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/queaxtra/subclean/internal/domainname"
	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/resolver"
)

const (
	defaultTimeout     = 5 * time.Second
	maxTransferRecords = 20000
	maxSampleNS        = 5
)

// Checker probes the authoritative nameservers of a domain for AXFR leaks.
type Checker struct {
	Resolver resolver.Resolver
	Port     int                                                               // default 53
	Timeout  time.Duration                                                     // per nameserver, default 5s
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error) // default net.Dialer
	Logger   *slog.Logger
}

// NSResult is the AXFR probe outcome for one authoritative nameserver.
type NSResult struct {
	Host        string   `json:"host"`
	Address     string   `json:"address,omitempty"`
	Reachable   bool     `json:"reachable"`
	RCode       string   `json:"rcode,omitempty"`
	Records     int      `json:"records,omitempty"`
	Complete    bool     `json:"complete,omitempty"`
	AXFRAllowed bool     `json:"axfr_allowed"`
	Serial      uint32   `json:"serial,omitempty"`
	NameServers []string `json:"leaked_nameservers,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Result is the zone-transfer assessment for one domain.
type Result struct {
	Domain string `json:"domain"`
	// ZoneDomain is the domain whose nameservers were probed. It differs from
	// Domain when a subdomain without its own NS records falls back to its
	// organizational domain's zone.
	ZoneDomain  string            `json:"zone_domain,omitempty"`
	Nameservers []NSResult        `json:"nameservers,omitempty"`
	Vulnerable  bool              `json:"vulnerable"`
	Findings    []finding.Finding `json:"findings,omitempty"`
}

func (c *Checker) log() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (c *Checker) port() int {
	if c.Port <= 0 {
		return 53
	}
	return c.Port
}

func (c *Checker) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultTimeout
	}
	return c.Timeout
}

func (c *Checker) dial() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial
	}
	d := &net.Dialer{}
	return d.DialContext
}

// Check resolves the domain's nameservers and attempts an AXFR against each.
// A non-nil error means the check could not be determined (NS lookup failed or
// no nameserver answered at all).
func (c *Checker) Check(ctx context.Context, domain string) (*Result, error) {
	if c.Resolver == nil {
		return nil, fmt.Errorf("zonexfr: resolver is required")
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	res := &Result{Domain: domain}

	nsList, err := c.Resolver.LookupNS(ctx, domain)
	if err != nil && !resolver.IsNotFound(err) {
		return res, fmt.Errorf("zonexfr: lookup NS for %s: %w", domain, err)
	}
	if len(nsList) == 0 {
		// Subdomains are rarely delegated on their own; their zone is the
		// organizational domain's, so probe that zone instead of reporting
		// a missing NS delegation as a finding.
		base := domainname.BaseDomain(domain)
		if base != "" && base != domain {
			baseNS, baseErr := c.Resolver.LookupNS(ctx, base)
			if baseErr != nil && !resolver.IsNotFound(baseErr) {
				return res, fmt.Errorf("zonexfr: lookup NS for %s: %w", base, baseErr)
			}
			if len(baseNS) > 0 {
				nsList = baseNS
				res.ZoneDomain = base
			}
		}
	}
	if len(nsList) == 0 {
		res.Findings = append(res.Findings, noNSFinding(domain))
		return res, nil
	}

	for _, ns := range nsList {
		if ctx.Err() != nil {
			break
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns.Host)), ".")
		ips, ipErr := c.Resolver.LookupIP(ctx, host)
		if ipErr != nil || len(ips) == 0 {
			nr := NSResult{Host: host}
			if ipErr != nil {
				nr.Error = fmt.Sprintf("resolve nameserver: %v", ipErr)
			} else {
				nr.Error = "nameserver has no addresses"
			}
			res.Nameservers = append(res.Nameservers, nr)
			continue
		}
		var nr NSResult
		for _, ip := range ips {
			nr = c.transfer(ctx, domain, host, ip)
			if nr.Reachable || ctx.Err() != nil {
				break
			}
		}
		res.Nameservers = append(res.Nameservers, nr)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	reachable := 0
	unreachable := 0
	for _, nr := range res.Nameservers {
		if nr.Reachable {
			reachable++
		} else {
			unreachable++
		}
		if !nr.AXFRAllowed {
			continue
		}
		res.Vulnerable = true
		res.Findings = append(res.Findings, finding.Finding{
			Code:     "zonexfr.open",
			Severity: finding.Critical,
			Title:    fmt.Sprintf("Open AXFR zone transfer on %s (%s)", nr.Host, nr.Address),
			Detail:   transferDetail(nr),
		})
	}
	switch {
	case res.Vulnerable:
		// Leak confirmed; unreachable peers do not change that.
	case reachable == 0:
		return res, fmt.Errorf("zonexfr: no nameserver answered (%d tried)", len(res.Nameservers))
	case unreachable > 0:
		res.Findings = append(res.Findings, finding.Finding{
			Code:     "zonexfr.partial",
			Severity: finding.Info,
			Title:    fmt.Sprintf("Zone transfer check incomplete: %d of %d nameservers unreachable", unreachable, len(res.Nameservers)),
			Detail:   unreachableDetail(res.Nameservers),
		})
	}
	c.log().Debug("zone transfer probe finished", "domain", domain, "nameservers", len(res.Nameservers), "vulnerable", res.Vulnerable)
	return res, nil
}

func noNSFinding(domain string) finding.Finding {
	return finding.Finding{
		Code:     "zonexfr.no_ns",
		Severity: finding.High,
		Title:    fmt.Sprintf("No authoritative nameservers found for %s", domain),
		Detail:   "The domain has no NS records, so it is not delegated and mail or web services cannot be verified.",
	}
}

func transferDetail(nr NSResult) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("%d record(s) leaked", nr.Records))
	if nr.Serial != 0 {
		parts = append(parts, fmt.Sprintf("SOA serial %d", nr.Serial))
	}
	if len(nr.NameServers) > 0 {
		parts = append(parts, "NS: "+strings.Join(nr.NameServers, ", "))
	}
	if !nr.Complete {
		parts = append(parts, "transfer ended before the closing SOA")
	}
	return strings.Join(parts, "; ")
}

func unreachableDetail(nameservers []NSResult) string {
	var parts []string
	for _, nr := range nameservers {
		if nr.Reachable {
			continue
		}
		reason := nr.Error
		if reason == "" {
			reason = "no response"
		}
		parts = append(parts, fmt.Sprintf("%s: %s", nr.Host, reason))
	}
	return strings.Join(parts, "; ")
}

// transfer performs one AXFR exchange against addr and records what leaked.
func (c *Checker) transfer(ctx context.Context, domain, host string, ip net.IP) NSResult {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(c.port()))
	res := NSResult{Host: host, Address: addr}

	tctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	conn, err := c.dial()(tctx, "tcp", addr)
	if err != nil {
		res.Error = fmt.Sprintf("connect: %v", err)
		return res
	}
	defer conn.Close()
	stopClose := context.AfterFunc(tctx, func() { _ = conn.Close() })
	defer stopClose()
	if deadline, ok := tctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	id := randomID()
	query, err := buildAXFRQuery(id, domain)
	if err != nil {
		res.Error = fmt.Sprintf("build query: %v", err)
		return res
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		res.Error = fmt.Sprintf("send query: %v", err)
		return res
	}

	reader := bufio.NewReaderSize(conn, 4096)
	total := 0
	soaCount := 0
	haveSerial := false
	leaked := false // at least one NOERROR message carried zone records

	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(reader, lenBuf[:]); err != nil {
			if !errors.Is(err, io.EOF) {
				res.Error = fmt.Sprintf("read message length: %v", err)
			}
			break
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 {
			res.Error = fmt.Sprintf("invalid DNS message length %d", msgLen)
			break
		}
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(reader, msg); err != nil {
			res.Error = fmt.Sprintf("read message body: %v", err)
			break
		}
		resp, err := parseResponse(msg)
		if err != nil {
			res.Error = fmt.Sprintf("malformed response: %v", err)
			break
		}
		if resp.ID != id {
			res.Error = fmt.Sprintf("transaction ID mismatch (got %d, want %d)", resp.ID, id)
			break
		}
		res.Reachable = true

		if resp.RCode != 0 {
			res.RCode = rcodeName(resp.RCode)
			if total == 0 {
				// A clean refusal (REFUSED, NOTAUTH, …) is a healthy result.
				return res
			}
			res.Error = fmt.Sprintf("server returned %s mid-transfer", res.RCode)
			break
		}
		res.RCode = "NOERROR"
		if len(resp.Records) > 0 {
			leaked = true
		}

		for _, rec := range resp.Records {
			total++
			switch rec.Type {
			case typeSOA:
				soaCount++
				if rec.SOA != nil && !haveSerial {
					res.Serial = rec.SOA.Serial
					haveSerial = true
				}
			case typeNS:
				if rec.NS != "" && len(res.NameServers) < maxSampleNS && !slices.Contains(res.NameServers, rec.NS) {
					res.NameServers = append(res.NameServers, rec.NS)
				}
			}
			if total >= maxTransferRecords {
				break
			}
		}
		res.Records = total

		if soaCount >= 2 {
			res.Complete = true
			break
		}
		if total >= maxTransferRecords {
			res.Error = fmt.Sprintf("aborted after %d records", maxTransferRecords)
			break
		}
	}

	// Any NOERROR answer with records (even a single opening SOA) is zone
	// data leaking, and a later error mid-transfer does not undo the leak.
	// Refusals use REFUSED/NOTAUTH and never contribute records.
	res.AXFRAllowed = leaked
	c.log().Debug("AXFR probe", "nameserver", host, "address", addr, "rcode", res.RCode, "records", res.Records, "complete", res.Complete, "allowed", res.AXFRAllowed, "error", res.Error)
	return res
}

func randomID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}
