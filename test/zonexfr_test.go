package test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/queaxtra/subclean/internal/finding"
	"github.com/queaxtra/subclean/internal/zonexfr"
)

// ---- DNS wire helpers for the mock AXFR server ----

func wireName(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	var out []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
	}
	return append(out, 0)
}

func wireRR(name string, typ uint16, ttl uint32, rdata []byte) []byte {
	out := wireName(name)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, 1) // IN
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

func wireSOA(name string, serial uint32) []byte {
	rdata := append(wireName("ns1."+name), wireName("hostmaster."+name)...)
	rdata = binary.BigEndian.AppendUint32(rdata, serial)
	rdata = binary.BigEndian.AppendUint32(rdata, 3600)
	rdata = binary.BigEndian.AppendUint32(rdata, 600)
	rdata = binary.BigEndian.AppendUint32(rdata, 604800)
	rdata = binary.BigEndian.AppendUint32(rdata, 300)
	return wireRR(name, 6, 3600, rdata)
}

func wireNS(name, target string) []byte {
	return wireRR(name, 2, 3600, wireName(target))
}

func wireA(name string, ip [4]byte) []byte {
	return wireRR(name, 1, 3600, ip[:])
}

func wireResponse(id uint16, rcode int, question string, answers ...[]byte) []byte {
	flags := uint16(0x8000) | 0x0400 | uint16(rcode) // QR + AA + RCODE
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], flags)
	binary.BigEndian.PutUint16(msg[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(answers)))
	msg = append(msg, wireName(question)...)
	msg = binary.BigEndian.AppendUint16(msg, 252) // AXFR
	msg = binary.BigEndian.AppendUint16(msg, 1)   // IN
	for _, answer := range answers {
		msg = append(msg, answer...)
	}
	return msg
}

func decodeQName(msg []byte) string {
	var labels []string
	off := 0
	for off < len(msg) {
		length := int(msg[off])
		off++
		if length == 0 {
			break
		}
		if off+length > len(msg) {
			break
		}
		labels = append(labels, string(msg[off:off+length]))
		off += length
	}
	return strings.Join(labels, ".")
}

// startAXFRServer runs a minimal TCP DNS server. respond receives the queried
// domain and returns unframed response messages; the server patches the
// transaction ID to match the query.
func startAXFRServer(t *testing.T, respond func(domain string) [][]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				if len(query) < 12 {
					return
				}
				id := binary.BigEndian.Uint16(query[0:2])
				domain := decodeQName(query[12:])
				for _, resp := range respond(domain) {
					out := append([]byte(nil), resp...)
					if len(out) >= 2 {
						binary.BigEndian.PutUint16(out[0:2], id)
					}
					frame := make([]byte, 2+len(out))
					binary.BigEndian.PutUint16(frame[0:2], uint16(len(out)))
					copy(frame[2:], out)
					if _, err := c.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return port
}

func zoneResolver() *mockResolver {
	res := newMockResolver()
	res.ns["example.test"] = []*net.NS{{Host: "ns1.example.test."}}
	res.ip["ns1.example.test"] = []net.IP{net.ParseIP("127.0.0.1")}
	return res
}

// openTransferResponses is the canonical SOA, NS, A, closing SOA sequence.
func openTransferResponses(serial uint32) [][]byte {
	msg1 := wireResponse(0, 0, "example.test",
		wireSOA("example.test", serial),
		wireNS("example.test", "ns1.example.test"),
		wireA("example.test", [4]byte{192, 0, 2, 1}),
	)
	msg2 := wireResponse(0, 0, "example.test", wireSOA("example.test", serial))
	return [][]byte{msg1, msg2}
}

// ---- tests ----

func TestZoneXFROpenTransfer(t *testing.T) {
	serial := uint32(2026122101)
	addr := startAXFRServer(t, func(domain string) [][]byte {
		if domain != "example.test" {
			return nil
		}
		return openTransferResponses(serial)
	})

	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !got.Vulnerable || len(got.Nameservers) != 1 {
		t.Fatalf("unexpected result: %+v", got)
	}
	nr := got.Nameservers[0]
	if nr.Host != "ns1.example.test" || !nr.Reachable || nr.RCode != "NOERROR" || nr.Records != 4 || !nr.Complete || !nr.AXFRAllowed {
		t.Errorf("unexpected nameserver result: %+v", nr)
	}
	if nr.Serial != serial {
		t.Errorf("Serial = %d, want %d", nr.Serial, serial)
	}
	if len(nr.NameServers) != 1 || nr.NameServers[0] != "ns1.example.test" {
		t.Errorf("leaked nameservers = %v", nr.NameServers)
	}
	f := requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
	if !strings.Contains(f.Detail, "4 record(s) leaked") || !strings.Contains(f.Detail, "SOA serial 2026122101") {
		t.Errorf("detail = %q", f.Detail)
	}
}

func TestZoneXFRCompleteInSingleMessage(t *testing.T) {
	addr := startAXFRServer(t, func(string) [][]byte {
		return [][]byte{wireResponse(0, 0, "example.test",
			wireSOA("example.test", 7),
			wireNS("example.test", "ns1.example.test"),
			wireSOA("example.test", 7),
		)}
	})
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !got.Vulnerable || !got.Nameservers[0].Complete || got.Nameservers[0].Records != 3 {
		t.Fatalf("unexpected result: %+v", got.Nameservers[0])
	}
	requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
}

func TestZoneXFRTruncatedTransferStillLeaks(t *testing.T) {
	addr := startAXFRServer(t, func(string) [][]byte {
		return [][]byte{wireResponse(0, 0, "example.test",
			wireSOA("example.test", 42),
			wireNS("example.test", "ns1.example.test"),
			wireA("example.test", [4]byte{192, 0, 2, 2}),
		)}
	})
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	nr := got.Nameservers[0]
	if !got.Vulnerable || !nr.AXFRAllowed || nr.Complete || nr.Records != 3 {
		t.Fatalf("unexpected result: %+v", nr)
	}
	f := requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
	if !strings.Contains(f.Detail, "before the closing SOA") {
		t.Errorf("detail = %q, want truncation note", f.Detail)
	}
}

func TestZoneXFRSingleSOAStillLeaks(t *testing.T) {
	addr := startAXFRServer(t, func(string) [][]byte {
		return [][]byte{wireResponse(0, 0, "example.test", wireSOA("example.test", 5))}
	})
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	nr := got.Nameservers[0]
	if !got.Vulnerable || !nr.AXFRAllowed || nr.Complete || nr.Records != 1 {
		t.Fatalf("a single NOERROR SOA is already zone data: %+v", nr)
	}
	f := requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
	if !strings.Contains(f.Detail, "before the closing SOA") {
		t.Errorf("detail = %q, want truncation note", f.Detail)
	}
}

func TestZoneXFRLeakBeforeMidTransferError(t *testing.T) {
	addr := startAXFRServer(t, func(string) [][]byte {
		first := wireResponse(0, 0, "example.test",
			wireSOA("example.test", 77),
			wireNS("example.test", "ns1.example.test"),
		)
		// A server error after the first message must not erase the leak.
		failure := wireResponse(0, 2, "example.test") // SERVFAIL
		return [][]byte{first, failure}
	})
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	nr := got.Nameservers[0]
	if !got.Vulnerable || !nr.AXFRAllowed || nr.Records != 2 || nr.RCode != "SERVFAIL" {
		t.Fatalf("records leaked before the error must still count: %+v", nr)
	}
	if nr.Error == "" {
		t.Errorf("mid-transfer error should be recorded: %+v", nr)
	}
	requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
}

func TestZoneXFRRefused(t *testing.T) {
	addr := startAXFRServer(t, func(string) [][]byte {
		return [][]byte{wireResponse(0, 5, "example.test")} // REFUSED
	})
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("REFUSED is a healthy result, got error: %v", err)
	}
	if got.Vulnerable || len(got.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	nr := got.Nameservers[0]
	if !nr.Reachable || nr.RCode != "REFUSED" || nr.AXFRAllowed || nr.Records != 0 {
		t.Fatalf("unexpected nameserver result: %+v", nr)
	}
}

func TestZoneXFRMultipleNameservers(t *testing.T) {
	t.Run("one open one refused", func(t *testing.T) {
		res := newMockResolver()
		res.ns["example.test"] = []*net.NS{{Host: "ns1.example.test."}, {Host: "ns2.example.test."}}
		res.ip["ns1.example.test"] = []net.IP{net.ParseIP("127.0.0.1")}
		res.ip["ns2.example.test"] = []net.IP{net.ParseIP("127.0.0.2")}

		refused := startAXFRServer(t, func(string) [][]byte {
			return [][]byte{wireResponse(0, 5, "example.test")}
		})
		open := startAXFRServer(t, func(string) [][]byte {
			return openTransferResponses(99)
		})
		dial := mappedDial(map[string]string{
			"127.0.0.1:53": refused,
			"127.0.0.2:53": open,
		})
		got, err := (&zonexfr.Checker{Resolver: res, Dial: dial, Timeout: 2 * time.Second}).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !got.Vulnerable || len(got.Nameservers) != 2 {
			t.Fatalf("unexpected result: %+v", got)
		}
		if got.Nameservers[0].RCode != "REFUSED" || got.Nameservers[0].AXFRAllowed {
			t.Errorf("ns1 should be refused: %+v", got.Nameservers[0])
		}
		if !got.Nameservers[1].AXFRAllowed {
			t.Errorf("ns2 should be open: %+v", got.Nameservers[1])
		}
		f := requireFinding(t, got.Findings, "zonexfr.open", finding.Critical)
		if !strings.Contains(f.Title, "ns2.example.test") {
			t.Errorf("title = %q, want open nameserver named", f.Title)
		}
	})

	t.Run("one reachable one unresolvable is partial", func(t *testing.T) {
		res := newMockResolver()
		res.ns["example.test"] = []*net.NS{{Host: "ns1.example.test."}, {Host: "ns2.example.test."}}
		res.ip["ns1.example.test"] = []net.IP{net.ParseIP("127.0.0.1")}

		refused := startAXFRServer(t, func(string) [][]byte {
			return [][]byte{wireResponse(0, 5, "example.test")}
		})
		got, err := (&zonexfr.Checker{
			Resolver: res,
			Dial:     mappedDial(map[string]string{"127.0.0.1:53": refused}),
			Timeout:  2 * time.Second,
		}).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("partial reachability must not fail the check: %v", err)
		}
		if got.Vulnerable {
			t.Fatalf("unexpected vulnerability: %+v", got)
		}
		if got.Nameservers[1].Error == "" {
			t.Errorf("unresolvable nameserver should record an error: %+v", got.Nameservers[1])
		}
		f := requireFinding(t, got.Findings, "zonexfr.partial", finding.Info)
		if !strings.Contains(f.Title, "1 of 2") {
			t.Errorf("title = %q, want 1 of 2 unreachable", f.Title)
		}
	})
}

func TestZoneXFRNoNameservers(t *testing.T) {
	t.Run("lookup not found", func(t *testing.T) {
		got, err := (&zonexfr.Checker{Resolver: newMockResolver()}).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.Vulnerable || len(got.Nameservers) != 0 {
			t.Fatalf("unexpected result: %+v", got)
		}
		requireFinding(t, got.Findings, "zonexfr.no_ns", finding.High)
	})

	t.Run("empty NS answer", func(t *testing.T) {
		res := newMockResolver()
		res.ns["example.test"] = []*net.NS{}
		got, err := (&zonexfr.Checker{Resolver: res}).Check(context.Background(), "example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		requireFinding(t, got.Findings, "zonexfr.no_ns", finding.High)
	})
}

func TestZoneXFRSubdomainFallsBackToBaseZone(t *testing.T) {
	res := zoneResolver() // NS records exist only for example.test
	refusedAddr := startAXFRServer(t, func(string) [][]byte {
		return [][]byte{wireResponse(0, 5, "example.test")}
	})
	checker := &zonexfr.Checker{Resolver: res, Port: portOf(t, refusedAddr), Timeout: 2 * time.Second}

	got, err := checker.Check(context.Background(), "sub.example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got.Vulnerable || len(got.Findings) != 0 {
		t.Fatalf("delegated parent zone refusal must be clean: %+v", got)
	}
	if got.ZoneDomain != "example.test" {
		t.Errorf("ZoneDomain = %q, want example.test", got.ZoneDomain)
	}
	if len(got.Nameservers) != 1 || got.Nameservers[0].Host != "ns1.example.test" {
		t.Errorf("nameservers = %+v, want parent zone ns1.example.test", got.Nameservers)
	}

	t.Run("own delegation wins", func(t *testing.T) {
		res := zoneResolver()
		res.ns["sub.example.test"] = []*net.NS{{Host: "ns.sub.example.test."}}
		res.ip["ns.sub.example.test"] = []net.IP{net.ParseIP("127.0.0.1")}
		got, err := (&zonexfr.Checker{Resolver: res, Port: portOf(t, refusedAddr), Timeout: 2 * time.Second}).Check(context.Background(), "sub.example.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if got.ZoneDomain != "" {
			t.Errorf("ZoneDomain = %q, want empty when the subdomain has its own NS", got.ZoneDomain)
		}
		if len(got.Nameservers) != 1 || got.Nameservers[0].Host != "ns.sub.example.test" {
			t.Errorf("nameservers = %+v, want delegated ns.sub.example.test", got.Nameservers)
		}
	})

	t.Run("subdomain of unregistered parent still reports no NS", func(t *testing.T) {
		got, err := (&zonexfr.Checker{Resolver: newMockResolver(), Timeout: time.Second}).Check(context.Background(), "sub.ghost.test")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		requireFinding(t, got.Findings, "zonexfr.no_ns", finding.High)
	})
}

func TestZoneXFRAllUnreachable(t *testing.T) {
	t.Run("nameserver does not resolve", func(t *testing.T) {
		res := newMockResolver()
		res.ns["example.test"] = []*net.NS{{Host: "ns1.example.test."}}
		got, err := (&zonexfr.Checker{Resolver: res, Timeout: time.Second}).Check(context.Background(), "example.test")
		if err == nil {
			t.Fatal("expected an error when no nameserver can be reached")
		}
		if !strings.Contains(err.Error(), "no nameserver answered") {
			t.Errorf("error = %v", err)
		}
		if got == nil || len(got.Nameservers) != 1 || !strings.Contains(got.Nameservers[0].Error, "resolve nameserver") {
			t.Fatalf("unexpected nameserver detail: %+v", got)
		}
	})

	t.Run("connection refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		closedPort := portOf(t, ln.Addr().String())
		ln.Close()

		got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: closedPort, Timeout: 500 * time.Millisecond}).Check(context.Background(), "example.test")
		if err == nil {
			t.Fatal("expected an error for a refused TCP connection")
		}
		if got == nil || len(got.Nameservers) != 1 || !strings.Contains(got.Nameservers[0].Error, "connect") {
			t.Fatalf("unexpected nameserver detail: %+v", got)
		}
		if got.Nameservers[0].Reachable || got.Vulnerable {
			t.Errorf("connection failure must not look reachable: %+v", got.Nameservers[0])
		}
	})
}

func TestZoneXFRTimeout(t *testing.T) {
	addr := startAXFRServer(t, func(string) [][]byte {
		<-t.Context().Done() // accept the query and stay silent
		return nil
	})
	started := time.Now()
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: 150 * time.Millisecond}).Check(context.Background(), "example.test")
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if elapsed > 3*time.Second {
		t.Errorf("timeout took %v, want about 150ms", elapsed)
	}
	if got == nil || len(got.Nameservers) != 1 || got.Nameservers[0].Error == "" || got.Nameservers[0].Reachable {
		t.Fatalf("unexpected nameserver detail: %+v", got)
	}
}

func TestZoneXFRMalformedResponses(t *testing.T) {
	t.Run("short message", func(t *testing.T) {
		addr := startAXFRServer(t, func(string) [][]byte {
			return [][]byte{{0x00, 0x01, 0x02}}
		})
		got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: time.Second}).Check(context.Background(), "example.test")
		if err == nil {
			t.Fatal("expected an error for a malformed response")
		}
		if got == nil || !strings.Contains(got.Nameservers[0].Error, "invalid DNS message length") {
			t.Fatalf("unexpected detail: %+v", got)
		}
	})

	t.Run("truncated answer section", func(t *testing.T) {
		truncated := make([]byte, 12)
		binary.BigEndian.PutUint16(truncated[2:4], 0x8400) // QR + AA
		binary.BigEndian.PutUint16(truncated[4:6], 1)      // QDCOUNT
		binary.BigEndian.PutUint16(truncated[6:8], 1)      // ANCOUNT
		truncated = append(truncated, wireName("example.test")...)
		truncated = binary.BigEndian.AppendUint16(truncated, 252)
		truncated = binary.BigEndian.AppendUint16(truncated, 1)
		// No answer record follows even though ANCOUNT claims one.
		addr := startAXFRServer(t, func(string) [][]byte { return [][]byte{truncated} })
		got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: time.Second}).Check(context.Background(), "example.test")
		if err == nil {
			t.Fatal("expected an error for a truncated response")
		}
		if got == nil || !strings.Contains(got.Nameservers[0].Error, "malformed response") {
			t.Fatalf("unexpected detail: %+v", got)
		}
	})
}

func TestZoneXFRCompressedNames(t *testing.T) {
	// Build a response that uses compression pointers for record owner names
	// and for the NS target in rdata.
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x8400) // QR + AA
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(msg[6:8], 3)      // ANCOUNT
	msg = append(msg, wireName("example.test")...)
	msg = binary.BigEndian.AppendUint16(msg, 252)
	msg = binary.BigEndian.AppendUint16(msg, 1)

	soaRData := append(wireName("ns1.example.test"), wireName("hostmaster.example.test")...)
	for _, v := range []uint32{11, 3600, 600, 604800, 300} {
		soaRData = binary.BigEndian.AppendUint32(soaRData, v)
	}
	ptr := []byte{0xC0, 0x0C} // pointer to the question name at offset 12
	compressedRR := func(typ uint16, rdata []byte) []byte {
		out := append([]byte(nil), ptr...) // compressed owner name
		out = binary.BigEndian.AppendUint16(out, typ)
		out = binary.BigEndian.AppendUint16(out, 1)
		out = binary.BigEndian.AppendUint32(out, 3600)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		return append(out, rdata...)
	}
	msg = append(msg, compressedRR(6, soaRData)...)
	msg = append(msg, compressedRR(2, ptr)...) // NS target "example.test" via pointer
	msg = append(msg, compressedRR(6, soaRData)...)

	addr := startAXFRServer(t, func(string) [][]byte { return [][]byte{msg} })
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Port: portOf(t, addr), Timeout: time.Second}).Check(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	nr := got.Nameservers[0]
	if !got.Vulnerable || !nr.Complete || nr.Records != 3 || nr.Serial != 11 {
		t.Fatalf("compressed response was not decoded correctly: %+v", nr)
	}
	if len(nr.NameServers) != 1 || nr.NameServers[0] != "example.test" {
		t.Errorf("compressed NS target = %v, want [example.test]", nr.NameServers)
	}
}

func TestZoneXFRContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := (&zonexfr.Checker{Resolver: zoneResolver(), Timeout: time.Second}).Check(ctx, "example.test")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got == nil {
		t.Fatal("expected partial result")
	}
}
