package zonexfr

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// DNS wire constants needed for a minimal AXFR client.
const (
	typeA    uint16 = 1
	typeNS   uint16 = 2
	typeSOA  uint16 = 6
	typeAAAA uint16 = 28
	typeAXFR uint16 = 252
	classIN  uint16 = 1
)

// encodeName converts a presentation-format domain name into wire labels.
func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(name, ".")
	buf := make([]byte, 0, len(name)+2)
	for _, label := range labels {
		if label == "" {
			return nil, fmt.Errorf("empty label in %q", name)
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label %q exceeds 63 bytes", label)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	if len(buf) > 255 {
		return nil, fmt.Errorf("name %q exceeds 255 bytes", name)
	}
	return buf, nil
}

// buildAXFRQuery builds a TCP AXFR query for domain.
func buildAXFRQuery(id uint16, domain string) ([]byte, error) {
	name, err := encodeName(domain)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 12, 12+len(name)+4)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0) // standard query, no flags
	binary.BigEndian.PutUint16(msg[4:6], 1) // QDCOUNT
	msg = append(msg, name...)
	msg = binary.BigEndian.AppendUint16(msg, typeAXFR)
	msg = binary.BigEndian.AppendUint16(msg, classIN)
	return msg, nil
}

// readName decompresses a DNS name starting at off and returns it together
// with the offset just past the name in the original message.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	jumps := 0
	total := 0
	for {
		if off < 0 || off >= len(msg) {
			return "", 0, fmt.Errorf("name offset %d out of bounds", off)
		}
		b := msg[off]
		switch {
		case b == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		case b&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("truncated compression pointer")
			}
			if next < 0 {
				next = off + 2
			}
			ptr := int(b&0x3F)<<8 | int(msg[off+1])
			if ptr >= off || ptr >= len(msg) {
				return "", 0, fmt.Errorf("invalid compression pointer %d", ptr)
			}
			jumps++
			if jumps > 32 {
				return "", 0, fmt.Errorf("compression pointer loop")
			}
			off = ptr
		case b&0xC0 != 0:
			return "", 0, fmt.Errorf("reserved label type 0x%02x", b)
		default:
			length := int(b)
			if off+1+length > len(msg) {
				return "", 0, fmt.Errorf("truncated label at offset %d", off)
			}
			total += length + 1
			if total > 255 {
				return "", 0, fmt.Errorf("name exceeds 255 bytes")
			}
			labels = append(labels, string(msg[off+1:off+1+length]))
			off += 1 + length
		}
	}
}

type dnsSOA struct {
	MName  string
	RName  string
	Serial uint32
}

type dnsRecord struct {
	Name string
	Type uint16
	TTL  uint32
	NS   string
	IP   net.IP
	SOA  *dnsSOA
}

type dnsResponse struct {
	ID      uint16
	RCode   int
	AA      bool
	Records []dnsRecord
}

// parseResponse decodes the header, skips the question section and decodes
// every answer record. No section count is trusted beyond the message bounds.
func parseResponse(msg []byte) (*dnsResponse, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("short DNS message (%d bytes)", len(msg))
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, fmt.Errorf("DNS message is not a response")
	}
	resp := &dnsResponse{
		ID:    binary.BigEndian.Uint16(msg[0:2]),
		AA:    flags&0x0400 != 0,
		RCode: int(flags & 0x000F),
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for range qdCount {
		_, next, err := readName(msg, off)
		if err != nil {
			return nil, fmt.Errorf("question name: %w", err)
		}
		if next+4 > len(msg) {
			return nil, fmt.Errorf("truncated question section")
		}
		off = next + 4
	}

	for range anCount {
		name, next, err := readName(msg, off)
		if err != nil {
			return nil, fmt.Errorf("answer name: %w", err)
		}
		if next+10 > len(msg) {
			return nil, fmt.Errorf("truncated answer header")
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLength := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdStart := next + 10
		rdEnd := rdStart + rdLength
		if rdEnd > len(msg) {
			return nil, fmt.Errorf("truncated rdata for %s record", typeName(typ))
		}
		rec := dnsRecord{Name: name, Type: typ, TTL: ttl}
		switch typ {
		case typeNS:
			target, _, err := readName(msg, rdStart)
			if err != nil {
				return nil, fmt.Errorf("NS rdata: %w", err)
			}
			rec.NS = target
		case typeSOA:
			mname, p, err := readName(msg, rdStart)
			if err != nil {
				return nil, fmt.Errorf("SOA mname: %w", err)
			}
			rname, p, err := readName(msg, p)
			if err != nil {
				return nil, fmt.Errorf("SOA rname: %w", err)
			}
			if p+20 > rdEnd {
				return nil, fmt.Errorf("truncated SOA rdata")
			}
			rec.SOA = &dnsSOA{
				MName:  mname,
				RName:  rname,
				Serial: binary.BigEndian.Uint32(msg[p : p+4]),
			}
		case typeA:
			if rdLength == 4 {
				rec.IP = net.IP(append([]byte(nil), msg[rdStart:rdEnd]...))
			}
		case typeAAAA:
			if rdLength == 16 {
				rec.IP = net.IP(append([]byte(nil), msg[rdStart:rdEnd]...))
			}
		}
		resp.Records = append(resp.Records, rec)
		off = rdEnd
	}
	return resp, nil
}

func typeName(t uint16) string {
	switch t {
	case typeA:
		return "A"
	case typeNS:
		return "NS"
	case typeSOA:
		return "SOA"
	case typeAAAA:
		return "AAAA"
	case typeAXFR:
		return "AXFR"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func rcodeName(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	case 9:
		return "NOTAUTH"
	case 10:
		return "NOTZONE"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}
