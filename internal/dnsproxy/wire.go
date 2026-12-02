package dnsproxy

import (
	"encoding/binary"
	"strings"
)

const (
	RCodeNoError  uint8 = 0
	RCodeServFail uint8 = 2
	RCodeRefused  uint8 = 5

	maxDNSPacket = 65535
)

// BuildErrorResponse builds a minimal RFC 1035 DNS error reply (e.g. SERVFAIL)
// preserving the query's transaction ID, RD flag, opcode, and question section.
func BuildErrorResponse(query []byte, rcode uint8) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(query[2:4])
	// Must be a query (QR bit == 0)
	if flags&0x8000 != 0 {
		return nil, false
	}

	qdcount := int(binary.BigEndian.Uint16(query[4:6]))
	offset := 12
	for i := 0; i < qdcount; i++ {
		next, ok := skipName(query, offset)
		if !ok || next+4 > len(query) {
			// Truncated/malformed question: return header-only SERVFAIL with QDCOUNT=0
			qdcount = 0
			offset = 12
			break
		}
		offset = next + 4 // QTYPE (2) + QCLASS (2)
	}

	resp := make([]byte, offset)
	copy(resp, query[:offset])

	// Preserve OPCODE (bits 14..11) and RD (bit 8); set QR=1 (bit 15), RA=1 (bit 7), RCODE (bits 3..0)
	respFlags := uint16(0x8000) | (flags & 0x7900) | 0x0080 | uint16(rcode&0x0F)
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	binary.BigEndian.PutUint16(resp[4:6], uint16(qdcount))
	binary.BigEndian.PutUint16(resp[6:8], 0)   // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT
	return resp, true
}

// ExtractQuestionName extracts the first question's domain name for diagnostic logging.
func ExtractQuestionName(msg []byte) string {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return ""
	}
	var labels []string
	off := 12
	jumps := 0
	for off < len(msg) && jumps < 16 {
		l := int(msg[off])
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				break
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if ptr >= len(msg) {
				break
			}
			off = ptr
			jumps++
			continue
		}
		if l&0xC0 != 0 || off+1+l > len(msg) {
			break
		}
		labels = append(labels, string(msg[off+1:off+1+l]))
		off += 1 + l
	}
	return strings.Join(labels, ".")
}

func skipName(msg []byte, offset int) (int, bool) {
	for offset < len(msg) {
		l := int(msg[offset])
		if l == 0 {
			return offset + 1, true
		}
		if l&0xC0 == 0xC0 {
			if offset+2 > len(msg) {
				return 0, false
			}
			return offset + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		offset += 1 + l
		if offset > len(msg) {
			return 0, false
		}
	}
	return 0, false
}
