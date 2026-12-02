package dnsproxy

import (
	"encoding/binary"
	"testing"
)

func buildTestQuery(txid uint16, domain string) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], txid)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	for _, label := range splitDots(domain) {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0)          // root
	buf = append(buf, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	return buf
}

func splitDots(s string) []string {
	var parts []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if i > start {
				parts = append(parts, s[start:i])
			}
			start = i + 1
		}
	}
	return parts
}

func TestWireHelpers(t *testing.T) {
	q := buildTestQuery(0x1234, "example.com")
	if got := ExtractQuestionName(q); got != "example.com" {
		t.Fatalf("ExtractQuestionName = %q, want example.com", got)
	}

	resp, ok := BuildErrorResponse(q, RCodeServFail)
	if !ok {
		t.Fatalf("BuildErrorResponse returned !ok")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1234 {
		t.Fatalf("TxID mismatch")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x000F != uint16(RCodeServFail) || flags&0x0100 == 0 {
		t.Fatalf("unexpected flags 0x%04x", flags)
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 {
		t.Fatalf("expected QDCOUNT=1")
	}
}
