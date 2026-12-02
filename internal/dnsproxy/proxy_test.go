package dnsproxy

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func startMockDNSServer(t *testing.T) (string, func()) {
	t.Helper()

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp4", addr)
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}

	makeReply := func(q []byte) []byte {
		r := make([]byte, len(q))
		copy(r, q)
		binary.BigEndian.PutUint16(r[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
		return r
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(makeReply(buf[:n]), src)
		}
	}()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				r := makeReply(q)
				binary.BigEndian.PutUint16(lb[:], uint16(len(r)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(r)
			}(c)
		}
	}()

	return addr, func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
	}
}

func TestDNSProxyUDPAndTCP(t *testing.T) {
	upstreamAddr, stopUpstream := startMockDNSServer(t)
	defer stopUpstream()

	mgr := NewManager(nil)
	defer mgr.StopAll()

	mgr.SetUpstream(UpstreamTarget{
		Servers: []string{upstreamAddr},
		Timeout: 2 * time.Second,
	})

	ports := mgr.SyncDownstreams([]DownstreamBinding{
		{Interface: "lo", IPv4: "127.0.0.1", ReplyMark: 0},
	})
	lp, ok := ports["lo"]
	if !ok || lp.UDP == 0 || lp.TCP == 0 {
		t.Fatalf("unexpected bound ports: %+v", ports)
	}

	// Test UDP forwarding
	q := buildTestQuery(0xABCD, "test.vpnhotspot.local")
	uconn, err := net.DialTimeout("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(lp.UDP)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uconn.Write(q); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 4096)
	rn, err := uconn.Read(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(rbuf[:2]) != 0xABCD || binary.BigEndian.Uint16(rbuf[2:4]) != 0x8180 {
		t.Fatalf("unexpected UDP reply header: %x (len=%d)", rbuf[:4], rn)
	}

	// Test TCP forwarding
	tconn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(lp.TCP)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tconn.Close()
	_ = tconn.SetDeadline(time.Now().Add(2 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(q)))
	if _, err := tconn.Write(lb[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := tconn.Write(q); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tconn, lb[:]); err != nil {
		t.Fatal(err)
	}
	tr := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(tconn, tr); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(tr[:2]) != 0xABCD || binary.BigEndian.Uint16(tr[2:4]) != 0x8180 {
		t.Fatalf("unexpected TCP reply header: %x", tr[:4])
	}

	// Test SERVFAIL when no upstream servers are configured
	mgr.SetUpstream(UpstreamTarget{Servers: nil, Timeout: time.Second})
	if _, err := uconn.Write(q); err != nil {
		t.Fatal(err)
	}
	rn, err = uconn.Read(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	if rn < 12 || binary.BigEndian.Uint16(rbuf[2:4])&0x0F != uint16(RCodeServFail) {
		t.Fatalf("expected SERVFAIL when no upstream, got flags=0x%04x", binary.BigEndian.Uint16(rbuf[2:4]))
	}
}
