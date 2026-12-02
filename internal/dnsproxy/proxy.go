package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ruiRun0916/VPNHotspot-/internal/android"
	"golang.org/x/sys/unix"
)

// UpstreamTarget defines how DNS queries are forwarded upstream through the active VPN or fallback WAN.
type UpstreamTarget struct {
	Interface string
	NetID     uint32
	Servers   []string
	Timeout   time.Duration
}

type DownstreamBinding struct {
	Interface string
	IPv4      string
	ReplyMark uint32
}

type ListenerPorts struct {
	UDP int
	TCP int
}

type Stats struct {
	TotalQueries  uint64   `json:"total_queries"`
	FailedQueries uint64   `json:"failed_queries"`
	UpstreamIface string   `json:"upstream_interface,omitempty"`
	Servers       []string `json:"servers"`
}

type LogFunc func(level, format string, args ...any)

type Manager struct {
	log       LogFunc
	upstream  atomic.Pointer[UpstreamTarget]
	totalQ    atomic.Uint64
	failedQ   atomic.Uint64
	mu        sync.Mutex
	listeners map[string]*downstreamListener // key: downstream interface name
}

type downstreamListener struct {
	binding DownstreamBinding
	udpConn net.PacketConn
	tcpLn   net.Listener
	udpPort int
	tcpPort int
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewManager(logFn LogFunc) *Manager {
	if logFn == nil {
		logFn = func(string, string, ...any) {}
	}
	m := &Manager{
		log:       logFn,
		listeners: make(map[string]*downstreamListener),
	}
	m.upstream.Store(&UpstreamTarget{Timeout: 3 * time.Second})
	return m
}

func (m *Manager) SetUpstream(target UpstreamTarget) {
	if target.Timeout <= 0 {
		target.Timeout = 3 * time.Second
	}
	cp := target
	cp.Servers = slices.Clone(target.Servers)
	m.upstream.Store(&cp)
}

func (m *Manager) Stats() Stats {
	up := m.upstream.Load()
	st := Stats{
		TotalQueries:  m.totalQ.Load(),
		FailedQueries: m.failedQ.Load(),
	}
	if up != nil {
		st.UpstreamIface = up.Interface
		st.Servers = slices.Clone(up.Servers)
	}
	return st
}

// SyncDownstreams ensures UDP+TCP DNS listeners exist for exactly the given downstreams,
// returning the bound ephemeral ports per interface.
func (m *Manager) SyncDownstreams(bindings []DownstreamBinding) map[string]ListenerPorts {
	m.mu.Lock()
	defer m.mu.Unlock()

	want := make(map[string]DownstreamBinding, len(bindings))
	for _, b := range bindings {
		want[b.Interface] = b
	}

	// Stop listeners that are gone or whose IPv4/ReplyMark changed
	for iface, ln := range m.listeners {
		b, ok := want[iface]
		if !ok || ln.binding != b {
			ln.stop()
			delete(m.listeners, iface)
		}
	}

	ports := make(map[string]ListenerPorts, len(bindings))
	for _, b := range bindings {
		if existing, ok := m.listeners[b.Interface]; ok {
			ports[b.Interface] = ListenerPorts{UDP: existing.udpPort, TCP: existing.tcpPort}
			continue
		}
		ln, err := m.startListener(b)
		if err != nil {
			m.log("warn", "dns listener start failed for %s (%s): %v", b.Interface, b.IPv4, err)
			continue
		}
		m.listeners[b.Interface] = ln
		ports[b.Interface] = ListenerPorts{UDP: ln.udpPort, TCP: ln.tcpPort}
		m.log("info", "dns proxy listening on %s (%s) udp=:%d tcp=:%d mark=0x%x",
			b.Interface, b.IPv4, ln.udpPort, ln.tcpPort, b.ReplyMark)
	}

	return ports
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for iface, ln := range m.listeners {
		ln.stop()
		delete(m.listeners, iface)
	}
}

func (m *Manager) startListener(b DownstreamBinding) (*downstreamListener, error) {
	addr := net.JoinHostPort(b.IPv4, "0")
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			if b.ReplyMark == 0 {
				return nil
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(b.ReplyMark))
			}); err != nil {
				return err
			}
			if sockErr != nil && !errors.Is(sockErr, unix.EPERM) {
				return fmt.Errorf("SO_MARK 0x%x: %w", b.ReplyMark, sockErr)
			}
			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())

	udpConn, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("listen udp4 %s: %w", addr, err)
	}
	tcpLn, err := lc.Listen(ctx, "tcp4", addr)
	if err != nil {
		_ = udpConn.Close()
		cancel()
		return nil, fmt.Errorf("listen tcp4 %s: %w", addr, err)
	}

	ln := &downstreamListener{
		binding: b,
		udpConn: udpConn,
		tcpLn:   tcpLn,
		udpPort: udpConn.LocalAddr().(*net.UDPAddr).Port,
		tcpPort: tcpLn.Addr().(*net.TCPAddr).Port,
		cancel:  cancel,
	}

	ln.wg.Add(2)
	go func() {
		defer ln.wg.Done()
		m.serveUDP(ctx, ln)
	}()
	go func() {
		defer ln.wg.Done()
		m.serveTCP(ctx, ln)
	}()

	return ln, nil
}

func (ln *downstreamListener) stop() {
	ln.cancel()
	_ = ln.udpConn.Close()
	_ = ln.tcpLn.Close()
	ln.wg.Wait()
}

func (m *Manager) serveUDP(ctx context.Context, ln *downstreamListener) {
	sem := make(chan struct{}, 256)
	buf := make([]byte, maxDNSPacket)
	for {
		n, src, err := ln.udpConn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			m.log("debug", "dns udp read %s: %v", ln.binding.Interface, err)
			continue
		}
		query := make([]byte, n)
		copy(query, buf[:n])

		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				resp := m.resolve(ctx, query, false)
				if len(resp) == 0 {
					return
				}
				if _, werr := ln.udpConn.WriteTo(resp, src); werr != nil && ctx.Err() == nil {
					m.log("debug", "dns udp reply to %s: %v", src, werr)
				}
			}()
		default:
			if resp, ok := BuildErrorResponse(query, RCodeServFail); ok {
				_, _ = ln.udpConn.WriteTo(resp, src)
			}
		}
	}
}

func (m *Manager) serveTCP(ctx context.Context, ln *downstreamListener) {
	sem := make(chan struct{}, 128)
	for {
		conn, err := ln.tcpLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			m.log("debug", "dns tcp accept %s: %v", ln.binding.Interface, err)
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() {
					<-sem
					_ = conn.Close()
				}()
				m.handleTCPConn(ctx, conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (m *Manager) handleTCPConn(ctx context.Context, conn net.Conn) {
	var lenBuf [2]byte
	for {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if qlen == 0 || qlen > maxDNSPacket {
			return
		}
		query := make([]byte, qlen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp := m.resolve(ctx, query, true)
		if len(resp) == 0 || len(resp) > maxDNSPacket {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (m *Manager) resolve(ctx context.Context, query []byte, useTCP bool) []byte {
	m.totalQ.Add(1)
	target := m.upstream.Load()
	if target == nil || len(target.Servers) == 0 {
		m.failedQ.Add(1)
		if resp, ok := BuildErrorResponse(query, RCodeServFail); ok {
			return resp
		}
		return nil
	}

	var lastErr error
	for _, server := range target.Servers {
		resp, err := exchangeUpstream(ctx, *target, server, query, useTCP)
		if err == nil && len(resp) >= 12 {
			return resp
		}
		lastErr = err
	}

	m.failedQ.Add(1)
	if lastErr != nil {
		m.log("debug", "dns upstream failed (q=%s iface=%s): %v",
			ExtractQuestionName(query), target.Interface, lastErr)
	}
	if resp, ok := BuildErrorResponse(query, RCodeServFail); ok {
		return resp
	}
	return nil
}

func exchangeUpstream(ctx context.Context, target UpstreamTarget, server string, query []byte, useTCP bool) ([]byte, error) {
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := net.Dialer{
		Timeout: timeout,
		Control: upstreamSocketControl(target.Interface, target.NetID),
	}

	proto := "udp"
	if useTCP {
		proto = "tcp"
	}
	conn, err := dialer.DialContext(qctx, proto, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if dl, ok := qctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if useTCP {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if rlen < 12 || rlen > maxDNSPacket {
			return nil, fmt.Errorf("invalid tcp dns response length %d", rlen)
		}
		resp := make([]byte, rlen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSPacket)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func upstreamSocketControl(iface string, netID uint32) func(network, address string, c syscall.RawConn) error {
	if iface == "" && netID == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if netID > 0 {
				mark := int(android.ExplicitNetMark(netID))
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
					sockErr = fmt.Errorf("SO_MARK 0x%x: %w", mark, err)
					return
				}
			}
			if iface != "" {
				if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface); err != nil {
					sockErr = fmt.Errorf("SO_BINDTODEVICE %s: %w", iface, err)
					return
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}
