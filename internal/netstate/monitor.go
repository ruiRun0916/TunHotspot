package netstate

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// Monitor listens to Linux rtnetlink multicast groups (links, addresses, routes,
// policy rules) on a single nonblocking socket using poll + eventfd so the daemon
// performs zero periodic wakeups while Android sleeps and exits immediately on cancel.
type Monitor struct {
	fd      int
	eventFD int
}

const monitorGroups = uint32(
	(1 << (unix.RTNLGRP_LINK - 1)) |
		(1 << (unix.RTNLGRP_IPV4_IFADDR - 1)) |
		(1 << (unix.RTNLGRP_IPV6_IFADDR - 1)) |
		(1 << (unix.RTNLGRP_IPV4_ROUTE - 1)) |
		(1 << (unix.RTNLGRP_IPV6_ROUTE - 1)) |
		(1 << (unix.RTNLGRP_IPV4_RULE - 1)) |
		(1 << (unix.RTNLGRP_IPV6_RULE - 1)),
)

func NewMonitor() (*Monitor, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("socket AF_NETLINK: %w", err)
	}
	// Enlarge receive buffer to reduce ENOBUFS during interface-churn bursts.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)

	addr := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: monitorGroups,
	}
	if err := unix.Bind(fd, addr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind AF_NETLINK multicast: %w", err)
	}

	evfd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("eventfd: %w", err)
	}

	return &Monitor{fd: fd, eventFD: evfd}, nil
}

// Run blocks in kernel poll() until rtnetlink multicast events arrive or ctx is canceled,
// invoking onEvent with the nlmsg type (or 0 on ENOBUFS overrun to force full resync).
func (m *Monitor) Run(ctx context.Context, onEvent func(eventType uint16)) error {
	defer unix.Close(m.fd)
	defer unix.Close(m.eventFD)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			var one [8]byte
			binary.NativeEndian.PutUint64(one[:], 1)
			_, _ = unix.Write(m.eventFD, one[:])
		case <-done:
		}
	}()

	pollFDs := []unix.PollFd{
		{Fd: int32(m.fd), Events: unix.POLLIN},
		{Fd: int32(m.eventFD), Events: unix.POLLIN},
	}
	buf := make([]byte, 64*1024)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		pollFDs[0].Revents = 0
		pollFDs[1].Revents = 0

		_, err := unix.Poll(pollFDs, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("netlink poll: %w", err)
		}
		if pollFDs[1].Revents&unix.POLLIN != 0 || ctx.Err() != nil {
			return ctx.Err()
		}
		if pollFDs[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			// Drain to observe ENOBUFS or socket error
			if _, _, rerr := unix.Recvfrom(m.fd, buf, 0); errors.Is(rerr, unix.ENOBUFS) {
				onEvent(0)
				continue
			} else if rerr != nil && !errors.Is(rerr, unix.EAGAIN) {
				return fmt.Errorf("netlink error event: %w", rerr)
			}
		}
		if pollFDs[0].Revents&unix.POLLIN == 0 {
			continue
		}

		for {
			n, _, rerr := unix.Recvfrom(m.fd, buf, 0)
			if rerr != nil {
				if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) {
					break
				}
				if errors.Is(rerr, unix.EINTR) {
					continue
				}
				if errors.Is(rerr, unix.ENOBUFS) {
					onEvent(0)
					continue
				}
				return fmt.Errorf("netlink recvfrom: %w", rerr)
			}
			if n < unix.SizeofNlMsghdr {
				continue
			}
			msgs, perr := syscall.ParseNetlinkMessage(buf[:n])
			if perr != nil {
				onEvent(0)
				continue
			}
			for _, msg := range msgs {
				switch msg.Header.Type {
				case unix.RTM_NEWLINK, unix.RTM_DELLINK,
					unix.RTM_NEWADDR, unix.RTM_DELADDR,
					unix.RTM_NEWROUTE, unix.RTM_DELROUTE,
					unix.RTM_NEWRULE, unix.RTM_DELRULE:
					onEvent(msg.Header.Type)
				}
			}
		}
	}
}
