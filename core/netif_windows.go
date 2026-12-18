//go:build windows

package core

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func bindSocketToInterface4(handle windows.Handle, interfaceIndex uint32) error {
	const ipUnicastIF = 31
	var bytes [4]byte
	binary.BigEndian.PutUint32(bytes[:], interfaceIndex)
	netOrderIdx := *(*uint32)(unsafe.Pointer(&bytes[0]))
	return windows.SetsockoptInt(handle, windows.IPPROTO_IP, ipUnicastIF, int(netOrderIdx))
}

func discoverPhysicalInterface4() (ifIndex uint32, localIP net.IP) {
	idx, ip, _ := scanWindowsIPv4Adapters()
	return idx, ip
}

func scanWindowsIPv4Adapters() (ifIndex uint32, localIP net.IP, betterPWDTTUp bool) {
	const flags = windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_INCLUDE_GATEWAYS
	size := uint32(15000)
	buf := make([]byte, size)
	for i := 0; i < 3; i++ {
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err == windows.ERROR_BUFFER_OVERFLOW {
			buf = make([]byte, size)
			continue
		}
		return 0, nil, false
	}

	bestMetric := uint32(0xFFFFFFFF)
	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		if cur.OperStatus != windows.IfOperStatusUp || cur.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		friendly := strings.ToLower(windows.UTF16PtrToString(cur.FriendlyName))
		desc := strings.ToLower(windows.UTF16PtrToString(cur.Description))
		if strings.Contains(friendly, "betterpwdtt") || strings.Contains(friendly, "pwdtt") || strings.Contains(desc, "wintun") {
			if strings.Contains(friendly, "betterpwdtt") {
				betterPWDTTUp = true
			}
			continue
		}
		hasGateway := false
		for gw := cur.FirstGatewayAddress; gw != nil; gw = gw.Next {
			if ip := rawSockaddrToIPv4(gw.Address.Sockaddr); ip != nil {
				hasGateway = true
				break
			}
		}
		if !hasGateway {
			continue
		}
		var candIP net.IP
		for ua := cur.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip := rawSockaddrToIPv4(ua.Address.Sockaddr); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				candIP = ip
				break
			}
		}
		if ifIndex == 0 || cur.Ipv4Metric < bestMetric {
			ifIndex = cur.IfIndex
			localIP = candIP
			bestMetric = cur.Ipv4Metric
		}
	}
	return ifIndex, localIP, betterPWDTTUp
}

func rawSockaddrToIPv4(sa *syscall.RawSockaddrAny) net.IP {
	if sa == nil || sa.Addr.Family != windows.AF_INET {
		return nil
	}
	in4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
	ip := net.IPv4(in4.Addr[0], in4.Addr[1], in4.Addr[2], in4.Addr[3]).To4()
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	return ip
}

// DialDNSContext dials outbound DNS (UDP/TCP/DoH) directly over the active physical IPv4
// interface on Windows when available so BetterPWDTT's own GoDNS queries bypass Wintun
// without leaking all Windows apps' DNS via system routing tables.
func DialDNSContext(ctx context.Context, network, addr string, timeout time.Duration, resolver *net.Resolver) (net.Conn, error) {
	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Resolver:  resolver,
	}

	host, _, splitErr := net.SplitHostPort(addr)
	var dstIP net.IP
	if splitErr == nil {
		dstIP = net.ParseIP(strings.TrimSpace(host))
	}
	if dstIP != nil && (dstIP.IsLoopback() || dstIP.IsLinkLocalUnicast() || dstIP.IsMulticast()) {
		return d.DialContext(ctx, network, addr)
	}

	ifIndex, localIP, betterPWDTTUp := scanWindowsIPv4Adapters()
	if !betterPWDTTUp {
		// Only pin DNS sockets to the physical NIC when BetterPWDTT's own Wintun adapter
		// is active; otherwise respect the OS routing table (e.g. SOCKS5/CLI or external VPN).
		return d.DialContext(ctx, network, addr)
	}
	if ifIndex == 0 || (dstIP != nil && dstIP.To4() == nil) {
		VerboseWarnf("[DNS/IF] unbound dial %s %s (ifIndex=%d, dstIP=%v)", network, addr, ifIndex, dstIP)
		return d.DialContext(ctx, network, addr)
	}

	if dstIP != nil && dstIP.To4() != nil && localIP != nil {
		switch {
		case strings.HasPrefix(network, "udp"):
			d.LocalAddr = &net.UDPAddr{IP: localIP}
		case strings.HasPrefix(network, "tcp"):
			d.LocalAddr = &net.TCPAddr{IP: localIP}
		}
	}

	d.Control = func(ctrlNet, ctrlAddr string, rc syscall.RawConn) error {
		if !strings.HasPrefix(ctrlNet, "udp4") && !strings.HasPrefix(ctrlNet, "tcp4") {
			return nil
		}
		if ch, _, err := net.SplitHostPort(ctrlAddr); err == nil {
			if cip := net.ParseIP(ch); cip != nil && cip.IsLoopback() {
				return nil
			}
		}
		var sockErr error
		if err := rc.Control(func(fd uintptr) {
			sockErr = bindSocketToInterface4(windows.Handle(fd), ifIndex)
		}); err != nil {
			VerboseErrorf("[DNS/IF] socket control failed %s -> %s (ifIndex=%d): %v", ctrlNet, ctrlAddr, ifIndex, err)
			return err
		}
		if sockErr != nil {
			VerboseErrorf("[DNS/IF] IP_UNICAST_IF failed %s -> %s (ifIndex=%d): %v", ctrlNet, ctrlAddr, ifIndex, sockErr)
		}
		return sockErr
	}

	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		VerboseErrorf("[DNS/IF] bound dial failed %s -> %s (ifIndex=%d localIP=%v): %v", network, addr, ifIndex, localIP, err)
	}
	return conn, err
}
