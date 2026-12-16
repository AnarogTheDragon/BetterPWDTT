//go:build !windows

package core

import (
	"context"
	"net"
	"time"
)

// DialDNSContext dials DNS endpoints using the standard Go dialer on non-Windows hosts.
func DialDNSContext(ctx context.Context, network, addr string, timeout time.Duration, resolver *net.Resolver) (net.Conn, error) {
	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Resolver:  resolver,
	}
	return d.DialContext(ctx, network, addr)
}
