package proxy

import (
	"fmt"
	"net"
	"net/netip"
)

// Listen mở cổng nghe, chỉ chấp nhận địa chỉ loopback vì proxy chưa có xác thực client.
func Listen(addr string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		host = "127.0.0.1" // không phụ thuộc file hosts
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("listen address %q is not a loopback address; use 127.0.0.1, [::1] or localhost", addr)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	return ln, nil
}
