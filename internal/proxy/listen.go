package proxy

import (
	"fmt"
	"net"
	"net/netip"
)

// Listen mở cổng nghe, chỉ chấp nhận địa chỉ loopback vì proxy chưa có xác thực client.
func Listen(addr string) (net.Listener, error) {
	addr, err := loopbackAddr(addr)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	return ln, nil
}

// CheckListenAddr báo lỗi nếu Listen sẽ từ chối addr. Hàm không mở cổng.
func CheckListenAddr(addr string) error {
	_, err := loopbackAddr(addr)
	return err
}

func loopbackAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		host = "127.0.0.1" // không phụ thuộc file hosts
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return "", fmt.Errorf("listen address %q is not a loopback address; use 127.0.0.1, [::1] or localhost", addr)
	}
	return net.JoinHostPort(host, port), nil
}
