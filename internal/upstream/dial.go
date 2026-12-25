package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultDialTimeout           = 10 * time.Second
	defaultResponseHeaderTimeout = 2 * time.Minute
	defaultProxyTLSTimeout       = 10 * time.Second
	defaultProxyReplyTimeout     = 30 * time.Second
	idleConnTimeout              = 90 * time.Second
)

// ErrLoop cho biết đích của kết nối là chính proxy.
var ErrLoop = errors.New("destination is this proxy itself")

// DialError là lỗi khi mở kết nối tới server đích.
type DialError struct {
	Addr string
	Err  error
}

func (e *DialError) Error() string {
	return fmt.Sprintf("server: cannot connect to %s: %v", e.Addr, e.Err)
}

func (e *DialError) Unwrap() error { return e.Err }

// Options cấu hình việc mở kết nối. Timeout bằng 0 dùng mặc định.
type Options struct {
	// Self là địa chỉ proxy đang nghe, dùng để chặn vòng lặp.
	Self                  net.Addr
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
	// ProxyTLSTimeout là hạn cho TLS handshake với upstream https://.
	ProxyTLSTimeout time.Duration
	// ProxyReplyTimeout là hạn chờ proxy trả lời CONNECT hoặc SOCKS5.
	ProxyReplyTimeout time.Duration
	// Resolver phân giải DNS tại local. nil là resolver của hệ thống.
	Resolver *net.Resolver
	// OnDial, nếu có, được gọi với ip:port của mỗi socket sắp kết nối.
	OnDial func(address string)
}

func orDefault(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// dialer là nơi duy nhất mở socket ra ngoài.
type dialer struct {
	self     netip.AddrPort
	timeout  time.Duration
	resolver *net.Resolver
	onDial   func(string)
}

func newDialer(opts Options) *dialer {
	d := &dialer{
		timeout:  orDefault(opts.DialTimeout, defaultDialTimeout),
		resolver: opts.Resolver,
		onDial:   opts.OnDial,
	}
	if a, ok := opts.Self.(*net.TCPAddr); ok {
		ap := a.AddrPort()
		d.self = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return d
}

func (d *dialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	var loop atomic.Bool
	nd := net.Dialer{
		Timeout:  d.timeout,
		Resolver: d.resolver,
		// Chạy sau khi phân giải DNS, nên so sánh được với IP thật sự sẽ kết nối.
		Control: func(_, address string, _ syscall.RawConn) error {
			if d.isSelf(address) {
				loop.Store(true)
				return ErrLoop
			}
			if d.onDial != nil {
				d.onDial(address)
			}
			return nil
		},
	}
	conn, err := nd.DialContext(ctx, network, addr)
	if err != nil && loop.Load() {
		// Một tên có thể có nhiều IP; Dialer chỉ trả lỗi của IP đầu tiên.
		return nil, ErrLoop
	}
	return conn, err
}

func (d *dialer) isSelf(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !d.self.IsValid() || ap.Port() != d.self.Port() {
		return false
	}
	// Kết nối tới 0.0.0.0 hoặc :: thực chất là tới localhost.
	ip := ap.Addr().Unmap()
	return ip == d.self.Addr() || ip.IsUnspecified()
}
