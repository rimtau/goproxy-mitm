// Package upstream mở mọi kết nối ra ngoài của proxy.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultDialTimeout           = 10 * time.Second
	defaultResponseHeaderTimeout = 2 * time.Minute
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

// Direct kết nối thẳng tới server đích, không qua proxy nào.
type Direct struct {
	self        netip.AddrPort
	dialTimeout time.Duration
	resolver    *net.Resolver
	onDial      func(string)
	transport   *http.Transport
}

// NewDirect tạo Direct. Gọi Close khi không dùng nữa.
func NewDirect(opts Options) *Direct {
	d := &Direct{dialTimeout: opts.DialTimeout, resolver: opts.Resolver, onDial: opts.OnDial}
	if d.dialTimeout == 0 {
		d.dialTimeout = defaultDialTimeout
	}
	if a, ok := opts.Self.(*net.TCPAddr); ok {
		ap := a.AddrPort()
		d.self = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	headerTimeout := opts.ResponseHeaderTimeout
	if headerTimeout == 0 {
		headerTimeout = defaultResponseHeaderTimeout
	}
	// Không đặt Proxy, nên biến môi trường HTTP_PROXY không có tác dụng.
	d.transport = &http.Transport{
		DialContext:           d.DialContext,
		DisableCompression:    true,
		ResponseHeaderTimeout: headerTimeout,
		MaxIdleConns:          100,
		IdleConnTimeout:       idleConnTimeout,
	}
	return d
}

// DialContext mở kết nối tới addr. Lỗi trả về luôn là *DialError.
func (d *Direct) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var loop atomic.Bool
	dialer := net.Dialer{
		Timeout:  d.dialTimeout,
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
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		// Một tên có thể có nhiều IP; Dialer chỉ trả lỗi của IP đầu tiên.
		if loop.Load() {
			err = ErrLoop
		}
		return nil, &DialError{Addr: addr, Err: err}
	}
	return conn, nil
}

func (d *Direct) isSelf(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !d.self.IsValid() || ap.Port() != d.self.Port() {
		return false
	}
	// Kết nối tới 0.0.0.0 hoặc :: thực chất là tới localhost.
	ip := ap.Addr().Unmap()
	return ip == d.self.Addr() || ip.IsUnspecified()
}

// RoundTrip gửi một request HTTP tới server đích.
func (d *Direct) RoundTrip(req *http.Request) (*http.Response, error) {
	return d.transport.RoundTrip(req)
}

// Close đóng các kết nối đang rảnh.
func (d *Direct) Close() { d.transport.CloseIdleConnections() }
