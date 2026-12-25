// Package upstream mở mọi kết nối ra ngoài của proxy.
package upstream

import (
	"context"
	"net"
	"net/http"
)

// Direct kết nối thẳng tới server đích, không qua proxy nào.
type Direct struct {
	dialer    *dialer
	transport *http.Transport
}

// NewDirect tạo Direct. Gọi Close khi không dùng nữa.
func NewDirect(opts Options) *Direct {
	d := &Direct{dialer: newDialer(opts)}
	d.transport = newTransport(opts, d.DialContext)
	return d
}

// newTransport tạo http.Transport riêng cho một upstream, nên pool cũng tách riêng.
// Không đặt Proxy, nên biến môi trường HTTP_PROXY không có tác dụng.
func newTransport(opts Options, dial dialFunc) *http.Transport {
	return &http.Transport{
		DialContext:           dial.forTransport,
		DisableCompression:    true,
		ResponseHeaderTimeout: orDefault(opts.ResponseHeaderTimeout, defaultResponseHeaderTimeout),
		MaxIdleConns:          100,
		IdleConnTimeout:       idleConnTimeout,
	}
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// requestKey giữ context gốc của request trong context mà Transport đưa cho hàm dial.
type requestKey struct{}

func withRequestContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKey{}, ctx)
}

// forTransport là hàm dial cho http.Transport. Nó dừng việc mở kết nối khi request bị
// hủy. http.Transport cố ý không làm vậy, nên client ngắt trong lúc proxy treo sẽ để lại
// goroutine tới khi hết timeout.
func (dial dialFunc) forTransport(ctx context.Context, network, addr string) (net.Conn, error) {
	if request, ok := ctx.Value(requestKey{}).(context.Context); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(request, cancel)()
	}
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &trackedConn{Conn: conn}, nil
}

// DialContext mở kết nối tới addr. Lỗi trả về luôn là *DialError.
func (d *Direct) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.dialer.dial(ctx, network, addr)
	if err != nil {
		return nil, &DialError{Addr: addr, Err: err}
	}
	return conn, nil
}

// RoundTrip gửi một request HTTP tới server đích.
func (d *Direct) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(d.transport, req)
}

// Reuses luôn là true: đường trực tiếp không có tùy chọn reuse_connections.
func (d *Direct) Reuses(string) bool { return true }

// Close đóng các kết nối đang rảnh.
func (d *Direct) Close() { d.transport.CloseIdleConnections() }
