package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"
)

const defaultHandshakeTimeout = 10 * time.Second

// OriginConfig mô tả server đích của một kết nối HTTPS đã giải mã.
type OriginConfig struct {
	// Dial mở kết nối TCP hoặc tunnel tới server.
	Dial func(ctx context.Context) (net.Conn, error)
	// ServerName là tên để gửi SNI và kiểm tra chứng chỉ.
	ServerName string
	// RootCAs dùng để kiểm tra chứng chỉ. nil là CA của hệ thống.
	RootCAs *x509.CertPool
	// Insecure tắt kiểm tra chứng chỉ. Chỉ đặt cho host trong insecure_hosts.
	Insecure bool
	// NoReuse mở kết nối mới bằng Dial cho mỗi request.
	NoReuse          bool
	HandshakeTimeout time.Duration
}

// Origin gửi request HTTPS tới đúng một server và giữ pool kết nối riêng.
type Origin struct{ transport *http.Transport }

// NewOrigin tạo Origin. Gọi Close khi không dùng nữa.
func NewOrigin(cfg OriginConfig) *Origin {
	timeout := orDefault(cfg.HandshakeTimeout, defaultHandshakeTimeout)
	dial := dialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := cfg.Dial(ctx)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName:         cfg.ServerName,
			RootCAs:            cfg.RootCAs,
			InsecureSkipVerify: cfg.Insecure,
			NextProtos:         []string{"http/1.1"},
		})
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, &TLSError{Host: cfg.ServerName, Err: err}
		}
		return tc, nil
	})
	t := newTransport(Options{}, dial)
	t.DialTLSContext = dial.forTransport
	t.DisableKeepAlives = cfg.NoReuse
	return &Origin{transport: t}
}

// RoundTrip gửi request. Mọi request đều tới cùng server, dù URL ghi host nào.
func (o *Origin) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(o.transport, withoutProxyAuth(req))
}

// Close đóng các kết nối đang rảnh. Kết nối đang bận tự đóng khi request xong.
func (o *Origin) Close() { o.transport.CloseIdleConnections() }

// TLSError là lỗi bắt tay TLS với server đích, gồm cả chứng chỉ sai. Lúc này chưa có
// byte HTTP nào được gửi, nên lỗi không thể chứa nội dung request.
type TLSError struct {
	Host string
	Err  error
}

func (e *TLSError) Error() string {
	return fmt.Sprintf("server: TLS with %s failed: %v", e.Host, e.Err)
}

func (e *TLSError) Unwrap() error { return e.Err }
