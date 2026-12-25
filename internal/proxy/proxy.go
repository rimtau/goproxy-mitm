// Package proxy nhận kết nối từ client, chuyển tiếp HTTP và tunnel CONNECT.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// Upstream mở kết nối ra ngoài cho proxy.
type Upstream interface {
	http.RoundTripper
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Config cấu hình Server. Giá trị 0 dùng mặc định.
type Config struct {
	Upstream          Upstream
	Logger            *slog.Logger
	ReadHeaderTimeout time.Duration
	HalfCloseTimeout  time.Duration
}

// Server là proxy HTTP/1.1.
type Server struct{}

var errNotImplemented = errors.New("not implemented")

// Listen mở cổng nghe, chỉ chấp nhận địa chỉ loopback.
func Listen(addr string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

func New(cfg Config) *Server { return &Server{} }

func (s *Server) Serve(ln net.Listener) error {
	return http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, errNotImplemented.Error(), http.StatusNotImplemented)
	}))
}

func (s *Server) Shutdown(ctx context.Context) error { return errNotImplemented }
