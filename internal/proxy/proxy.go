// Package proxy nhận kết nối từ client, chuyển tiếp HTTP và tunnel CONNECT.
package proxy

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/ca"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const (
	defaultReadHeaderTimeout = 10 * time.Second
	defaultHalfCloseTimeout  = 60 * time.Second
	clientIdleTimeout        = 2 * time.Minute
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
	// HalfCloseTimeout là thời gian im lặng tối đa của tunnel sau khi một chiều đã đóng.
	HalfCloseTimeout time.Duration
	// IdleTimeout là thời gian chờ byte đầu tiên sau CONNECT, từ bất kỳ phía nào.
	IdleTimeout time.Duration
	// Decrypt bật giải mã HTTPS. nil thì mọi CONNECT được tunnel nguyên vẹn.
	Decrypt *Decrypt
	// Recorder ghi lại các flow HTTP. nil thì không ghi.
	Recorder Recorder
}

// Recorder ghi lại các request đi qua RoundTripper mà nó bọc.
type Recorder interface {
	Wrap(http.RoundTripper) http.RoundTripper
}

// Decrypt cấu hình việc giải mã HTTPS.
type Decrypt struct {
	CA          *ca.Authority
	Passthrough upstream.HostList // host không bị giải mã
	Insecure    upstream.HostList // host không bị kiểm tra chứng chỉ
	// RootCAs dùng để kiểm tra chứng chỉ của server. nil là CA của hệ thống.
	RootCAs *x509.CertPool
	// HandshakeTimeout là hạn cho mỗi lần bắt tay TLS, với client và với server.
	HandshakeTimeout time.Duration
}

// Server là proxy HTTP/1.1.
type Server struct {
	upstream  Upstream
	log       *slog.Logger
	halfClose time.Duration
	http      *http.Server

	mu      sync.Mutex
	closing bool
	tunnels map[*tunnel]struct{}
	wg      sync.WaitGroup // các tunnel đang chạy
}

// New tạo Server từ cfg.
func New(cfg Config) *Server {
	s := &Server{
		upstream:  cfg.Upstream,
		log:       cfg.Logger,
		halfClose: cfg.HalfCloseTimeout,
		tunnels:   make(map[*tunnel]struct{}),
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.halfClose == 0 {
		s.halfClose = defaultHalfCloseTimeout
	}
	headerTimeout := cfg.ReadHeaderTimeout
	if headerTimeout == 0 {
		headerTimeout = defaultReadHeaderTimeout
	}
	// Không đặt ReadTimeout và WriteTimeout, để SSE và file lớn vẫn chạy.
	s.http = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: headerTimeout,
		IdleTimeout:       clientIdleTimeout,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	return s
}

// Serve nhận client trên ln cho tới khi Shutdown được gọi.
func (s *Server) Serve(ln net.Listener) error {
	if err := s.http.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Shutdown đóng mọi tunnel ngay, rồi đợi các request HTTP đang chạy.
// Khi ctx hết hạn, các request còn lại bị cắt.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	for t := range s.tunnels {
		t.close()
	}
	s.mu.Unlock()

	err := s.http.Shutdown(ctx)
	if err != nil {
		s.http.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		s.connect(w, r)
	case r.URL.Scheme != "http" || r.URL.Host == "":
		s.badRequest(w, "client: this is an HTTP proxy; send an absolute http:// URL or use CONNECT")
	default:
		s.forward(w, r)
	}
}

func (s *Server) badRequest(w http.ResponseWriter, msg string) {
	http.Error(w, msg, http.StatusBadRequest)
}

// upstreamError trả lỗi của chặng ra ngoài cho client.
func (s *Server) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() != nil {
		s.log.Debug("client: disconnected before response", "method", r.Method, "host", r.URL.Host)
		w.WriteHeader(http.StatusBadGateway) // không ai đọc, chỉ để kết thúc handler
		return
	}
	status := http.StatusBadGateway
	if errors.Is(err, upstream.ErrLoop) {
		status = http.StatusLoopDetected
	}
	// http.Transport có thể bọc thêm lỗi; lấy đúng lỗi đã ghi rõ chặng.
	msg := "server: " + err.Error()
	if e, ok := errors.AsType[*upstream.DialError](err); ok {
		msg = e.Error()
	} else if e, ok := errors.AsType[*upstream.ProxyError](err); ok {
		msg = e.Error()
	}
	s.log.Warn("request failed", "method", r.Method, "host", r.URL.Host, "status", status, "err", msg)
	http.Error(w, msg, status)
}
