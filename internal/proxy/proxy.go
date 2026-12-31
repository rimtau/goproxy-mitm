// Package proxy nhận kết nối từ client, chuyển tiếp HTTP và tunnel CONNECT.
package proxy

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/ca"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const (
	defaultReadHeaderTimeout = 10 * time.Second
	defaultHalfCloseTimeout  = 60 * time.Second
	defaultIdleTimeout       = 2 * time.Minute // chờ byte đầu tiên sau CONNECT
	defaultHandshakeTimeout  = 10 * time.Second
	clientIdleTimeout        = 2 * time.Minute
)

// Upstream mở kết nối ra ngoài cho proxy.
type Upstream interface {
	http.RoundTripper
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	// Reuses cho biết các request tới host có được dùng chung một kết nối ra ngoài không.
	Reuses(host string) bool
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
	// NeverRecord là các host không bao giờ được ghi, tức là passthrough.
	NeverRecord upstream.HostList
	// OnlyRecord giới hạn việc ghi vào các host khớp. Rỗng thì ghi mọi host.
	OnlyRecord upstream.HostList
}

// Recorder ghi lại các request đi qua RoundTripper mà nó bọc.
type Recorder interface {
	Wrap(http.RoundTripper) http.RoundTripper
	// Interrupt được gọi ngay trước khi proxy cắt các request còn lại lúc tắt.
	Interrupt()
}

// Decrypt cấu hình việc giải mã HTTPS.
type Decrypt struct {
	CA          *ca.Authority
	Passthrough upstream.HostList // host không bị giải mã
	Insecure    upstream.HostList // host không bị kiểm tra chứng chỉ
	HTTP1Only   upstream.HostList // host không dùng HTTP/2, ở cả hai phía
	// RootCAs dùng để kiểm tra chứng chỉ của server. nil là CA của hệ thống.
	RootCAs *x509.CertPool
	// HandshakeTimeout là hạn cho mỗi lần bắt tay TLS, với client và với server.
	HandshakeTimeout time.Duration
}

// Server là proxy HTTP. HTTP/2 chỉ dùng cho host được giải mã.
type Server struct {
	upstream  Upstream
	log       *slog.Logger
	halfClose time.Duration
	idle      time.Duration
	http      *http.Server
	transport http.RoundTripper // cho HTTP thường, đã gắn bộ ghi flow
	recorder  Recorder
	never     upstream.HostList // không bao giờ ghi
	only      upstream.HostList // rỗng là ghi mọi host

	decrypt *Decrypt // nil nếu không giải mã
	// inner và innerNoReuse phục vụ các kết nối đã giải mã, tùy theo reuse_connections.
	inner, innerNoReuse *innerServer
	silent              silentCloses

	mu      sync.Mutex
	closing bool
	tunnels map[*tunnel]struct{}
	wg      sync.WaitGroup // các tunnel đang chạy và các innerServer
}

// New tạo Server từ cfg.
func New(cfg Config) *Server {
	s := &Server{
		upstream:  cfg.Upstream,
		log:       cfg.Logger,
		halfClose: cfg.HalfCloseTimeout,
		idle:      cfg.IdleTimeout,
		recorder:  cfg.Recorder,
		never:     cfg.NeverRecord,
		only:      cfg.OnlyRecord,
		tunnels:   make(map[*tunnel]struct{}),
	}
	s.transport = s.record(cfg.Upstream)
	if cfg.Decrypt != nil {
		d := *cfg.Decrypt
		if d.HandshakeTimeout == 0 {
			d.HandshakeTimeout = defaultHandshakeTimeout
		}
		s.decrypt = &d
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.halfClose == 0 {
		s.halfClose = defaultHalfCloseTimeout
	}
	if s.idle == 0 {
		s.idle = defaultIdleTimeout
	}
	headerTimeout := cfg.ReadHeaderTimeout
	if headerTimeout == 0 {
		headerTimeout = defaultReadHeaderTimeout
	}
	// Không đặt ReadTimeout và WriteTimeout, để SSE và file lớn vẫn chạy.
	server := func(h http.HandlerFunc) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: headerTimeout,
			IdleTimeout:       clientIdleTimeout,
			ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		}
	}
	s.http = server(s.summarize(s.handle))
	s.inner = newInner(server(s.summarize(s.handleDecrypted)), s.log, maxStreams)
	s.innerNoReuse = newInner(server(s.summarize(s.handleDecrypted)), s.log, maxStreamsNoReuse)
	return s
}

func (s *Server) record(rt http.RoundTripper) http.RoundTripper {
	if s.recorder == nil {
		return rt
	}
	return s.recorder.Wrap(rt)
}

// Serve nhận client trên ln cho tới khi Shutdown được gọi.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if !s.closing {
		for _, in := range []*innerServer{s.inner, s.innerNoReuse} {
			s.wg.Go(func() { in.Serve(in.conns) }) // dừng khi in đóng
		}
	}
	s.mu.Unlock()
	if err := s.http.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		s.inner.Close()
		s.innerNoReuse.Close()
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

	var err error
	for _, srv := range []*http.Server{s.http, s.inner.Server, s.innerNoReuse.Server} {
		if e := srv.Shutdown(ctx); e != nil {
			err = e
			if s.recorder != nil {
				s.recorder.Interrupt()
			}
			srv.Close()
		}
	}
	s.wg.Wait()
	return err
}

func (s *Server) handle(w *summaryWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		s.connect(w, r)
	case r.URL.Scheme != "http" || r.URL.Host == "":
		s.badRequest(w, "client: this is an HTTP proxy; send an absolute http:// URL or use CONNECT")
	default:
		w.keepAltSvc = s.never.Match(r.URL.Hostname())
		s.forward(w, r, s.pickTransport(s.upstream, s.transport, r, r.URL.Hostname()))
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
	msg := upstream.Describe(err)
	s.log.Warn("request failed", "method", r.Method, "host", r.URL.Host, "status", status, "err", msg)
	// Client có thể đang gửi dở body. Mặc định net/http đợi hết body rồi mới gửi lỗi.
	rc := http.NewResponseController(w)
	rc.EnableFullDuplex()
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(len(msg)+1))
	w.WriteHeader(status)
	io.WriteString(w, msg+"\n")
	rc.Flush()
}
