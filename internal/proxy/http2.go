package proxy

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const (
	maxStreams        = 100 // stream đồng thời của một kết nối client
	maxStreamsNoReuse = 32  // mỗi stream mở một kết nối ra ngoài, nên giới hạn thấp hơn

	clientStreamWindow = 256 << 10 // bộ đệm nhận của mỗi stream
	maxRequestHeader   = 1 << 20

	cancelBurst  = 200 // số stream client được hủy dồn dập
	cancelPerSec = 20  // số lần hủy được phục hồi mỗi giây
)

// innerServer phục vụ các kết nối đã giải mã, bằng HTTP/1.1 hoặc HTTP/2.
type innerServer struct {
	*http.Server
	conns connQueue
}

// newInner hoàn thiện srv. streams là số stream HTTP/2 đồng thời của mỗi kết nối.
func newInner(srv *http.Server, log *slog.Logger, streams int) *innerServer {
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	srv.MaxHeaderBytes = maxRequestHeader
	srv.HTTP2 = &http.HTTP2Config{
		MaxConcurrentStreams:      streams,
		MaxReceiveBufferPerStream: clientStreamWindow,
		// Đủ cho mọi stream, nên một stream nghẽn không chặn stream khác.
		MaxReceiveBufferPerConnection: streams * clientStreamWindow,
	}
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, decryptedKey{}, c)
	}
	srv.ErrorLog = slog.NewLogLogger(http2LogFilter{log.Handler()}, slog.LevelWarn)
	return &innerServer{srv, newConnQueue()}
}

// http2LogFilter bỏ chi tiết trong log của net/http về HTTP/2, vì chúng có thể chép lại dữ
// liệu client gửi, như 24 byte đầu của kết nối hay nội dung GOAWAY.
type http2LogFilter struct{ slog.Handler }

func (h http2LogFilter) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "http2: ") {
		const known = "http2: server connection error from " // chỉ kèm địa chỉ và mã lỗi
		if !strings.HasPrefix(r.Message, known) {
			r.Message = "HTTP/2 connection failed"
		}
		r.Message = "client: " + r.Message
	}
	return h.Handler.Handle(ctx, r)
}

// http1Only cho biết HTTP/2 có bị tắt cho kết nối này không.
func (d *Decrypt) http1Only(connectHost, name string) bool {
	return matchAny(d.HTTP1Only, []string{connectHost, name})
}

// clientProtocols là các giao thức đề nghị với client, theo thứ tự ưu tiên.
func clientProtocols(http1Only bool) []string {
	if http1Only {
		return []string{"http/1.1"}
	}
	return []string{"h2", "http/1.1"}
}

// ownsAuthority cho biết authority có phải server của kết nối này không. Client HTTP/2 được
// gộp nhiều host vào một kết nối, nhưng ở đây mỗi kết nối chỉ có một đích.
func (c *decryptedConn) ownsAuthority(authority string) bool {
	host, port := splitAuthority(authority)
	return upstream.SameHost(host, c.name) && (port == "" || port == c.port)
}

// sameAuthority so header host với :authority. Cổng không ghi là cổng của kết nối.
func (c *decryptedConn) sameAuthority(a, b string) bool {
	hostA, portA := splitAuthority(a)
	hostB, portB := splitAuthority(b)
	port := func(p string) string {
		if p == "" {
			return c.port
		}
		return p
	}
	return upstream.SameHost(hostA, hostB) && port(portA) == port(portB)
}

func splitAuthority(s string) (host, port string) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return strings.Trim(s, "[]"), ""
}

// checkHTTP2 kiểm tra request HTTP/2 trước khi chuyển đi. Trả về false nếu đã trả lời client.
func (s *Server) checkHTTP2(w http.ResponseWriter, r *http.Request, c *decryptedConn) bool {
	// net/http để header host riêng khi client gửi cả :authority lẫn host.
	if slices.ContainsFunc(r.Header["Host"], func(h string) bool { return !c.sameAuthority(h, r.Host) }) {
		s.badRequest(w, "client: the host header contradicts :authority")
		return false
	}
	delete(r.Header, "Host")
	if !c.ownsAuthority(r.Host) {
		http.Error(w, "client: this connection only serves "+c.urlHost, http.StatusMisdirectedRequest)
		return false
	}
	if r.ContentLength == 0 && r.Trailer != nil {
		r.ContentLength = -1 // body rỗng nhưng có trailer; ReverseProxy bỏ body có độ dài 0
	}
	return true
}

// cancelLimit giới hạn tốc độ client hủy stream. Mỗi stream bị hủy vẫn tốn một request tới
// server, nên mở rồi hủy liên tục là một cách tấn công.
type cancelLimit struct {
	mu   sync.Mutex
	used float64 // số lần hủy chưa được phục hồi
	last time.Time
	cut  atomic.Bool
}

// add ghi nhận một lần hủy. Trả về true đúng một lần, khi vượt giới hạn.
func (l *cancelLimit) add(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used = max(0, l.used-now.Sub(l.last).Seconds()*cancelPerSec) + 1
	l.last = now
	return l.used > cancelBurst && l.cut.CompareAndSwap(false, true)
}

// countCancel chạy khi một request HTTP/2 kết thúc. Context của request chỉ bị hủy trước lúc
// đó nếu chính client hủy stream hoặc kết nối client đóng. Stream do server, upstream hay
// proxy kết thúc không làm context bị hủy, nên không bị tính.
func (s *Server) countCancel(r *http.Request, c *decryptedConn) {
	if r.Context().Err() == nil || c.clientClosed.Load() || !c.cancels.add(time.Now()) {
		return
	}
	s.log.Warn("client cancels requests too quickly; closing its connection", "host", c.name)
	c.NetConn().Close() // Server.inner thấy lỗi đọc rồi dọn phần còn lại
}

// keepShape giữ nguyên hình dạng response HTTP/2. Lỗi gRPC thường chỉ là một HEADERS kết thúc
// luôn stream; client gRPC hiểu sai nếu nó bị thêm Content-Length hay tách thành hai frame.
func keepShape(w *summaryWriter, r *http.Request, resp *http.Response) {
	if r.ProtoMajor != 2 {
		return
	}
	if _, ok := resp.Header["Content-Length"]; !ok {
		w.Header()["Content-Length"] = nil
	}
	w.noFlush = resp.ContentLength == 0
}
