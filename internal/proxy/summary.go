package proxy

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// summaryWriter ghi nhận những gì đã gửi cho client, để in dòng tóm tắt. Nó cũng bỏ header
// Alt-Svc, vì client theo header này sẽ chuyển sang HTTP/3 và đi vòng qua proxy.
type summaryWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
	head   bool // response của HEAD không có body
	skip   bool // không in: các request bên trong tự có dòng riêng

	keepAltSvc bool // host passthrough: giữ nguyên response
	noFlush    bool // response không có body, nên header được gửi khi handler kết thúc
}

func (w *summaryWriter) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	// Làm ở đây thay vì ModifyResponse để gồm cả response 1xx. Bộ ghi flow giữ bản sao
	// riêng của header nên vẫn có giá trị gốc.
	if !w.keepAltSvc {
		w.Header().Del("Alt-Svc")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *summaryWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	if !w.head {
		w.bytes += int64(n)
	}
	return n, err
}

// FlushError được http.ResponseController dùng.
func (w *summaryWriter) FlushError() error {
	if w.noFlush {
		return nil
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap cho http.ResponseController thấy các khả năng khác, như Hijack.
func (w *summaryWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// summarize in một dòng cho mỗi request khi h xong, kể cả khi h dừng giữa chừng. Dòng này
// không được có thêm gì khác, vì mọi thứ còn lại của request có thể là bí mật.
func (s *Server) summarize(h func(*summaryWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sw := &summaryWriter{ResponseWriter: w, head: r.Method == http.MethodHead}
		start := time.Now()
		defer func() {
			if sw.skip {
				return
			}
			host := r.URL.Host
			if host == "" {
				host = r.Host
			}
			s.log.Info("request", "method", r.Method, "host", host, "status", sw.status,
				"bytes", sw.bytes, "duration", time.Since(start).Round(time.Millisecond))
		}()
		h(sw, r)
	}
}

// pickTransport chọn recorded nếu request được phép ghi. targets là các tên của nơi
// request thật sự tới.
func (s *Server) pickTransport(plain, recorded http.RoundTripper, r *http.Request, targets ...string) http.RoundTripper {
	// Header Host cũng được xét, vì server có thể phục vụ nhiều tên trên một địa chỉ.
	if s.never.Match(hostname(r.Host)) || matchAny(s.never, targets) ||
		s.only.Len() > 0 && !matchAny(s.only, targets) {
		return plain
	}
	return recorded
}

func matchAny(l upstream.HostList, hosts []string) bool {
	for _, h := range hosts {
		if l.Match(h) {
			return true
		}
	}
	return false
}

// hostname bỏ cổng và dấu ngoặc của địa chỉ IPv6.
func hostname(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.Trim(hostport, "[]")
}
