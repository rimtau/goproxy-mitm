package proxy

import (
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// ReverseProxy tự xóa các header này khỏi request; proxy debug phải giữ nguyên chúng.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

// forward chuyển tiếp một request có URL đầy đủ qua rt.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, rt http.RoundTripper) {
	rp := httputil.ReverseProxy{
		Rewrite:       restoreRequest,
		Transport:     rt,
		FlushInterval: -1,                         // đẩy dữ liệu ngay, cần cho SSE
		ErrorLog:      log.New(io.Discard, "", 0), // có thể chép lại dữ liệu server gửi; xem reportBody
		ErrorHandler:  s.upstreamError,
		ModifyResponse: func(resp *http.Response) error {
			// Mặc định net/http đọc bỏ rồi đóng body của request ngay khi response bắt đầu
			// được gửi. Transport có thể còn đang đọc body đó, và khi đọc lỗi nó cắt luôn
			// kết nối tới server, làm response bị đứt.
			http.NewResponseController(w).EnableFullDuplex()
			// Giá trị nil ngăn net/http tự thêm header mà server không gửi.
			for _, h := range []string{"Date", "Content-Type"} {
				if _, ok := resp.Header[h]; !ok {
					w.Header()[h] = nil
				}
			}
			resp.Body = &reportBody{resp.Body, func(err error) {
				if r.Context().Err() == nil {
					s.log.Warn("response interrupted", "method", r.Method, "host", r.URL.Host,
						"status", resp.StatusCode, "err", "server: "+upstream.Reason(err))
				}
			}}
			return nil
		},
	}
	rp.ServeHTTP(w, r)
}

// reportBody báo lỗi khi đọc body của response, trừ EOF.
type reportBody struct {
	io.ReadCloser
	report func(error)
}

func (b *reportBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && b.report != nil {
		b.report(err)
		b.report = nil
	}
	return n, err
}

// restoreRequest hoàn lại những gì ReverseProxy đã sửa ngoài hop-by-hop header.
func restoreRequest(pr *httputil.ProxyRequest) {
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	for _, h := range forwardingHeaders {
		if v, ok := pr.In.Header[h]; ok && !namedInConnection(pr.In.Header, h) {
			pr.Out.Header[h] = v
		}
	}
	// v0.1 chưa hỗ trợ WebSocket, nên không chuyển yêu cầu nâng cấp giao thức.
	pr.Out.Header.Del("Connection")
	pr.Out.Header.Del("Upgrade")
}

// namedInConnection cho biết header Connection có khai báo name là hop-by-hop không.
func namedInConnection(h http.Header, name string) bool {
	for _, v := range h["Connection"] {
		for token := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), name) {
				return true
			}
		}
	}
	return false
}
