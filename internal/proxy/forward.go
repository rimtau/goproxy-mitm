package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"
)

// ReverseProxy tự xóa các header này khỏi request; proxy debug phải giữ nguyên chúng.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

// forward chuyển tiếp một request HTTP thường.
func (s *Server) forward(w http.ResponseWriter, r *http.Request) {
	rp := httputil.ReverseProxy{
		Rewrite:       restoreRequest,
		Transport:     s.upstream,
		FlushInterval: -1, // đẩy dữ liệu ngay, cần cho SSE
		ErrorLog:      slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
		ErrorHandler:  s.upstreamError,
		ModifyResponse: func(resp *http.Response) error {
			// Giá trị nil ngăn net/http tự thêm header mà server không gửi.
			for _, h := range []string{"Date", "Content-Type"} {
				if _, ok := resp.Header[h]; !ok {
					w.Header()[h] = nil
				}
			}
			return nil
		},
	}
	rp.ServeHTTP(w, r)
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
