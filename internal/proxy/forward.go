package proxy

import (
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// ReverseProxy tự xóa các header này khỏi request; proxy debug phải giữ nguyên chúng.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

// forward chuyển tiếp một request có URL đầy đủ qua rt.
func (s *Server) forward(w *summaryWriter, r *http.Request, rt http.RoundTripper) {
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
			keepShape(w, r, resp)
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
	// Chưa hỗ trợ WebSocket, nên không chuyển yêu cầu nâng cấp giao thức.
	pr.Out.Header.Del("Connection")
	pr.Out.Header.Del("Upgrade")
	forwardTrailer(pr)
}

// droppedTrailers không được đi tiếp trong trailer: chúng chỉ có nghĩa với một chặng,
// hoặc điều khiển độ dài body. Proxy-Authorization là bí mật giữa client và proxy.
var droppedTrailers = []string{
	"Connection", "Content-Length", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// forwardTrailer chuyển trailer của request. net/http chỉ biết giá trị, và các trailer client
// không khai báo trước, khi đã đọc hết body; bản sao mà ReverseProxy tạo từ đầu không có chúng.
func forwardTrailer(pr *httputil.ProxyRequest) {
	switch {
	case pr.Out.Body == nil:
		return
	case pr.In.ProtoMajor == 2:
		if pr.In.Trailer == nil {
			return // net/http bỏ trailer HTTP/2 không được khai báo, nên sẽ không có gì thêm
		}
	case pr.In.ContentLength >= 0:
		return // với HTTP/1.1, chỉ body dạng chunked mới có trailer
	}
	// Map không nil thì Transport gửi những gì có trong đó sau body, kể cả tên chưa khai báo.
	out := make(http.Header)
	for name := range pr.In.Trailer {
		if keepTrailer(pr.In.Header, name) {
			out[name] = nil // Transport khai báo tên này trong header Trailer
		}
	}
	pr.Out.Trailer = out
	pr.Out.Body = &trailerBody{pr.Out.Body, func() {
		for name, v := range pr.In.Trailer {
			if keepTrailer(pr.In.Header, name) {
				out[name] = v
			}
		}
	}}
}

func keepTrailer(h http.Header, name string) bool {
	return !slices.Contains(droppedTrailers, http.CanonicalHeaderKey(name)) && !namedInConnection(h, name)
}

// trailerBody gọi atEOF trước khi báo EOF. Transport chỉ đọc trailer sau khi thấy EOF, trong
// cùng goroutine đang đọc body.
type trailerBody struct {
	io.ReadCloser
	atEOF func()
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.atEOF()
	}
	return n, err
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
