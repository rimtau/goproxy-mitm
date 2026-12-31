package proxy_test

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/proxy"
)

// Các test ở đây xét lúc response bắt đầu về client trong khi proxy chưa đọc xong body
// của request. Khi đó body không được bị đóng hay bị đọc mất.

// lateEOF giữ lần đọc body thứ hai trở đi cho tới khi release đóng. net/http luôn đọc thêm
// một lần sau khi đã đủ Content-Length, và lần đó có thể tới rất trễ khi CPU bận.
type lateEOF struct {
	release chan struct{}
	sent    chan struct{}   // đóng khi proxy đã xong với body của request
	errs    syncList[error] // lỗi khác EOF khi đọc body
}

func (l *lateEOF) Interrupt() {}

func (l *lateEOF) Wrap(next http.RoundTripper) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.WithContext(r.Context())
		r.Body = &lateEOFBody{ReadCloser: r.Body, l: l}
		return next.RoundTrip(r)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type lateEOFBody struct {
	io.ReadCloser
	l    *lateEOF
	read bool
}

func (b *lateEOFBody) Read(p []byte) (int, error) {
	if b.read {
		<-b.l.release
	}
	b.read = true
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.l.errs.add(err)
	}
	return n, err
}

func (b *lateEOFBody) Close() error {
	defer close(b.l.sent)
	return b.ReadCloser.Close()
}

// eachPath chạy test qua HTTP thường và qua HTTPS đã giải mã. base đứng trước path trong
// dòng đầu của request gửi trên c.
func eachPath(t *testing.T, test func(t *testing.T, start func(http.HandlerFunc, proxy.Recorder) (c net.Conn, base string))) {
	t.Run("http", func(t *testing.T) {
		test(t, func(h http.HandlerFunc, rec proxy.Recorder) (net.Conn, string) {
			srv := httptest.NewServer(h)
			t.Cleanup(srv.Close)
			return startProxy(t, options{recorder: rec}).dial(t), srv.URL
		})
	})
	t.Run("decrypted", func(t *testing.T) {
		test(t, func(h http.HandlerFunc, rec proxy.Recorder) (net.Conn, string) {
			real := newPKI(t)
			o := newOrigin(t, "", goodCert(t, real, targetName), h)
			e := startDecrypt(t, decryptOptions{real: real, recorder: rec})
			c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
			if err != nil {
				t.Fatal(err)
			}
			return c, ""
		})
	})
}

func TestLateRequestEOFKeepsResponse(t *testing.T) {
	first, rest := strings.Repeat("a", 64<<10), strings.Repeat("b", 1<<20)
	eachPath(t, func(t *testing.T, start func(http.HandlerFunc, proxy.Recorder) (net.Conn, string)) {
		l := &lateEOF{release: make(chan struct{}), sent: make(chan struct{})}
		c, base := start(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			io.WriteString(w, first)
			w.(http.Flusher).Flush()
			select {
			case <-l.sent:
			case <-time.After(wait):
				t.Error("the proxy never finished sending the request")
			}
			io.WriteString(w, rest)
		}, l)
		io.WriteString(c, "POST "+base+"/ HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		close(l.release) // response đã về tới client
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != first+rest {
			t.Errorf("got %d bytes, %v; want %d", len(body), err, len(first+rest))
		}
		for _, err := range l.errs.all() {
			t.Errorf("request body: %v", err)
		}
	})
}

// Server được phép trả lời trước khi nhận hết request. Phần còn lại vẫn phải tới server.
func TestEarlyResponseKeepsUpload(t *testing.T) {
	for _, size := range []int{1 << 10, 1 << 20} {
		for _, chunked := range []bool{false, true} {
			name := map[bool]string{false: "length", true: "chunked"}[chunked] + "/" + map[bool]string{false: "1KiB", true: "1MiB"}[size > 1<<10]
			t.Run(name, func(t *testing.T) {
				eachPath(t, func(t *testing.T, start func(http.HandlerFunc, proxy.Recorder) (net.Conn, string)) {
					c, base := start(func(w http.ResponseWriter, r *http.Request) {
						http.NewResponseController(w).EnableFullDuplex()
						io.WriteString(w, "start ")
						w.(http.Flusher).Flush()
						n, err := io.Copy(io.Discard, r.Body)
						if err != nil || n != int64(size) {
							t.Errorf("server got %d bytes, %v; want %d", n, err, size)
							return
						}
						io.WriteString(w, "all")
					}, nil)
					c.SetDeadline(time.Now().Add(wait))
					half := strings.Repeat("u", size/2)
					head, part, end := "Content-Length: "+strconv.Itoa(size), half, ""
					if chunked {
						head, part, end = "Transfer-Encoding: chunked", strconv.FormatInt(int64(size/2), 16)+"\r\n"+half+"\r\n", "0\r\n\r\n"
					}
					io.WriteString(c, "POST "+base+"/ HTTP/1.1\r\nHost: x\r\n"+head+"\r\n\r\n"+part)
					resp, err := http.ReadResponse(bufio.NewReader(c), nil)
					if err != nil {
						t.Fatalf("no early response: %v", err)
					}
					if _, err := io.WriteString(c, part+end); err != nil {
						t.Fatalf("upload: %v", err)
					}
					if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "start all" {
						t.Errorf("got %q, %v", body, err)
					}
				})
			})
		}
	}
}
