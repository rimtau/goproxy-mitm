package proxy_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// Thời điểm server giả ngắt kết nối dùng lại.
const (
	cutBefore   = "ngay trước request"
	cutHeader   = "sau header"
	cutMidBody  = "giữa body"
	cutFullBody = "sau khi nhận đủ"
	cutResponse = "giữa response"
)

const marker = "/mark-51"

// breaker là server trả lời /warm, rồi ngắt kết nối ở request có marker nếu kết nối đó
// đã từng được dùng. Với always, nó ngắt cả trên kết nối mới.
type breaker struct {
	addr, port string
	cut        string
	always     bool
	seen       atomic.Int64 // số lần nhận được header của request có marker
	conns      atomic.Int64
}

func newBreaker(t *testing.T, cert *tls.Certificate, cut string, always bool) *breaker {
	b := &breaker{cut: cut, always: always}
	b.addr = tcpServer(t, func(raw *net.TCPConn) {
		b.conns.Add(1)
		var c net.Conn = raw
		if cert != nil {
			c = tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{*cert}})
		}
		b.serve(c)
	})
	_, b.port, _ = net.SplitHostPort(b.addr)
	return b
}

func (b *breaker) serve(c net.Conn) {
	br := bufio.NewReader(c)
	for used := false; ; used = true {
		var head strings.Builder
		for !strings.HasSuffix(head.String(), "\r\n\r\n") {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
		}
		h := head.String()
		first, _, _ := strings.Cut(h, "\r\n")
		if strings.Contains(first, marker) {
			b.seen.Add(1)
			if used || b.always {
				switch b.cut {
				case cutMidBody:
					io.CopyN(io.Discard, br, 10)
				case cutFullBody:
					readRequestBody(br, h)
				case cutResponse:
					readRequestBody(br, h)
					io.WriteString(c, "HTTP/1.1 2")
				}
				return
			}
		}
		readRequestBody(br, h)
		reply := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
		if !strings.HasPrefix(first, "HEAD ") {
			reply += "ok"
		}
		io.WriteString(c, reply)
		if b.cut == cutBefore {
			return
		}
	}
}

func readRequestBody(br *bufio.Reader, header string) {
	lower := strings.ToLower(header)
	if strings.Contains(lower, "transfer-encoding: chunked") {
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "0\r\n" {
				br.ReadString('\n')
				return
			}
		}
	}
	if _, rest, ok := strings.Cut(lower, "content-length: "); ok {
		var n int64
		fmt.Sscan(rest, &n)
		io.CopyN(io.Discard, br, n)
	}
}

type replayRequest struct {
	name, method, header, body string
	retry                      bool // được gửi lại một lần
}

var replayRequests = []replayRequest{
	{"GET", "GET", "", "", true},
	{"HEAD", "HEAD", "", "", true},
	{"GET có body", "GET", "Content-Length: 40\r\n", strings.Repeat("b", 40), false},
	{"OPTIONS", "OPTIONS", "", "", false},
	{"TRACE", "TRACE", "", "", false},
	{"DELETE", "DELETE", "", "", false},
	{"DELETE có Idempotency-Key", "DELETE", "Idempotency-Key: k\r\n", "", false},
	{"POST rỗng", "POST", "Content-Length: 0\r\n", "", false},
	{"POST rỗng có Idempotency-Key", "POST", "Idempotency-Key: k\r\nContent-Length: 0\r\n", "", false},
	{"PUT rỗng có X-Idempotency-Key", "PUT", "X-Idempotency-Key: k\r\nContent-Length: 0\r\n", "", false},
	{"PATCH rỗng", "PATCH", "Content-Length: 0\r\n", "", false},
	{"POST", "POST", "Content-Length: 40\r\n", strings.Repeat("b", 40), false},
	{"PUT có Idempotency-Key", "PUT", "Idempotency-Key: k\r\nContent-Length: 40\r\n", strings.Repeat("b", 40), false},
	{"POST chunked", "POST", "Transfer-Encoding: chunked\r\n", "28\r\n" + strings.Repeat("b", 40) + "\r\n0\r\n\r\n", false},
}

func (r replayRequest) raw(base string) string {
	return r.method + " " + base + marker + " HTTP/1.1\r\nHost: x\r\n" + r.header + "\r\n" + r.body
}

// checkReplay gửi r sau khi kết nối ra ngoài đã được dùng một lần, và đếm số lần server thấy nó.
func checkReplay(t *testing.T, b *breaker, r replayRequest, send func(string) (int, string), log fmt.Stringer) {
	t.Helper()
	if status, body := send("GET "); status != 200 {
		t.Fatalf("warm-up: %d %q", status, body)
	}
	status, body := send("")
	seen := b.seen.Load()
	switch {
	case b.cut == cutBefore:
		// Proxy có thể kịp thấy kết nối đã đóng và mở kết nối mới; cả hai đều đúng.
		if seen > 1 || status != 200 && status != 502 {
			t.Errorf("got %d %q, server saw it %d times", status, body, seen)
		}
	case b.cut == cutResponse:
		if status != 502 || seen != 1 {
			t.Errorf("got %d %q, server saw it %d times; want 502, once", status, body, seen)
		}
	case r.retry:
		// Đối chứng: kết nối thật sự đã được dùng lại rồi đứt.
		if status != 200 || seen != 2 || b.conns.Load() != 2 {
			t.Errorf("got %d %q, server saw it %d times on %d connections; want 200, twice, 2", status, body, seen, b.conns.Load())
		}
	default:
		if status != 502 || seen != 1 || b.conns.Load() != 1 {
			t.Errorf("got %d %q, server saw it %d times on %d connections; want 502, once, 1", status, body, seen, b.conns.Load())
		}
		if r.method != "HEAD" && !strings.Contains(body, "not sent again") {
			t.Errorf("reason does not say the request was not sent again: %q", body)
		}
		if strings.Contains(log.String(), marker) {
			t.Error("path in log")
		}
	}
}

func replayCuts(r replayRequest) []string {
	cuts := []string{cutBefore, cutHeader, cutFullBody, cutResponse}
	if r.body != "" {
		cuts = append(cuts, cutMidBody)
	}
	return cuts
}

func TestDecryptedRequestIsNotReplayed(t *testing.T) {
	real := newPKI(t)
	cert := goodCert(t, real, targetName)
	for _, tc := range egressCases {
		if tc.auth {
			continue
		}
		for _, r := range replayRequests {
			for _, cut := range replayCuts(r) {
				t.Run(tc.String()+"/"+r.name+"/"+cut, func(t *testing.T) {
					b := newBreaker(t, &cert, cut, false)
					opt := decryptOptions{real: real}
					px := tc.start(t, &opt, false)
					e := startDecrypt(t, opt)
					c := e.open(t, net.JoinHostPort(targetName, b.port), targetName)
					checkReplay(t, b, r, func(kind string) (int, string) {
						req := r.raw("")
						if kind != "" {
							req = "GET /warm HTTP/1.1\r\nHost: x\r\n\r\n"
						}
						resp, body := c.do(t, req)
						return resp.StatusCode, body
					}, e.log)
					if px != nil {
						for _, d := range e.dials.all() {
							if d != px.addr {
								t.Errorf("direct connection to %s", d)
							}
						}
					}
				})
			}
		}
	}
}

// HTTP thường theo cùng quy tắc. Với "http", server giả đóng vai chính upstream.
func TestPlainRequestIsNotReplayed(t *testing.T) {
	for _, kind := range []string{"direct", "http", "socks5h"} {
		for _, r := range replayRequests {
			for _, cut := range replayCuts(r) {
				t.Run(kind+"/"+r.name+"/"+cut, func(t *testing.T) {
					b := newBreaker(t, nil, cut, false)
					e := startPlainVia(t, kind, b)
					base := "http://" + net.JoinHostPort(targetName, b.port)
					c := e.dial(t)
					br := bufio.NewReader(c)
					checkReplay(t, b, r, func(kind string) (int, string) {
						req := r.raw(base)
						if kind != "" {
							req = "GET " + base + "/warm HTTP/1.1\r\nHost: x\r\n\r\n"
						}
						resp, body := do(t, c, br, req)
						return resp.StatusCode, body
					}, e.log)
				})
			}
		}
	}
}

func startPlainVia(t *testing.T, kind string, b *breaker) *env {
	t.Helper()
	switch kind {
	case "direct":
		return startVia(t, upstream.Options{}, nil)
	case "http":
		return startVia(t, upstream.Options{}, nil, upstream.Proxy{Name: "px", Scheme: "http", Addr: b.addr})
	}
	return startVia(t, upstream.Options{}, nil, (&fakeProxy{scheme: kind}).start(t).upstream("px"))
}

// Pool của upstream http:// có thể giữ nhiều kết nối rảnh cùng hỏng một lúc. GET vẫn chỉ
// được gửi lại một lần.
func TestGetIsRetriedAtMostOnce(t *testing.T) {
	const idle = 6
	b := newBreaker(t, nil, cutHeader, true)
	e := startPlainVia(t, "http", b)
	base := "http://" + net.JoinHostPort(targetName, b.port)

	// Giữ idle request chạy cùng lúc để pool có idle kết nối.
	hold := make(chan struct{})
	var wg sync.WaitGroup
	for range idle {
		c := e.dial(t)
		br := bufio.NewReader(c)
		wg.Go(func() {
			// Body chưa gửi xong nên request còn chiếm kết nối của nó.
			io.WriteString(c, "POST "+base+"/warm HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n")
			<-hold
			io.WriteString(c, "x")
			if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
				t.Errorf("warm-up: %q, %v", line, err)
			}
		})
	}
	deadline := time.Now().Add(wait)
	for b.conns.Load() < idle && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(hold)
	wg.Wait()
	if n := b.conns.Load(); n != idle {
		t.Fatalf("%d warm connections, want %d", n, idle)
	}

	c := e.dial(t)
	resp, body := do(t, c, bufio.NewReader(c), "GET "+base+marker+" HTTP/1.1\r\nHost: x\r\n\r\n")
	if n := b.seen.Load(); resp.StatusCode != 502 || n != 2 {
		t.Errorf("got %d %q, server saw GET %d times; want 502, twice", resp.StatusCode, body, n)
	}
}
