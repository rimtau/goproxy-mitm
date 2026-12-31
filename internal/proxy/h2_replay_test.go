package proxy_test

import (
	"crypto/tls"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Cách server HTTP/2 giả bỏ dở request có marker.
const (
	cutRefused    = "REFUSED_STREAM"
	cutReset      = "RST_STREAM INTERNAL_ERROR"
	cutCancel     = "RST_STREAM CANCEL"
	cutGoAway     = "GOAWAY không tính request này"
	cutGoAwayCode = "GOAWAY có mã lỗi, không tính request này"
	cutGoAwayLast = "GOAWAY có tính request này, rồi đóng"
)

// unprocessed là các cách mà server báo chắc chắn chưa xử lý request.
var unprocessed = map[string]bool{cutRefused: true, cutGoAway: true, cutGoAwayCode: true}

// h2breaker trả lời mọi request, trừ request có marker nếu kết nối đã được dùng. Với always,
// nó bỏ dở cả trên kết nối mới. Nó bỏ dở tối đa limit lần.
type h2breaker struct {
	*httpOrigin
	seen, cuts atomic.Int64 // số lần nhận được request có marker; số lần bỏ dở
}

func newH2Breaker(t *testing.T, cert tls.Certificate, cut string, always bool, limit int64) *h2breaker {
	b := &h2breaker{}
	b.httpOrigin = h2Origin(t, cert, nil, func(p *h2peer) {
		used, last := false, uint32(0)
		var marked uint32
		for {
			f, err := p.next()
			if err != nil {
				return
			}
			if f.kind == frameHeaders && strings.Contains(f.get(":path"), marker) {
				b.seen.Add(1)
				if (used || always) && b.cuts.Load() < limit {
					marked = f.stream
				}
			}
			now := f.end()
			switch cut {
			case cutHeader:
				now = now || f.kind == frameHeaders
			case cutMidBody:
				now = now || f.kind == frameData
			}
			if !now {
				continue
			}
			if f.stream != marked {
				if cut == cutBefore {
					p.awaitAck()
				}
				p.headers(f.stream, true, ":status", "200")
				used, last = true, f.stream
				if cut == cutBefore {
					return
				}
				continue
			}
			b.cuts.Add(1)
			marked = 0
			switch cut {
			case cutRefused:
				p.reset(f.stream, codeRefused)
			case cutReset:
				p.reset(f.stream, codeInternal)
			case cutCancel:
				p.reset(f.stream, codeCancel)
			case cutGoAway:
				p.goAway(last, codeNone)
			case cutGoAwayCode:
				p.goAway(last, codeCalm)
			case cutGoAwayLast:
				p.goAway(f.stream, codeNone)
				return
			default:
				return
			}
		}
	})
	return b
}

// sendH2 gửi r trên stream id và trả về status cùng body.
func (r replayRequest) sendH2(t *testing.T, c *h2peer, id uint32) (int, string) {
	t.Helper()
	var kv []string
	for line := range strings.SplitSeq(strings.TrimSpace(r.header), "\r\n") {
		if name, value, ok := strings.Cut(line, ": "); ok && name != "Transfer-Encoding" {
			kv = append(kv, strings.ToLower(name), value)
		}
	}
	c.request(id, r.body == "", r.method, marker, kv...)
	if r.body != "" {
		c.data(id, true, strings.Repeat("b", 40))
	}
	reply := c.wait(t, id)
	return reply.status(), reply.body.String()
}

// send gửi một request làm nóng kết nối rồi gửi r, bằng HTTP/1.1 hoặc HTTP/2.
func (r replayRequest) send(t *testing.T, e *decryptEnv, client, addr string, warm bool) (int, string) {
	t.Helper()
	if client == "h1" {
		c := e.open(t, addr, targetName)
		if warm {
			if resp, body := c.do(t, "GET /warm HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 {
				t.Fatalf("warm-up: %d %q", resp.StatusCode, body)
			}
		}
		resp, body := c.do(t, r.raw(""))
		return resp.StatusCode, body
	}
	c := e.h2raw(t, addr, targetName)
	if warm {
		c.request(1, true, "GET", "/warm")
		if w := c.wait(t, 1); w.status() != 200 {
			t.Fatalf("warm-up: %s", w)
		}
	}
	return r.sendH2(t, c, 3)
}

const (
	notAgain     = "not sent again"
	notProcessed = "server did not process the request"
)

// checkReason xem lý do trong 502: luôn nói request không được gửi lại, và chỉ nói server
// chưa xử lý khi điều đó chắc chắn.
func checkReason(t *testing.T, r replayRequest, body string, certain bool) {
	t.Helper()
	if r.method == "HEAD" {
		return
	}
	if !strings.Contains(body, notAgain) {
		t.Errorf("reason does not say the request was not sent again: %q", body)
	}
	if strings.Contains(body, notProcessed) != certain {
		t.Errorf("reason says the server did not process the request = %v, want %v: %q", !certain, certain, body)
	}
}

// Server HTTP/2 bỏ dở request trên kết nối đã dùng: chỉ GET và HEAD được gửi lại, một lần.
func TestHTTP2RequestIsNotReplayed(t *testing.T) {
	real := newPKI(t)
	cert := goodCert(t, real, targetName)
	cuts := []string{cutBefore, cutHeader, cutFullBody, cutRefused, cutReset, cutCancel, cutGoAway, cutGoAwayCode, cutGoAwayLast}
	for _, client := range []string{"h1", "h2"} {
		for _, r := range replayRequests {
			all := cuts
			if r.body != "" {
				all = append(all[:len(all):len(all)], cutMidBody)
			}
			for _, cut := range all {
				t.Run(client+"/"+r.name+"/"+cut, func(t *testing.T) {
					b := newH2Breaker(t, cert, cut, false, 1)
					e := startDecrypt(t, decryptOptions{real: real})
					status, body := r.send(t, e, client, b.named(), true)
					seen := b.seen.Load()
					switch {
					case cut == cutBefore:
						// Proxy có thể kịp thấy kết nối đã đóng và mở kết nối mới; cả hai đều đúng.
						if seen > 1 || status != 200 && status != 502 {
							t.Errorf("got %d %q, server saw it %d times", status, body, seen)
						}
					case r.retry:
						if status != 200 || seen != 2 {
							t.Errorf("got %d %q, server saw it %d times; want 200, twice", status, body, seen)
						}
					default:
						if status != 502 || seen != 1 {
							t.Errorf("got %d %q, server saw it %d times; want 502, once", status, body, seen)
						}
						checkReason(t, r, body, unprocessed[cut])
					}
					if strings.Contains(e.log.String(), marker) {
						t.Error("path in log")
					}
				})
			}
		}
	}
}

// Kết nối mới mà server đã bỏ dở request đầu tiên: không gửi lại, kể cả GET.
func TestHTTP2FirstRequestIsNotReplayed(t *testing.T) {
	real := newPKI(t)
	cert := goodCert(t, real, targetName)
	for _, r := range []replayRequest{replayRequests[0], replayRequests[7]} { // GET và POST rỗng
		for _, cut := range []string{cutHeader, cutRefused, cutReset, cutGoAway, cutGoAwayCode} {
			t.Run(r.name+"/"+cut, func(t *testing.T) {
				b := newH2Breaker(t, cert, cut, true, 100)
				e := startDecrypt(t, decryptOptions{real: real})
				status, body := r.send(t, e, "h2", b.named(), false)
				if seen := b.seen.Load(); status != 502 || seen != 1 {
					t.Errorf("got %d %q, server saw it %d times; want 502, once", status, body, seen)
				}
				checkReason(t, r, body, unprocessed[cut])
			})
		}
	}
}

// Server cứ từ chối mãi: GET được gửi tối đa hai lần.
func TestHTTP2GetIsRetriedAtMostOnce(t *testing.T) {
	real := newPKI(t)
	cert := goodCert(t, real, targetName)
	for _, cut := range []string{cutHeader, cutRefused, cutReset, cutGoAway, cutGoAwayCode} {
		t.Run(cut, func(t *testing.T) {
			b := newH2Breaker(t, cert, cut, true, 100)
			// Kết nối đầu trả lời /warm bình thường, nên lần gửi đầu là trên kết nối dùng lại.
			e := startDecrypt(t, decryptOptions{real: real})
			status, body := replayRequests[0].send(t, e, "h2", b.named(), true)
			if seen := b.seen.Load(); status != 502 || seen != 2 {
				t.Errorf("got %d %q, server saw it %d times; want 502, twice", status, body, seen)
			}
			checkReason(t, replayRequests[0], body, unprocessed[cut])
		})
	}
}

// Client HTTP/2 với server HTTP/1.1 ngắt kết nối giữa chừng.
func TestHTTP2ClientHTTP1ServerIsNotReplayed(t *testing.T) {
	real := newPKI(t)
	cert := goodCert(t, real, targetName)
	for _, r := range replayRequests {
		for _, cut := range replayCuts(r) {
			t.Run(r.name+"/"+cut, func(t *testing.T) {
				b := newBreaker(t, &cert, cut, false)
				e := startDecrypt(t, decryptOptions{real: real})
				c := e.h2raw(t, net.JoinHostPort(targetName, b.port), targetName)
				checkReplay(t, b, r, func(kind string) (int, string) {
					if kind == "" {
						return r.sendH2(t, c, 3)
					}
					c.request(1, true, "GET", "/warm")
					w := c.wait(t, 1)
					return w.status(), w.body.String()
				}, e.log)
			})
		}
	}
}

// Sau GOAWAY, stream server còn nhận chạy tới hết, và stream mới đi trên kết nối mới. POST
// chưa gửi byte nào thì được đi trên kết nối mới, không bị trả 502.
func TestHTTP2GoAwayIsGraceful(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	release := make(chan struct{})
	o := h2Origin(t, cert, nil, func(p *h2peer) {
		for {
			f, err := p.next()
			if err != nil {
				return
			}
			if f.get(":path") != "/old" {
				if f.end() {
					p.headers(f.stream, true, ":status", "204")
				}
				continue
			}
			p.headers(f.stream, false, ":status", "200")
			p.goAway(f.stream, codeNone)
			go func() {
				<-release
				p.data(f.stream, true, "finished")
			}()
		}
	})
	c := e.h2raw(t, o.named(), targetName)
	c.request(1, true, "GET", "/old")
	if err := c.until(func() bool { return c.stream(1).headers == 1 }); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // để GOAWAY tới nơi
	for i := 1; i <= 5; i++ {
		c.request(odd(i), true, "POST", "/new")
		if r := c.wait(t, odd(i)); r.status() != 204 {
			t.Errorf("new stream: %s", r)
		}
	}
	close(release)
	if r := c.wait(t, 1); r.status() != 200 || r.body.String() != "finished" || r.reset {
		t.Errorf("old stream: %s", r)
	}
	if n := o.conns.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}
