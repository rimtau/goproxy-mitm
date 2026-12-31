package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTP2StreamLimitIsAdvertised(t *testing.T) {
	for _, noReuse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reuse=%v", !noReuse), func(t *testing.T) {
			limit := map[bool]int{false: 100, true: 32}[noReuse]
			real := newPKI(t)
			release := make(chan struct{})
			o := newProtoOrigin(t, goodCert(t, real, targetName), "h1", nil, func(w http.ResponseWriter, r *http.Request) { <-release })
			opt := decryptOptions{real: real}
			egressCase{scheme: "http"}.start(t, &opt, noReuse)
			e := startDecrypt(t, opt)
			c := e.h2raw(t, o.named(), targetName)
			for i := range limit + 1 {
				c.request(odd(i), true, "GET", "/")
			}
			// Stream vượt giới hạn bị từ chối, các stream khác vẫn chạy.
			if r := c.wait(t, odd(limit)); !r.reset || r.code != codeRefused && r.code != 1 {
				t.Errorf("stream over the limit: %s", r)
			}
			if got := c.settings[settingStreams]; got != uint32(limit) {
				t.Errorf("SETTINGS_MAX_CONCURRENT_STREAMS = %d, want %d", got, limit)
			}
			close(release)
			for i := range limit {
				if r := c.wait(t, odd(i)); r.status() != 200 {
					t.Fatalf("stream %d: %s", odd(i), r)
				}
			}
		})
	}
}

func TestHTTP2RequestHeaderLimit(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := newProtoOrigin(t, cert, "h1", nil, okHandler)
	c := e.h2raw(t, o.named(), targetName)
	big := func(n int) (kv []string) {
		for i := range n >> 13 {
			kv = append(kv, fmt.Sprintf("x-h%d", i), strings.Repeat("0", 8<<10))
		}
		return kv
	}
	c.request(1, true, "GET", "/", big(900<<10)...)
	if r := c.wait(t, 1); r.status() != 200 {
		t.Errorf("900 KiB: %s", r)
	}
	c.request(3, true, "GET", "/", big(1<<20)...)
	if r := c.wait(t, 3); r.status() != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("1 MiB and names: %s, want 431", r)
	}
	// Vượt xa giới hạn thì net/http cắt kết nối thay vì đọc tiếp.
	c.request(5, true, "GET", "/", big(2<<20)...)
	if err := c.until(func() bool { return c.stream(5).done }); err == nil {
		t.Errorf("2 MiB: %s, want the connection to close", c.stream(5))
	}
	if n := o.reqs.Load(); n != 1 {
		t.Errorf("server saw %d requests, want 1", n)
	}
}

func TestResponseHeaderLimit(t *testing.T) {
	for _, combo := range combos {
		t.Run(combo[0]+" "+combo[1], func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			o := newProtoOrigin(t, cert, combo[1], nil, func(w http.ResponseWriter, r *http.Request) {
				var kib int
				fmt.Sscanf(r.URL.Path, "/%d", &kib)
				for i := range kib {
					w.Header().Set(fmt.Sprintf("X-H%d", i), strings.Repeat("~", 1<<10))
				}
			})
			c, tr := e.speaking(t, combo[0])
			tr.MaxResponseHeaderBytes = 4 << 20
			if s := statusOf(c.Get(o.url() + "/1200")); !strings.HasPrefix(s, "502") {
				t.Errorf("1.2 MiB: %.100s", s)
			}
			if s := statusOf(c.Get(o.url() + "/800")); !strings.HasPrefix(s, "200") {
				t.Errorf("800 KiB: %.100s", s)
			}
		})
	}
}

const tooFast = "client cancels requests too quickly"

// Client mở rồi hủy stream liên tục bị cắt, kèm đúng một cảnh báo. Client khác không sao.
func TestHTTP2RapidCancelIsCut(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := newProtoOrigin(t, cert, "h2", nil, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	c := e.h2raw(t, o.named(), targetName)
	c.SetDeadline(time.Now().Add(wait))
	closed := make(chan error, 1)
	go func() { closed <- c.until(func() bool { return false }) }()
	go func() {
		for i := range 5000 {
			if c.request(odd(i), true, "GET", "/") != nil || c.reset(odd(i), codeCancel) != nil {
				return
			}
		}
	}()
	if err := recv(t, closed, "the proxy to close the connection"); isTimeout(err) {
		t.Fatal("connection stayed open")
	}
	e.waitLog(t, "WARN", tooFast, "host="+targetName)
	time.Sleep(50 * time.Millisecond)
	if n := e.countLog(tooFast); n != 1 {
		t.Errorf("%d warnings, want 1", n)
	}
	d := e.h2raw(t, o.named(), targetName)
	d.request(1, true, "GET", "/")
	d.reset(1, codeCancel)
	d.send(framePing, 0, 0, make([]byte, 8))
	if f, err := d.next(); err != nil {
		t.Errorf("a new connection does not work: %v, %v", f, err)
	}
}

// Đóng tab của trình duyệt có thể hủy 100 request cùng lúc; đó không phải là tấn công.
func TestHTTP2CancelManyAtOnce(t *testing.T) {
	const n = 100
	e, cert := h2setup(t, decryptOptions{})
	var in atomic.Int64
	o := newProtoOrigin(t, cert, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wait" {
			in.Add(1)
			<-r.Context().Done()
			in.Add(-1)
		}
	})
	c := e.h2raw(t, o.named(), targetName)
	for i := range n {
		c.request(odd(i), true, "GET", "/wait")
	}
	eventually(t, "all requests", func() bool { return in.Load() == n })
	for i := range n {
		c.reset(odd(i), codeCancel)
	}
	eventually(t, "the server to see all cancels", func() bool { return in.Load() == 0 })
	c.request(odd(n), true, "GET", "/")
	if r := c.wait(t, odd(n)); r.status() != 200 {
		t.Error(r)
	}
	if e.countLog(tooFast) != 0 {
		t.Error("the client was reported as cancelling too quickly")
	}
}

// Giới hạn hủy chỉ tính stream do client hủy. Server, upstream hay proxy kết thúc 500 stream
// liên tiếp thì kết nối client vẫn mở.
func TestHTTP2ServerCancelsDoNotCount(t *testing.T) {
	const n = 500
	for _, tc := range []struct{ name, path string }{
		{"server hủy trước khi trả lời", "/before"},
		{"server hủy giữa response", "/during"},
		{"proxy trả 421", ""},
		{"xen kẽ", "mix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			o := h2Origin(t, cert, nil, func(p *h2peer) {
				for {
					f, err := p.next()
					if err != nil {
						return
					}
					switch f.get(":path") {
					case "/before":
						p.reset(f.stream, codeCancel)
					case "/during":
						p.headers(f.stream, false, ":status", "200")
						p.data(f.stream, false, "part")
						p.reset(f.stream, codeInternal)
					case "/ok":
						p.headers(f.stream, true, ":status", "200")
					}
				}
			})
			c := e.h2raw(t, o.named(), targetName)
			c.SetDeadline(time.Now().Add(6 * wait))
			for i := range n {
				path := tc.path
				if path == "mix" {
					path = []string{"/before", "/during"}[i%2]
				}
				if path == "" {
					c.headers(odd(i), true, ":method", "GET", ":scheme", "https", ":authority", "other.test", ":path", "/")
				} else {
					c.request(odd(i), true, "GET", path)
				}
				r := c.wait(t, odd(i))
				if want := map[string]int{"/before": 502, "/during": 200, "": 421}[path]; r.status() != want || (path == "/during") != r.reset {
					t.Fatalf("stream %d: %s", i, r)
				}
			}
			c.request(odd(n), true, "GET", "/ok")
			if r := c.wait(t, odd(n)); r.status() != 200 {
				t.Error(r)
			}
			if e.countLog(tooFast) != 0 {
				t.Error("streams that the client did not cancel were counted")
			}
		})
	}
}

// warm gửi một request để client có sẵn một kết nối HTTP/2, và trả về số kết nối client đã mở.
// Không có nó, client của Go mở nhiều kết nối cho các request đầu tiên chạy cùng lúc.
func warm(t *testing.T, c *http.Client, tr *http.Transport, o *protoOrigin) *atomic.Int64 {
	t.Helper()
	c.Timeout = 0 // stream nghẽn không được tự hết hạn và nhường chỗ
	opened := new(atomic.Int64)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		opened.Add(1)
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	if s := statusOf(c.Get(o.url() + "/warm")); !strings.HasPrefix(s, "200") {
		t.Fatal(s)
	}
	return opened
}

// 99 stream bị nghẽn, stream còn lại vẫn phải chạy hết.
func TestHTTP2StalledStreamsDoNotBlockOthers(t *testing.T) {
	const stalled, chunk, big = 99, 2 << 20, 4 << 20
	for _, server := range []string{"h1", "h2"} {
		roomy := &http.HTTP2Config{MaxConcurrentStreams: 200, MaxReceiveBufferPerConnection: 256 << 20, MaxReceiveBufferPerStream: 64 << 10}
		t.Run("tải lên, server "+server, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			var in atomic.Int64
			release := make(chan struct{})
			o := newProtoOrigin(t, cert, server, roomy, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					return
				}
				if r.URL.Path == "/stall" {
					in.Add(1)
					<-release
					return
				}
				n, _ := io.Copy(io.Discard, r.Body)
				fmt.Fprint(w, n)
			})
			c, tr := e.speaking(t, "h2")
			tr.HTTP2 = &http.HTTP2Config{StrictMaxConcurrentRequests: true}
			opened := warm(t, c, tr, o) // từ đây mọi stream đi trên cùng một kết nối
			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			for range stalled {
				wg.Go(func() {
					req, _ := http.NewRequestWithContext(ctx, "POST", o.url()+"/stall", io.LimitReader(zeros{}, chunk))
					if resp, err := c.Do(req); err == nil {
						resp.Body.Close()
					}
				})
			}
			for deadline := time.Now().Add(6 * wait); in.Load() < stalled; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("server saw %d stalled uploads, want %d", in.Load(), stalled)
				}
			}
			time.Sleep(100 * time.Millisecond) // để các stream gửi tới khi hết window
			quick, stop := context.WithTimeout(t.Context(), 4*wait)
			defer stop()
			req, _ := http.NewRequestWithContext(quick, "POST", o.url()+"/", io.LimitReader(zeros{}, big))
			if s := statusOf(c.Do(req)); s != fmt.Sprintf("200 %d <nil>", big) {
				t.Errorf("the free stream: %s", s)
			}
			if n := opened.Load(); n != 1 {
				t.Errorf("client opened %d connections, want 1", n)
			}
			cancel()
			close(release)
			wg.Wait()
		})
		t.Run("tải xuống, server "+server, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			o := newProtoOrigin(t, cert, server, roomy, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/warm" {
					io.CopyN(w, zeros{}, big)
				}
			})
			c, tr := e.speaking(t, "h2")
			tr.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerConnection: 256 << 20, MaxReceiveBufferPerStream: 64 << 10}
			opened := warm(t, c, tr, o)
			var open syncList[io.Closer]
			together(stalled, func(int) string {
				resp, err := c.Get(o.url())
				if err != nil {
					t.Error(err)
					return ""
				}
				open.add(resp.Body)
				return ""
			})
			time.Sleep(100 * time.Millisecond)
			quick, stop := context.WithTimeout(t.Context(), 4*wait)
			defer stop()
			req, _ := http.NewRequestWithContext(quick, "GET", o.url(), nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := io.Copy(io.Discard, resp.Body); n != big || err != nil {
				t.Errorf("the free stream got %d bytes, %v", n, err)
			}
			if n := opened.Load(); n != 1 {
				t.Errorf("client opened %d connections, want 1", n)
			}
			for _, b := range open.all() {
				b.Close()
			}
		})
	}
}

// Một cuộc gọi gRPC hai chiều: mỗi tin nhắn đi và về ngay, kết thúc bằng trailer.
func TestHTTP2GRPCBidi(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	var te syncList[string]
	o := newProtoOrigin(t, cert, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		te.add(r.Header.Get("Te"))
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.(http.Flusher).Flush()
		br := bufio.NewReader(r.Body)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				break
			}
			io.WriteString(w, "echo "+line)
			w.(http.Flusher).Flush()
		}
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "bye") // không khai báo trước
	})
	c, _ := e.speaking(t, "h2")
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", o.url()+"/svc/Method", pr)
	req.Header.Set("Te", "trailers")
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	for i := range 20 {
		msg := fmt.Sprintf("message %d\n", i)
		io.WriteString(pw, msg)
		if got, err := br.ReadString('\n'); got != "echo "+msg {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	pw.Close()
	if rest, err := io.ReadAll(br); len(rest) > 0 || err != nil {
		t.Errorf("rest = %q, %v", rest, err)
	}
	if resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("Grpc-Message") != "bye" {
		t.Errorf("trailer = %v", resp.Trailer)
	}
	if got := te.all(); len(got) != 1 || got[0] != "trailers" {
		t.Errorf("server received Te %q", got)
	}
}

// Lỗi gRPC thường chỉ là một HEADERS kết thúc luôn stream. Proxy không được đổi hình dạng đó.
func TestHTTP2TrailersOnlyResponse(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := h2Origin(t, cert, nil, func(p *h2peer) {
		for {
			f, err := p.next()
			if err != nil {
				return
			}
			if f.end() {
				p.headers(f.stream, true, ":status", "200", "content-type", "application/grpc", "grpc-status", "5", "grpc-message", "not found")
			}
		}
	})
	c := e.h2raw(t, o.named(), targetName)
	c.request(1, false, "POST", "/svc/Method", "content-type", "application/grpc", "te", "trailers")
	c.data(1, true, "hi")
	r := c.wait(t, 1)
	if !r.onlyHeaders || r.headers != 1 {
		t.Errorf("response is not a single HEADERS frame: %d HEADERS, ends the stream %v", r.headers, r.onlyHeaders)
	}
	var names []string
	for _, h := range r.head.fields {
		names = append(names, h.Name)
	}
	slices.Sort(names)
	if want := []string{":status", "content-type", "grpc-message", "grpc-status"}; !slices.Equal(names, want) {
		t.Errorf("client received %q, want %q", names, want)
	}
}

func TestHTTP2RequestTrailers(t *testing.T) {
	for _, server := range []string{"h1", "h2"} {
		for _, length := range []string{"", "2", "0"} {
			t.Run(fmt.Sprintf("server %s, content-length %q", server, length), func(t *testing.T) {
				e, cert := h2setup(t, decryptOptions{})
				got := make(chan string, 1)
				o := newProtoOrigin(t, cert, server, nil, func(w http.ResponseWriter, r *http.Request) {
					b, err := io.ReadAll(r.Body)
					trailer := maps.Clone(r.Trailer)
					maps.DeleteFunc(trailer, func(_ string, v []string) bool { return v == nil })
					got <- fmt.Sprintf("%q %v %v", b, err, trailer)
				})
				c := e.h2raw(t, o.named(), targetName)
				body := "hi"
				kv := []string{"trailer", "x-sum"}
				if length != "" {
					kv = append(kv, "content-length", length)
					body = body[:length[0]-'0']
				}
				c.request(1, false, "POST", "/", kv...)
				if body != "" {
					c.data(1, false, body)
				}
				c.headers(1, true, "x-sum", "abc", "x-extra", "1")
				if r := c.wait(t, 1); r.status() != 200 {
					t.Fatal(r)
				}
				// x-extra không được khai báo trước nên net/http bỏ nó.
				if s, want := recv(t, got, "the request"), fmt.Sprintf("%q <nil> map[X-Sum:[abc]]", body); s != want {
					t.Errorf("server received %s, want %s", s, want)
				}
			})
		}
	}
}

// Trailer Proxy-Authorization không bao giờ tới server, dù client có khai báo hay không.
// Khi client có khai báo trailer, net/http từ chối cả stream đó.
func TestHTTP2ProxyAuthorizationTrailer(t *testing.T) {
	for name, header := range map[string][]string{
		"không khai báo":     nil,
		"có khai báo":        {"trailer", "proxy-authorization"},
		"khai báo tên khác":  {"trailer", "x-sum"},
		"có khai báo cả hai": {"trailer", "x-sum, Proxy-Authorization"},
		"có Content-Length":  {"content-length", "2"},
		"khai báo và có dài": {"content-length", "2", "trailer", "proxy-authorization"},
	} {
		t.Run(name, func(t *testing.T) { testProxyAuthorizationTrailer(t, header) })
	}
}

func testProxyAuthorizationTrailer(t *testing.T, header []string) {
	const secret = "s3cret-trailer"
	e, cert := h2setup(t, decryptOptions{})
	var seen syncList[string]
	o := h2Origin(t, cert, nil, func(p *h2peer) {
		for {
			f, err := p.next()
			if err != nil {
				return
			}
			for _, h := range f.fields {
				seen.add(h.Name + ": " + h.Value)
			}
			if f.end() {
				p.headers(f.stream, true, ":status", "200")
			}
		}
	})
	c := e.h2raw(t, o.named(), targetName)
	c.request(1, false, "POST", "/", header...)
	c.data(1, false, "hi")
	c.headers(1, true, "proxy-authorization", secret)
	if r := c.wait(t, 1); r.status() != 200 && !r.reset {
		t.Error(r)
	}
	c.request(3, true, "GET", "/last")
	if r := c.wait(t, 3); r.status() != 200 {
		t.Error(r)
	}
	all := strings.Join(seen.all(), "\n")
	if !strings.Contains(all, ":path: /last") || strings.Contains(strings.ToLower(all), "proxy-authorization") || strings.Contains(all, secret) {
		t.Errorf("server received:\n%s", all)
	}
}

func TestHTTP2ResponseTrailers(t *testing.T) {
	for _, combo := range combos {
		t.Run(combo[0]+" "+combo[1], func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			o := newProtoOrigin(t, cert, combo[1], nil, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Trailer", "X-Sum")
				io.WriteString(w, "hello")
				w.(http.Flusher).Flush()
				w.Header().Set("X-Sum", "abc")
			})
			c, _ := e.speaking(t, combo[0])
			resp, err := c.Get(o.url())
			if err != nil {
				t.Fatal(err)
			}
			if body := readBody(t, resp); body != "hello" || resp.Trailer.Get("X-Sum") != "abc" {
				t.Errorf("body %q, trailer %v", body, resp.Trailer)
			}
		})
	}
}

// Mỗi sự kiện SSE phải tới client ngay khi server gửi, trước cả sự kiện tiếp theo.
func TestHTTP2ServerSentEvents(t *testing.T) {
	for _, server := range []string{"h1", "h2"} {
		t.Run(server, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			next := make(chan struct{})
			o := newProtoOrigin(t, cert, server, nil, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for i := range 5 {
					fmt.Fprintf(w, "data: %d\n", i)
					w.(http.Flusher).Flush()
					select {
					case <-next:
					case <-r.Context().Done():
						return
					}
				}
			})
			c, _ := e.speaking(t, "h2")
			resp, err := c.Get(o.url())
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			for i := range 5 {
				if line, err := br.ReadString('\n'); line != fmt.Sprintf("data: %d\n", i) {
					t.Fatalf("event %d: %q, %v", i, line, err)
				}
				next <- struct{}{}
			}
		})
	}
}

// Hủy một stream: server thấy đúng stream đó bị hủy, stream đang tải vẫn chạy tới hết trên
// cùng kết nối.
func TestHTTP2CancelOneStream(t *testing.T) {
	const size = 8 << 20
	for _, server := range []string{"h1", "h2"} {
		t.Run(server, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			entered, cancelled, half := make(chan struct{}, 9), make(chan struct{}, 9), make(chan struct{})
			o := newProtoOrigin(t, cert, server, nil, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/cancel" {
					w.(http.Flusher).Flush()
					entered <- struct{}{}
					<-r.Context().Done()
					cancelled <- struct{}{}
					return
				}
				io.CopyN(w, zeros{}, size/2)
				<-half
				io.CopyN(w, zeros{}, size/2)
			})
			c, _ := e.speaking(t, "h2")
			resp, err := c.Get(o.url())
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			for range 5 {
				ctx, cancel := context.WithCancel(t.Context())
				req, _ := http.NewRequestWithContext(ctx, "GET", o.url()+"/cancel", nil)
				other, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				recv(t, entered, "the other stream")
				cancel()
				other.Body.Close()
				recv(t, cancelled, "the server to see the cancel")
			}
			close(half)
			if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
				t.Errorf("download got %d bytes, %v", n, err)
			}
			if server == "h2" && o.conns.Load() != 1 {
				t.Errorf("%d connections, want 1", o.conns.Load())
			}
		})
	}
}

// Server hủy một stream giữa response: chỉ stream đó hỏng, và client thấy là hỏng.
func TestHTTP2ServerResetReachesClient(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	reset := make(chan struct{})
	o := newProtoOrigin(t, cert, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "part")
		w.(http.Flusher).Flush()
		if r.URL.Path == "/reset" {
			panic(http.ErrAbortHandler)
		}
		<-reset
		io.WriteString(w, " rest")
	})
	c := e.h2raw(t, o.named(), targetName)
	c.request(1, true, "GET", "/")
	c.request(3, true, "GET", "/reset")
	if r := c.wait(t, 3); !r.reset || r.body.String() != "part" {
		t.Errorf("reset stream: %s", r)
	}
	close(reset)
	if r := c.wait(t, 1); r.reset || r.body.String() != "part rest" {
		t.Errorf("other stream: %s", r)
	}
	e.waitLog(t, "response interrupted", "server: ")
}

// Client đã đóng tay kiểu HTTP/2 cứng nhắc: server viết tay thấy số frame PING.
func TestHTTP2NoPeriodicPing(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	var pings atomic.Int64
	o := h2Origin(t, cert, nil, func(p *h2peer) {
		for {
			f, err := p.raw()
			if err != nil {
				return
			}
			switch {
			case f.kind == framePing && f.flags&flagAck == 0:
				pings.Add(1)
				p.send(framePing, flagAck, 0, f.payload)
			case f.kind == frameHeaders:
				p.headers(f.stream, false, ":status", "200")
				go func() {
					time.Sleep(500 * time.Millisecond)
					p.data(f.stream, true, "done")
				}()
			}
		}
	})
	c := e.h2raw(t, o.named(), targetName)
	c.request(1, true, "GET", "/")
	if r := c.wait(t, 1); r.body.String() != "done" {
		t.Error(r)
	}
	if n := pings.Load(); n != 0 {
		t.Errorf("server received %d PING", n)
	}
}

// Client HTTP/2 mở kết nối tới nhiều vòng rồi bỏ: không còn goroutine nào sót lại.
func TestHTTP2NoLeak(t *testing.T) {
	for _, server := range []string{"h1", "h2"} {
		for _, noReuse := range []bool{false, true} {
			t.Run(fmt.Sprintf("server %s/reuse=%v", server, !noReuse), func(t *testing.T) {
				real := newPKI(t)
				o := newProtoOrigin(t, goodCert(t, real, targetName), server, nil, func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/hang":
						http.NewResponseController(w).EnableFullDuplex()
						w.(http.Flusher).Flush() // rồi đọc body tới khi phía kia bỏ đi
					case "/reset":
						if hj, ok := w.(http.Hijacker); ok {
							// Với HTTP/1.1, panic còn đợi đọc hết body rồi mới đóng kết nối.
							conn, _, _ := hj.Hijack()
							conn.Close()
							return
						}
						panic(http.ErrAbortHandler)
					}
					io.Copy(io.Discard, r.Body)
				})
				opt := decryptOptions{real: real}
				egressCase{scheme: "http"}.start(t, &opt, noReuse)
				e := startDecrypt(t, opt)
				checkNoLeak(t, func() {
					c := e.h2raw(t, o.named(), targetName)
					for i, path := range []string{"/", "/hang", "/reset", "/hang", "/"} {
						c.request(odd(i), false, "POST", path)
						c.data(odd(i), false, "hi") // server HTTP/1.1 chỉ thấy request khi body có dữ liệu
					}
					c.data(1, true, "hi")
					c.data(9, true, "hi")
					c.wait(t, 1)
					c.reset(3, codeCancel)
					c.wait(t, 5)
					c.Close() // stream 7 và 9 còn dở
				})
			})
		}
	}
}

// Header lạ của HTTP/1.1 không được làm hỏng kết nối HTTP/2 tới server.
func TestHTTP1ClientToHTTP2Server(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	hosts := make(chan string, 9)
	o := h2Origin(t, cert, nil, func(p *h2peer) {
		for {
			f, err := p.next()
			if err != nil {
				return
			}
			if f.kind == frameHeaders {
				hosts <- f.get(":authority") + f.get("connection") + f.get("keep-alive") + f.get("host")
				p.headers(f.stream, true, ":status", "200", "x-got", "1")
			}
		}
	})
	c := e.open(t, o.named(), targetName)
	for range 2 {
		resp, _ := c.do(t, "GET / HTTP/1.1\r\nHost: any.test\r\nConnection: keep-alive, X-Hop\r\nKeep-Alive: 5\r\nX-Hop: 1\r\n\r\n")
		if resp.StatusCode != 200 || resp.Proto != "HTTP/1.1" || resp.Header.Get("X-Got") != "1" {
			t.Errorf("got %s %d %v", resp.Proto, resp.StatusCode, resp.Header)
		}
		if h := recv(t, hosts, "the request"); h != "any.test" {
			t.Errorf("server received %q", h)
		}
	}
}

// Response 1xx đi qua HTTP/2, và Alt-Svc cũng bị bỏ khỏi response đó.
func TestHTTP2EarlyHints(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := newProtoOrigin(t, cert, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</a.css>")
		w.Header().Set("Alt-Svc", `h3=":443"`)
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(200)
	})
	c, _ := e.speaking(t, "h2")
	var hints http.Header
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		hints = http.Header(maps.Clone(h))
		return nil
	}})
	req, _ := http.NewRequestWithContext(ctx, "GET", o.url(), nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hints.Get("Link") != "</a.css>" || hints.Get("Alt-Svc") != "" || resp.Header.Get("Alt-Svc") != "" {
		t.Errorf("103 = %v, final = %v", hints, resp.Header)
	}
}

func TestHTTP2ReceiveWindows(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	got := make(chan uint32, 2)
	o := h2Origin(t, cert, nil, func(p *h2peer) {
		conn := uint32(65535)
		for {
			f, err := p.next()
			if err != nil {
				return
			}
			if f.kind == frameWindow && f.stream == 0 {
				conn += binary.BigEndian.Uint32(f.payload)
			}
			if f.end() {
				got <- p.settings[settingWindow]
				got <- conn
				p.headers(f.stream, true, ":status", "200")
			}
		}
	})
	c := e.h2raw(t, o.named(), targetName)
	c.request(1, true, "GET", "/")
	conn := uint32(65535)
	for r := c.stream(1); !r.done; {
		f, err := c.next()
		if err != nil {
			t.Fatal(err)
		}
		if f.kind == frameWindow && f.stream == 0 {
			conn += binary.BigEndian.Uint32(f.payload)
		}
		r.done = f.end()
	}
	if w := c.settings[settingWindow]; w != 256<<10 || conn < 100*w {
		t.Errorf("windows for the client: %d per stream, %d per connection", w, conn)
	}
	if w, conn := recv(t, got, "window"), recv(t, got, "window"); w != 1<<20 || conn < 100*w {
		t.Errorf("windows for the server: %d per stream, %d per connection", w, conn)
	}
}

// Client đang ngừng gửi body giữa chừng: server HTTP/2 hủy request thì client phải biết ngay,
// không phải đợi tới lần gửi tiếp theo.
func TestResetReachesStalledUpload(t *testing.T) {
	for _, combo := range combos {
		client := combo[0]
		t.Run(client+" "+combo[1], func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{})
			o := h2Origin(t, cert, nil, func(p *h2peer) {
				for {
					f, err := p.next()
					if err != nil {
						return
					}
					if f.kind == frameData {
						p.reset(f.stream, codeInternal)
					}
				}
			})
			if combo[1] == "h1" {
				_, o.port, _ = net.SplitHostPort(tcpServer(t, func(raw *net.TCPConn) {
					c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
					br := bufio.NewReader(c)
					for line := ""; line != "hi\r\n"; {
						var err error
						if line, err = br.ReadString('\n'); err != nil {
							return
						}
					}
				}))
			}
			if client == "h1" {
				c := e.open(t, o.named(), targetName)
				c.SetReadDeadline(time.Now().Add(wait))
				if resp, body := c.do(t, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n"); resp.StatusCode != 502 {
					t.Errorf("got %d %q", resp.StatusCode, body)
				}
				return
			}
			c := e.h2raw(t, o.named(), targetName)
			c.SetReadDeadline(time.Now().Add(wait))
			c.request(1, false, "POST", "/")
			c.data(1, false, "hi")
			if r := c.wait(t, 1); r.status() != 502 {
				t.Error(r)
			}
		})
	}
}
