package proxy_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/capture"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

var combos = [][2]string{{"h1", "h1"}, {"h1", "h2"}, {"h2", "h1"}, {"h2", "h2"}}

// Client và server chọn giao thức độc lập với nhau, qua mọi loại upstream.
func TestHTTP2Combinations(t *testing.T) {
	const clientPass, upload = "client-secret-9", 300 << 10
	for _, eg := range egressCases {
		for _, combo := range combos {
			for _, noReuse := range []bool{false, true} {
				if eg.scheme == "" && noReuse {
					continue
				}
				client, server := combo[0], combo[1]
				t.Run(fmt.Sprintf("%s/client %s, server %s/reuse=%v", eg, client, server, !noReuse), func(t *testing.T) {
					real := newPKI(t)
					var bad syncList[string]
					o := newProtoOrigin(t, goodCert(t, real, targetName), server, nil, func(w http.ResponseWriter, r *http.Request) {
						n, _ := io.Copy(io.Discard, r.Body)
						if r.Header.Get("Proxy-Authorization") != "" {
							bad.add("Proxy-Authorization")
						}
						if r.Host != targetName+":"+strings.TrimPrefix(r.Header.Get("X-Port"), "p") {
							bad.add("Host " + r.Host)
						}
						w.Header().Set("Alt-Svc", `h3=":443"`)
						fmt.Fprintf(w, "%s %s %d", r.Method, r.URL.RequestURI(), n)
					})
					opt := decryptOptions{real: real}
					px := eg.start(t, &opt, noReuse)
					e := startDecrypt(t, opt)
					c, _ := e.speaking(t, client)
					for i := range 3 {
						req, _ := http.NewRequest("POST", o.url()+"/a%2Fb?x=1", io.LimitReader(zeros{}, upload))
						req.Header.Set("Proxy-Authorization", basicAuth("bob", clientPass))
						req.Header.Set("X-Port", "p"+o.port)
						resp, err := c.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						if got, want := readBody(t, resp), fmt.Sprintf("POST /a%%2Fb?x=1 %d", upload); got != want {
							t.Errorf("request %d: got %q, want %q", i, got, want)
						}
						if got := "HTTP/" + strings.TrimSuffix(strings.TrimPrefix(resp.Proto, "HTTP/"), ".0"); got != wireName(client) {
							t.Errorf("client spoke %s", resp.Proto)
						}
						if resp.Header.Get("Alt-Svc") != "" {
							t.Error("client received Alt-Svc")
						}
					}
					for _, p := range o.protos.all() {
						if strings.TrimSuffix(p, ".0") != wireName(server) {
							t.Errorf("server spoke %s", p)
						}
					}
					if b := bad.all(); len(b) > 0 {
						t.Errorf("server received %q", b)
					}
					for _, f := range e.waitFlows(t, 3) {
						if f.ClientProto != wireName(client) || f.ServerProto != wireName(server) {
							t.Errorf("flow protocols = %q, %q", f.ClientProto, f.ServerProto)
						}
						if f.RequestSize != upload || f.Status != 200 || f.State != capture.StateDone {
							t.Errorf("flow = %d bytes, status %d, %s", f.RequestSize, f.Status, f.State)
						}
					}
					if want := map[bool]int64{false: 1, true: 3}[noReuse]; o.conns.Load() != want {
						t.Errorf("%d connections to the server, want %d", o.conns.Load(), want)
					}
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

// together gửi n request cùng lúc và trả về kết quả của từng request.
func together(n int, send func(i int) string) []string {
	out := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { out[i] = send(i) })
	}
	wg.Wait()
	return out
}

// 20 stream chạy cùng lúc: một kết nối khi reuse_connections là true, 20 khi là false.
func TestHTTP2ConnectionCount(t *testing.T) {
	const streams = 20
	for _, server := range []string{"h1", "h2"} {
		for _, noReuse := range []bool{false, true} {
			t.Run(fmt.Sprintf("server %s/reuse=%v", server, !noReuse), func(t *testing.T) {
				real := newPKI(t)
				var in atomic.Int64
				all := make(chan struct{})
				o := newProtoOrigin(t, goodCert(t, real, targetName), server, nil, func(w http.ResponseWriter, r *http.Request) {
					if in.Add(1) == streams {
						close(all)
					}
					select {
					case <-all:
					case <-time.After(wait):
					}
				})
				opt := decryptOptions{real: real}
				px := egressCase{scheme: "http"}.start(t, &opt, noReuse)
				e := startDecrypt(t, opt)
				// Client của Go có thể tự mở nhiều kết nối, nên ở đây dùng client viết tay.
				c := e.h2raw(t, o.named(), targetName)
				for i := range streams {
					c.request(odd(i), true, "POST", "/")
				}
				for i := range streams {
					if r := c.wait(t, odd(i)); r.status() != 200 {
						t.Errorf("stream %d: %s", i, r)
					}
				}
				want := int64(streams)
				if server == "h2" && !noReuse {
					want = 1
				}
				if o.conns.Load() != want || len(px.requests.all()) != int(want) {
					t.Errorf("%d connections to the server, %d CONNECT to the upstream; want %d", o.conns.Load(), len(px.requests.all()), want)
				}
				// Lần hai: kết nối cũ được dùng lại, hoặc lại mở mới từng cái.
				c.request(odd(streams), true, "GET", "/")
				if r := c.wait(t, odd(streams)); r.status() != 200 {
					t.Error(r)
				}
				if noReuse {
					want++
				}
				if o.conns.Load() != want {
					t.Errorf("%d connections after one more request, want %d", o.conns.Load(), want)
				}
			})
		}
	}
}

func TestHTTP2ClientsDoNotShareConnections(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := newProtoOrigin(t, cert, "h2", nil, okHandler)
	for range 2 {
		c, _ := e.speaking(t, "h2")
		for range 3 {
			if s := statusOf(c.Get(o.url())); !strings.HasPrefix(s, "200") {
				t.Fatal(s)
			}
		}
	}
	if n := o.conns.Load(); n != 2 {
		t.Errorf("%d connections for two clients, want 2", n)
	}
}

// Server chỉ nhận 2 stream một lúc: proxy phải mở thêm kết nối, không để server từ chối.
func TestHTTP2ServerStreamLimit(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := newProtoOrigin(t, cert, "h2", &http.HTTP2Config{MaxConcurrentStreams: 2}, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(50 * time.Millisecond)
	})
	c := e.h2raw(t, o.named(), targetName)
	for i := range 10 {
		c.request(odd(i), true, "POST", "/")
	}
	for i := range 10 {
		if r := c.wait(t, odd(i)); r.status() != 200 {
			t.Errorf("POST %d: %s", i, r)
		}
	}
	if n := o.reqs.Load(); n != 10 {
		t.Errorf("server saw %d requests, want 10", n)
	}
	if n := o.conns.Load(); n < 2 || n > 5 {
		t.Errorf("%d connections", n)
	}
}

// Stream mở kết nối bị hủy trong lúc bắt tay: các stream đang chờ cùng kết nối vẫn chạy.
func TestHTTP2CancelWhileOthersWaitForHandshake(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	hold, reached := make(chan struct{}), make(chan struct{}, 10)
	addr := tcpServer(t, func(raw *net.TCPConn) {
		reached <- struct{}{}
		<-hold
		c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		p := newH2Peer(c)
		if _, err := io.ReadFull(p.br, make([]byte, len(preface))); err != nil {
			return
		}
		p.sendSettings()
		serveOK(p)
	})
	_, port, _ := net.SplitHostPort(addr)
	c := e.h2raw(t, net.JoinHostPort(targetName, port), targetName)
	recv(t, reached, "the connection")
	c.request(1, true, "GET", "/")
	time.Sleep(50 * time.Millisecond)
	c.request(3, true, "POST", "/")
	c.request(5, true, "GET", "/")
	c.reset(1, codeCancel)
	time.Sleep(50 * time.Millisecond)
	close(hold)
	for _, id := range []uint32{3, 5} {
		if r := c.wait(t, id); r.status() != 200 {
			t.Errorf("stream %d: %s", id, r)
		}
	}
}

// serveOK trả 200 cho mọi request không có body, tới khi kết nối đóng.
func serveOK(p *h2peer) {
	for {
		f, err := p.next()
		if err != nil {
			return
		}
		if f.end() {
			p.headers(f.stream, true, ":status", "200")
		}
	}
}

func TestHTTP2MisdirectedRequest(t *testing.T) {
	const port = "PORT"
	for _, tc := range []struct {
		name, connect, sni, authority, host string
		want                                int
	}{
		{"đúng tên, có cổng", targetName, targetName, targetName + ":PORT", "", 200},
		{"đúng tên, không ghi cổng", targetName, targetName, targetName, "", 200},
		{"khác chữ hoa thường", targetName, targetName, "TARGET.Test:PORT", "", 200},
		{"có dấu chấm cuối", targetName, targetName, targetName + ".", "", 200},
		{"dấu chấm cuối và cổng", targetName, targetName, targetName + ".:PORT", "", 200},
		{"SNI viết hoa", targetName, "TARGET.test", targetName, "", 200},
		{"sai tên", targetName, targetName, "other.test", "", 421},
		{"sai tên, đúng cổng", targetName, targetName, "other.test:PORT", "", 421},
		{"tên miền con", targetName, targetName, "a." + targetName, "", 421},
		{"sai cổng", targetName, targetName, targetName + ":1", "", 421},
		{"cổng mặc định không phải cổng CONNECT", targetName, targetName, targetName + ":443", "", 421},
		{"CONNECT dùng IP, có SNI", "127.0.0.1", targetName, targetName, "", 200},
		{"CONNECT dùng IP, có SNI, authority là IP", "127.0.0.1", targetName, "127.0.0.1:PORT", "", 421},
		{"CONNECT dùng IP, không SNI", "127.0.0.1", "", "127.0.0.1:PORT", "", 200},
		{"CONNECT dùng IP, không SNI, sai tên", "127.0.0.1", "", targetName, "", 421},
		{"SNI khác CONNECT, theo SNI", "other.test", targetName, targetName, "", 200},
		{"SNI khác CONNECT, theo CONNECT", "other.test", targetName, "other.test", "", 421},
		{"host trùng", targetName, targetName, targetName, targetName, 200},
		{"host mâu thuẫn", targetName, targetName, targetName, "other.test", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{insecure: []string{targetName, "127.0.0.1", "other.test"}})
			o := newProtoOrigin(t, cert, "h2", nil, okHandler)
			c := e.h2raw(t, net.JoinHostPort(tc.connect, o.port), tc.sni)
			kv := []string{":method", "GET", ":scheme", "https", ":authority", strings.Replace(tc.authority, port, o.port, 1), ":path", "/"}
			if tc.host != "" {
				kv = append(kv, "host", tc.host)
			}
			c.headers(1, true, kv...)
			if r := c.wait(t, 1); r.status() != tc.want {
				t.Fatalf("got %s, want %d", r, tc.want)
			}
			if tc.want == 200 {
				return
			}
			// Kết nối TCP đã mở lúc CONNECT, nhưng không byte nào được gửi đi.
			if o.conns.Load() != 1 || o.read.Load() != 0 || o.reqs.Load() != 0 || len(e.flows.Flows()) != 0 {
				t.Errorf("server saw %d connections, %d bytes, %d requests; %d flows recorded",
					o.conns.Load(), o.read.Load(), o.reqs.Load(), len(e.flows.Flows()))
			}
			// Request đúng trên cùng kết nối vẫn chạy.
			c.headers(3, true, ":method", "GET", ":scheme", "https", ":path", "/", ":authority", map[bool]string{true: "127.0.0.1", false: targetName}[tc.sni == ""])
			if r := c.wait(t, 3); r.status() != 200 {
				t.Errorf("next request: %s", r)
			}
		})
	}
}

// 1 GB mỗi chiều cùng lúc, HTTP/2 ở cả hai phía, có ghi flow.
func TestHTTP2HugeBodiesDoNotGrowMemory(t *testing.T) {
	const size, limit = 1 << 30, 32 << 20
	real := newPKI(t)
	sums := make(chan string, 1)
	o := newProtoOrigin(t, goodCert(t, real, targetName), "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			h := sha256.New()
			io.Copy(h, r.Body)
			fmt.Fprintf(w, "%x", h.Sum(nil))
			return
		}
		p := &pattern{left: size, x: 1, sum: sha256.New()}
		io.Copy(w, p)
		sums <- fmt.Sprintf("%x", p.sum.Sum(nil))
	})
	f, _ := newFlowFile(t, capture.Config{})
	e := startDecrypt(t, decryptOptions{real: real, recorder: f})
	c, _ := e.speaking(t, "h2")
	c.Timeout = 0

	heap := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse
	}
	runtime.GC()
	before, peak := heap(), uint64(0)
	uploaded, downloaded := make(chan error, 1), make(chan error, 1)
	go func() {
		p := &pattern{left: size, x: 2, sum: sha256.New()}
		req, _ := http.NewRequest("PUT", o.url(), p)
		req.ContentLength = size
		resp, err := c.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != fmt.Sprintf("%x", p.sum.Sum(nil)) {
				err = fmt.Errorf("server received different data: %d %q", resp.StatusCode, b)
			}
		}
		uploaded <- err
	}()
	go func() {
		resp, err := c.Get(o.url())
		if err == nil {
			h := sha256.New()
			var n int64
			n, err = io.Copy(h, resp.Body)
			resp.Body.Close()
			if err == nil && (n != size || fmt.Sprintf("%x", h.Sum(nil)) != <-sums) {
				err = fmt.Errorf("got %d bytes, or the data changed", n)
			}
		}
		downloaded <- err
	}()
	for left := 2; left > 0; {
		select {
		case err := <-uploaded:
			left--
			if err != nil {
				t.Errorf("upload: %v", err)
			}
		case err := <-downloaded:
			left--
			if err != nil {
				t.Errorf("download: %v", err)
			}
		case <-time.After(20 * time.Millisecond):
			peak = max(peak, heap())
		}
	}
	t.Logf("heap: %d MiB before, peak %d MiB", before>>20, peak>>20)
	if peak > before+limit {
		t.Errorf("heap grew by %d MiB", (peak-before)>>20)
	}
	for _, p := range o.protos.all() {
		if p != "HTTP/2.0" {
			t.Errorf("server spoke %s", p)
		}
	}
}

func TestHTTP1Only(t *testing.T) {
	for _, tc := range []struct {
		name, list, connect string // connect là host trong CONNECT, SNI luôn là targetName
		want                string
	}{
		{"khớp CONNECT", "other.test", "other.test", "HTTP/1.1"},
		{"khớp SNI", targetName, "127.0.0.1", "HTTP/1.1"},
		{"mọi host", "*", targetName, "HTTP/1.1"},
		{"mẫu con", "*.test", targetName, "HTTP/1.1"},
		{"host khác", "unrelated.test", targetName, "HTTP/2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, cert := h2setup(t, decryptOptions{http1Only: []string{tc.list}})
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			// Server và client đều nhận cả hai giao thức.
			srv := &http.Server{Handler: http.HandlerFunc(okHandler), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
			go srv.ServeTLS(ln, "", "")
			defer srv.Close()
			_, port, _ := net.SplitHostPort(ln.Addr().String())
			c, err := e.tls(t, net.JoinHostPort(tc.connect, port), &tls.Config{ServerName: targetName, RootCAs: e.pool, NextProtos: []string{"h2", "http/1.1"}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "HTTP/2" {
				p := newH2Peer(c)
				io.WriteString(c, preface)
				p.sendSettings()
				if err := p.request(1, true, "GET", "/"); err != nil {
					t.Fatal(err)
				}
				if r := p.wait(t, 1); r.status() != 200 {
					t.Error(r)
				}
			} else if resp, body := roundTrip(t, c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 {
				t.Errorf("got %d %q", resp.StatusCode, body)
			}
			if f := e.waitFlows(t, 1)[0]; f.ClientProto != tc.want || f.ServerProto != tc.want {
				t.Errorf("protocols = %q, %q; want %s", f.ClientProto, f.ServerProto, tc.want)
			}
		})
	}
	t.Run("client chỉ nhận HTTP/2", func(t *testing.T) {
		e, cert := h2setup(t, decryptOptions{http1Only: []string{targetName}})
		o := newProtoOrigin(t, cert, "h2", nil, okHandler)
		if _, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool, NextProtos: []string{"h2"}}); err == nil {
			t.Fatal("handshake succeeded")
		}
		e.waitLog(t, "WARN", "host="+targetName, "HTTP/2", "tls.http1_only")
	})
}

type copyConn struct {
	net.Conn
	sent *syncBuffer
}

func (c copyConn) Write(b []byte) (int, error) {
	c.sent.Write(b)
	return c.Conn.Write(b)
}

// Host passthrough: mọi byte TLS của client tới server giống hệt, và HTTP/2 chạy qua tunnel.
func TestHTTP2PassthroughIsUntouched(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{passthrough: []string{targetName}, http1Only: []string{"*"}})
	var received, sent syncBuffer
	srv := &http.Server{Handler: http.HandlerFunc(okHandler), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(connListener{ln, func(c net.Conn) net.Conn { return teeConn{c, &received} }}, "", "")
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	raw, _ := e.connect(t, net.JoinHostPort(targetName, port))
	c := tls.Client(copyConn{raw, &sent}, &tls.Config{ServerName: targetName, RootCAs: e.real.pool, NextProtos: []string{"h2", "http/1.1"}})
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if got := c.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated %q through the tunnel", got)
	}
	p := newH2Peer(c)
	io.WriteString(c, preface)
	p.sendSettings()
	p.request(1, true, "GET", "/")
	if r := p.wait(t, 1); r.status() != 200 || r.body.String() != "hello" {
		t.Error(r)
	}
	if n := len(received.String()); n < 500 || !strings.HasPrefix(sent.String(), received.String()) {
		t.Errorf("server received %d bytes that differ from what the client sent", n)
	}
	if len(e.flows.Flows()) != 0 || e.ca.Issued() != 0 {
		t.Error("passthrough host was decrypted")
	}
}

// Các bí mật không được ra log, và phải được che trong file flow, khi client dùng HTTP/2.
func TestHTTP2SecretsStayOutOfLogAndFile(t *testing.T) {
	real := newPKI(t)
	good := goodCert(t, real, targetName)
	reply := func(kv ...string) func(*h2peer) {
		return func(p *h2peer) {
			for {
				f, err := p.next()
				if err != nil {
					return
				}
				if f.end() {
					p.headers(f.stream, false, append([]string{":status", "200"}, kv...)...)
					p.data(f.stream, false, secReply)
					p.reset(f.stream, codeInternal)
				}
			}
		}
	}
	for name, tc := range map[string]struct {
		o      func(t *testing.T) *httpOrigin
		status int
		logged string
	}{
		"thành công": {func(t *testing.T) *httpOrigin {
			return newProtoOrigin(t, good, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Set-Cookie", secCookie)
				io.WriteString(w, secReply)
			}).httpOrigin
		}, 200, ""},
		"server hủy giữa chừng": {func(t *testing.T) *httpOrigin { return h2Origin(t, good, nil, reply("set-cookie", secCookie)) }, 200, "interrupted"},
		"header hỏng":           {func(t *testing.T) *httpOrigin { return h2Origin(t, good, nil, reply("Set-Cookie", secCookie)) }, 502, "status=502"},
		"status hỏng":           {func(t *testing.T) *httpOrigin { return h2Origin(t, good, nil, reply(":status", secCookie)) }, 502, "status=502"},
		"chứng chỉ sai": {func(t *testing.T) *httpOrigin {
			return newProtoOrigin(t, goodCert(t, newPKI(t), targetName), "h2", nil, okHandler).httpOrigin
		}, 502, "unknown authority"},
		"không phải HTTP/2": {func(t *testing.T) *httpOrigin {
			o := &httpOrigin{addr: tcpServer(t, func(raw *net.TCPConn) {
				c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{good}, NextProtos: []string{"h2"}})
				io.WriteString(c, secReply+strings.Repeat(secCookie, 100))
				io.Copy(io.Discard, c)
			})}
			_, o.port, _ = net.SplitHostPort(o.addr)
			return o
		}, 502, "status=502"},
	} {
		t.Run(name, func(t *testing.T) {
			f, path := newFlowFile(t, capture.Config{MaxBody: 1})
			e := startDecrypt(t, decryptOptions{real: real, recorder: f})
			c := e.h2raw(t, tc.o(t).named(), targetName)
			c.request(1, true, "GET", "/"+secPath+"?token="+secQuery, "authorization", secAuth, "cookie", secCookie, "proxy-authorization", secAuth)
			if r := c.wait(t, 1); r.status() != tc.status {
				t.Errorf("got %s, want %d", r, tc.status)
			}
			if tc.logged != "" {
				e.waitLog(t, tc.logged)
			}
			// Client tự báo lỗi kèm dữ liệu riêng cũng không được làm lộ dữ liệu đó.
			c.send(frameGoAway, 0, 0, append(make([]byte, 7), append([]byte{codeInternal}, secBody...)...))
			c.Close()
			e.waitSummaries(t, 1)
			f.Close()
			data, err := os.ReadFile(path)
			if err != nil || len(data) == 0 {
				t.Fatalf("no flow: %v", err)
			}
			log := e.log.String()
			for _, s := range []string{secPath, secQuery, secAuth, secCookie, secReply, secBody, fmt.Sprint([]byte(secBody))[1:20]} {
				if strings.Contains(log, s) {
					t.Errorf("log contains %q:\n%s", s, log)
				}
			}
			for _, s := range []string{secQuery, secAuth, secCookie} {
				if bytes.Contains(data, []byte(s)) {
					t.Errorf("flow file contains %q:\n%s", s, data)
				}
			}
			var rec capture.Record
			if err := json.Unmarshal(bytes.TrimSpace(data), &rec); err != nil {
				t.Fatal(err)
			}
			wantServer := "HTTP/2"
			if name == "chứng chỉ sai" {
				wantServer = ""
			}
			if rec.Version != 1 || rec.ClientProto != "HTTP/2" || rec.ServerProto != wantServer {
				t.Errorf("v%d, protocols %q, %q; want server %q", rec.Version, rec.ClientProto, rec.ServerProto, wantServer)
			}
		})
	}
}

// Client chọn HTTP/2 rồi lại nói HTTP/1.1: log báo lỗi nhưng không chép lại request.
func TestHTTP2BadPrefaceStaysOutOfLog(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	o := newProtoOrigin(t, cert, "h2", nil, okHandler)
	c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, secretRequest(""))
	io.Copy(io.Discard, c)
	e.waitLog(t, "WARN", "client: ", "HTTP/2")
	if strings.Contains(e.log.String(), secPath) {
		t.Errorf("log contains the request:\n%s", e.log)
	}
}

// HTTP thường luôn là HTTP/1.1 ở cả hai phía.
func TestPlainHTTPProtocolsInFlow(t *testing.T) {
	for _, kind := range []string{"direct", "http"} {
		t.Run(kind, func(t *testing.T) {
			tg := newTarget(t)
			var proxies []upstream.Proxy
			if kind == "http" {
				proxies = []upstream.Proxy{{Name: "px", Scheme: "http", Addr: tg.addr}}
			}
			e := startDecrypt(t, decryptOptions{proxies: proxies})
			e.raw(t, "GET http://"+tg.named()+"/ HTTP/1.1\r\nHost: x\r\n\r\n")
			if f := e.waitFlows(t, 1)[0]; f.ClientProto != "HTTP/1.1" || f.ServerProto != "HTTP/1.1" {
				t.Errorf("protocols = %q, %q", f.ClientProto, f.ServerProto)
			}
		})
	}
}

// Tắt proxy: request HTTP/2 đang chạy được làm nốt, kết nối rảnh đóng ngay.
func TestHTTP2Shutdown(t *testing.T) {
	e, cert := h2setup(t, decryptOptions{})
	entered, release := make(chan struct{}), make(chan struct{})
	o := newProtoOrigin(t, cert, "h2", nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(entered)
			<-release
		}
	})
	idle, busy := e.h2raw(t, o.named(), targetName), e.h2raw(t, o.named(), targetName)
	idle.request(1, true, "GET", "/")
	idle.wait(t, 1)
	busy.request(1, true, "GET", "/slow")
	recv(t, entered, "slow request")
	ctx, cancel := context.WithTimeout(t.Context(), 2*wait)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- e.srv.Shutdown(ctx) }()
	idle.SetReadDeadline(time.Now().Add(wait))
	for {
		if _, err := idle.next(); err != nil {
			if isTimeout(err) {
				t.Error("idle connection stayed open")
			}
			break
		}
	}
	select {
	case err := <-stopped:
		t.Errorf("Shutdown returned %v while a request was running", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if r := busy.wait(t, 1); r.status() != 200 {
		t.Error(r)
	}
	if err := recv(t, stopped, "Shutdown"); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
}
