package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// egressCase là một cách đi ra ngoài: direct, hoặc một loại upstream có hay không có xác thực.
type egressCase struct {
	scheme string // rỗng là direct
	auth   bool
}

func (c egressCase) String() string {
	switch {
	case c.scheme == "":
		return "direct"
	case c.auth:
		return c.scheme + "+auth"
	}
	return c.scheme
}

var egressCases = func() []egressCase {
	cases := []egressCase{{}}
	for _, s := range proxySchemes {
		cases = append(cases, egressCase{s, false}, egressCase{s, true})
	}
	return cases
}()

const (
	upstreamUser = "alice"
	upstreamPass = "upstream-secret-7"
)

// start thêm upstream của c vào o. Trả về nil với direct.
func (c egressCase) start(t *testing.T, o *decryptOptions, noReuse bool) *fakeProxy {
	t.Helper()
	if c.scheme == "" {
		return nil
	}
	px := &fakeProxy{scheme: c.scheme}
	if c.auth {
		px.user, px.pass = upstreamUser, upstreamPass
	}
	px.start(t)
	up := px.upstream("office")
	up.NoReuse = noReuse
	o.proxies = []upstream.Proxy{up}
	return px
}

// tunnelClient là một kết nối đã giải mã của client; mọi request đi trên đúng kết nối đó.
type tunnelClient struct {
	*tls.Conn
	br *bufio.Reader
}

func (e *decryptEnv) open(t *testing.T, addr, sni string) *tunnelClient {
	t.Helper()
	c, err := e.tls(t, addr, &tls.Config{ServerName: sni, RootCAs: e.pool})
	if err != nil {
		t.Fatal(err)
	}
	return &tunnelClient{c, bufio.NewReader(c)}
}

// do gửi nguyên văn request rồi đọc trọn response.
func do(t *testing.T, w io.Writer, br *bufio.Reader, request string) (*http.Response, string) {
	t.Helper()
	if _, err := io.WriteString(w, request); err != nil {
		t.Fatalf("client connection is no longer open: %v", err)
	}
	method, _, _ := strings.Cut(request, " ")
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("client connection is no longer open: %v", err)
	}
	return resp, readBody(t, resp)
}

func (c *tunnelClient) do(t *testing.T, request string) (*http.Response, string) {
	t.Helper()
	return do(t, c, c.br, request)
}

func TestDecryptThroughEveryUpstream(t *testing.T) {
	const clientPass = "client-secret-8"
	header := "Proxy-Authorization: " + basicAuth("bob", clientPass) + "\r\n"
	for _, tc := range egressCases {
		for _, noReuse := range []bool{false, true} {
			if tc.scheme == "" && noReuse {
				continue
			}
			t.Run(fmt.Sprintf("%s/reuse=%v", tc, !noReuse), func(t *testing.T) {
				real := newPKI(t)
				o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					io.WriteString(w, "got "+string(b))
				})
				opt := decryptOptions{real: real}
				px := tc.start(t, &opt, noReuse)
				e := startDecrypt(t, opt)

				raw := e.dial(t)
				io.WriteString(raw, "CONNECT "+o.named()+" HTTP/1.1\r\nHost: "+o.named()+"\r\n"+header+"\r\n")
				if resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
					t.Fatalf("CONNECT: %v, %v", resp, err)
				}
				tc2 := tls.Client(raw, &tls.Config{ServerName: targetName, RootCAs: e.pool}) // chỉ tin CA của proxy
				c := &tunnelClient{tc2, bufio.NewReader(tc2)}
				for i := range 3 {
					mark := fmt.Sprintf("body-%d", i)
					resp, body := c.do(t, "POST /p HTTP/1.1\r\nHost: x\r\n"+header+
						"Transfer-Encoding: chunked\r\nTrailer: Proxy-Authorization\r\n\r\n6\r\n"+mark+"\r\n0\r\n"+header+"\r\n")
					if resp.StatusCode != 200 || body != "got "+mark {
						t.Fatalf("got %d %q", resp.StatusCode, body)
					}
				}
				for i, f := range e.waitFlows(t, 3) {
					if want := fmt.Sprintf("body-%d", i); string(f.RequestBody) != want || string(f.ResponseBody) != "got "+want {
						t.Errorf("flow %d = %q, %q", i, f.RequestBody, f.ResponseBody)
					}
				}

				plain := strings.ToLower(o.plain.String())
				for _, bad := range []string{"proxy-auth", clientPass, upstreamPass, basicAuth("bob", clientPass), basicAuth(upstreamUser, upstreamPass)} {
					if plain == "" || strings.Contains(plain, strings.ToLower(bad)) {
						t.Errorf("server received %q in:\n%s", bad, plain)
					}
				}
				if px == nil {
					return
				}
				for _, d := range e.dials.all() {
					if d != px.addr {
						t.Errorf("direct connection to %s", d)
					}
				}
				if asked := e.dns.asked(targetName); asked != (tc.scheme == "socks5") {
					t.Errorf("target resolved locally = %v", asked)
				}
				for _, r := range px.requests.all() {
					switch want := r.addrType; tc.scheme {
					case "socks5":
						if want != 1 || r.host != "127.0.0.1" {
							t.Errorf("socks5 got type %d host %q, want an IPv4 address", want, r.host)
						}
					case "socks5h":
						if want != 3 || r.host != targetName {
							t.Errorf("socks5h got type %d host %q, want the name", want, r.host)
						}
					default:
						if r.method != "CONNECT" || r.uri != o.named() {
							t.Errorf("proxy got %s %s", r.method, r.uri)
						}
					}
					wantAuth := ""
					if tc.auth {
						wantAuth = basicAuth(upstreamUser, upstreamPass)
						if strings.HasPrefix(tc.scheme, "socks") {
							wantAuth = upstreamUser + ":" + upstreamPass
						}
					}
					if got := strings.Join(r.auth, "|"); got != wantAuth {
						t.Errorf("upstream got credentials %q, want %q", got, wantAuth)
					}
				}
			})
		}
	}
}

// Mỗi request phải có kết nối tới upstream riêng khi reuse_connections là false, còn kết
// nối của client vẫn mở, kể cả khi server gửi Connection: close.
func TestDecryptReuseConnections(t *testing.T) {
	const requests = 3
	big := strings.Repeat("z", 200<<10)
	for _, tc := range egressCases[1:] {
		for _, noReuse := range []bool{false, true} {
			for _, serverCloses := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/reuse=%v/serverCloses=%v", tc, !noReuse, serverCloses), func(t *testing.T) {
					var closeSeen atomic.Int64
					real := newPKI(t)
					o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
						io.Copy(io.Discard, r.Body)
						if r.Close {
							closeSeen.Add(1)
						}
						if serverCloses {
							w.Header().Set("Connection", "close")
						}
						io.WriteString(w, big)
					})
					opt := decryptOptions{real: real}
					px := tc.start(t, &opt, noReuse)
					e := startDecrypt(t, opt)
					c := e.open(t, o.named(), targetName)
					for i := range requests {
						req := "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
						if i == 1 {
							req = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi"
						}
						resp, body := c.do(t, req)
						if resp.StatusCode != 200 || body != big {
							t.Fatalf("request %d: got %d, %d bytes", i, resp.StatusCode, len(body))
						}
						if resp.Close || len(resp.Header["Connection"]) > 0 {
							t.Errorf("request %d: client was told to close: %v", i, resp.Header)
						}
					}
					want := 1
					if noReuse || serverCloses {
						want = requests
					}
					if n := len(px.accepts.all()); n != want {
						t.Errorf("upstream got %d connections for %d requests, want %d", n, requests, want)
					}
					if n := o.conns.Load(); n != int64(want) {
						t.Errorf("server got %d connections, want %d", n, want)
					}
					wantClose := int64(0)
					if noReuse {
						wantClose = requests
					}
					if n := closeSeen.Load(); n != wantClose {
						t.Errorf("server saw Connection: close %d times, want %d", n, wantClose)
					}
				})
			}
		}
	}
}

func TestDecryptNoReuseNoLeak(t *testing.T) {
	for _, scheme := range proxySchemes {
		t.Run(scheme, func(t *testing.T) {
			real := newPKI(t)
			o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
			opt := decryptOptions{real: real}
			egressCase{scheme, true}.start(t, &opt, true)
			e := startDecrypt(t, opt)
			c := e.open(t, o.named(), targetName) // giữ mở, nên kết nối ra ngoài phải tự đóng
			checkNoLeak(t, func() {
				if resp, _ := c.do(t, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 {
					t.Errorf("status = %d", resp.StatusCode)
				}
			})
		})
	}
}

// Upstream hỏng sau khi CONNECT đã xong: 502 bên trong kết nối đã giải mã, không đi thẳng.
func TestDecryptNoReuseUpstreamFailsLater(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{modeClose, ""},
		{modeDenyAuth, "proxy authentication failed"},
		{modeReject, "proxy cannot reach"},
		{modeHangReply, "timed out"},
	} {
		for _, scheme := range proxySchemes {
			t.Run(tc.mode+"/"+scheme, func(t *testing.T) {
				real := newPKI(t)
				o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
				px := (&fakeProxy{scheme: scheme, user: upstreamUser, pass: upstreamPass, lateMode: tc.mode, goodConns: 2}).start(t)
				up := px.upstream("office")
				up.NoReuse = true
				opt := decryptOptions{real: real, proxies: []upstream.Proxy{up}}
				if tc.mode == modeHangReply {
					opt.opts = shortTimeouts(300 * time.Millisecond)
				}
				e := startDecrypt(t, opt)
				c := e.open(t, o.named(), targetName)
				for i, want := range []int{200, 200, 502, 502} {
					resp, body := c.do(t, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
					if resp.StatusCode != want {
						t.Fatalf("request %d: got %d %q, want %d", i, resp.StatusCode, body, want)
					}
					if want == 502 && (!strings.Contains(body, `upstream "office"`) || !strings.Contains(body, tc.want)) {
						t.Errorf("request %d: reason %q lacks %q", i, body, tc.want)
					}
					if strings.Contains(body, upstreamPass) {
						t.Errorf("password in response: %q", body)
					}
				}
				for _, d := range e.dials.all() {
					if d != px.addr {
						t.Errorf("direct connection to %s", d)
					}
				}
				if n := o.conns.Load(); n != 2 {
					t.Errorf("server got %d connections, want 2", n)
				}
				if strings.Contains(e.log.String(), upstreamPass) {
					t.Error("password in log")
				}
			})
		}
	}
}

func TestPassthroughIgnoresNoReuse(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	opt := decryptOptions{real: real, passthrough: []string{targetName}}
	px := egressCase{"http", false}.start(t, &opt, true)
	e := startDecrypt(t, opt)
	tc, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: real.pool})
	if err != nil {
		t.Fatal(err)
	}
	c := &tunnelClient{tc, bufio.NewReader(tc)}
	for range 3 {
		if resp, _ := c.do(t, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 {
			t.Errorf("status = %d", resp.StatusCode)
		}
	}
	if n := len(px.accepts.all()); n != 1 {
		t.Errorf("upstream got %d connections, want 1", n)
	}
}

// connLog ghi các path nhận được trên từng kết nối tới server.
type connLog struct {
	mu    sync.Mutex
	conns map[net.Conn][]string
}

type connKey struct{}

// newNamedOrigin chạy server HTTPS có chứng chỉ cho mọi tên trong names.
func newNamedOrigin(t *testing.T, real *pki, names ...string) (port string, l *connLog) {
	t.Helper()
	certs := map[string]*tls.Certificate{}
	for _, n := range names {
		c := goodCert(t, real, n)
		certs[n] = &c
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l = &connLog{conns: map[net.Conn][]string{}}
	srv := &http.Server{
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := r.Context().Value(connKey{}).(net.Conn)
			l.mu.Lock()
			l.conns[c] = append(l.conns[c], r.URL.Path)
			l.mu.Unlock()
			io.WriteString(w, r.URL.Path)
		}),
	}
	go srv.Serve(tls.NewListener(ln, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return certs[h.ServerName], nil
	}}))
	t.Cleanup(func() { srv.Close() })
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, l
}

// Kết nối ra ngoài không được dùng chung giữa các host, cổng, SNI, client hay upstream.
func TestDecryptConnectionsAreNotShared(t *testing.T) {
	const clients, requests = 4, 5
	real := newPKI(t)
	port1, log1 := newNamedOrigin(t, real, "a.test", "b.test", "s.test")
	port2, log2 := newNamedOrigin(t, real, "a.test", "c.test")
	one := (&fakeProxy{scheme: "http"}).start(t)
	two := (&fakeProxy{scheme: "socks5h"}).start(t)
	upTwo := two.upstream("two")
	upTwo.NoReuse = true
	e := startDecrypt(t, decryptOptions{
		real:    real,
		proxies: []upstream.Proxy{one.upstream("one"), upTwo},
		rules:   []upstream.Rule{{Host: "c.test", Upstream: "two"}},
	})
	dests := []struct{ name, connect, sni string }{
		{"a", "a.test:" + port1, "a.test"},
		{"b", "b.test:" + port1, "b.test"},        // cùng server, khác host
		{"sni", "a.test:" + port1, "s.test"},      // cùng địa chỉ, khác SNI
		{"port", "a.test:" + port2, "a.test"},     // cùng host, khác cổng
		{"upstream", "c.test:" + port2, "c.test"}, // cùng server, khác upstream
	}
	var wg sync.WaitGroup
	for _, d := range dests {
		for i := range clients {
			c := e.open(t, d.connect, d.sni)
			wg.Go(func() {
				for j := range requests {
					path := fmt.Sprintf("/%s-%d/%d", d.name, i, j)
					// Host ghi server khác, nhưng request vẫn phải tới server trong CONNECT.
					if _, err := io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: b.test\r\n\r\n"); err != nil {
						t.Error(err)
						return
					}
					resp, err := http.ReadResponse(c.br, nil)
					if err != nil {
						t.Error(err)
						return
					}
					b, _ := io.ReadAll(resp.Body)
					if resp.StatusCode != 200 || string(b) != path {
						t.Errorf("%s: got %d %q", path, resp.StatusCode, b)
					}
				}
			})
		}
	}
	wg.Wait()

	perOwner := map[string]int{}
	for _, l := range []*connLog{log1, log2} {
		for _, paths := range l.conns {
			owner, _, _ := strings.Cut(paths[0][1:], "/")
			perOwner[owner]++
			for _, p := range paths {
				if !strings.HasPrefix(p, "/"+owner+"/") {
					t.Errorf("one connection carried requests of different owners: %v", paths)
				}
			}
		}
	}
	for _, d := range dests {
		for i := range clients {
			want := 1
			if d.name == "upstream" {
				want = requests
			}
			if owner := fmt.Sprintf("%s-%d", d.name, i); perOwner[owner] != want {
				t.Errorf("%s used %d connections, want %d", owner, perOwner[owner], want)
			}
		}
	}
	for _, r := range one.requests.all() {
		if strings.HasPrefix(r.uri, "c.test") {
			t.Error("upstream one was asked for a host of upstream two")
		}
	}
	for _, r := range two.requests.all() {
		if r.host != "c.test" {
			t.Errorf("upstream two was asked for %s", r.host)
		}
	}
}
