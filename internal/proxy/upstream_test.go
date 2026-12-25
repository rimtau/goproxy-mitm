package proxy_test

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// clientAuth là Proxy-Authorization do chính client gửi. Không ai khác được thấy nó.
const clientAuth = "Basic Y2xpZW50OnNlY3JldA=="

// env gom một proxy thật đang chạy với DNS giả, nhật ký socket và log.
type env struct {
	*testProxy
	dns   *fakeDNS
	dials *syncList[string]
	log   *syncBuffer
}

// startVia chạy proxy thật, mặc định đi qua upstream proxies[0].
func startVia(t *testing.T, opts upstream.Options, rules []upstream.Rule, proxies ...upstream.Proxy) *env {
	t.Helper()
	e := &env{dns: &fakeDNS{}, dials: &syncList[string]{}, log: &syncBuffer{}}
	opts.Resolver = e.dns.resolver()
	opts.OnDial = e.dials.add
	def := upstream.DirectName
	if len(proxies) > 0 {
		def = proxies[0].Name
	}
	e.testProxy = startProxy(t, options{
		log:    e.log,
		router: &upstream.RouterConfig{Options: opts, Proxies: proxies, Rules: rules, Default: def},
	})
	return e
}

// shortTimeouts làm mọi kiểu treo kết thúc nhanh.
func shortTimeouts(d time.Duration) upstream.Options {
	return upstream.Options{ProxyTLSTimeout: d, ProxyReplyTimeout: d, ResponseHeaderTimeout: d}
}

// send gửi GET tới addr, qua HTTP thường hoặc trong tunnel CONNECT.
// Trả về status và body mà client thấy.
func (e *env) send(t *testing.T, kind, addr string) (*http.Response, string) {
	t.Helper()
	head := " HTTP/1.1\r\nHost: " + addr + "\r\nProxy-Authorization: " + clientAuth + "\r\n"
	if kind == "http" {
		return e.raw(t, "GET http://"+addr+"/"+head+"Connection: close\r\n\r\n")
	}
	c := e.dial(t)
	defer c.Close()
	io.WriteString(c, "CONNECT "+addr+head+"\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 200 {
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
		if resp, err = http.ReadResponse(br, nil); err != nil {
			t.Fatalf("in tunnel: %v", err)
		}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

var kinds = []string{"http", "connect"}

// each chạy f cho mọi loại proxy và cả hai kiểu request.
func each(t *testing.T, schemes []string, f func(t *testing.T, scheme, kind string)) {
	for _, scheme := range schemes {
		for _, kind := range kinds {
			t.Run(scheme+"/"+kind, func(t *testing.T) { f(t, scheme, kind) })
		}
	}
}

func TestUpstreamKinds(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		for _, user := range []string{"", "alice"} {
			tg := newTarget(t)
			px := (&fakeProxy{scheme: scheme, user: user, pass: strings.Repeat("p", len(user))}).start(t)
			e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
			resp, body := e.send(t, kind, tg.named())
			if resp.StatusCode != 200 || body != "hello" {
				t.Errorf("user %q: got %d %q, want 200 hello", user, resp.StatusCode, body)
			}
			if n := len(px.requests.all()); n != 1 {
				t.Errorf("user %q: proxy saw %d requests, want 1", user, n)
			}
		}
	})
	each(t, []string{"direct"}, func(t *testing.T, _, kind string) {
		tg := newTarget(t)
		e := startVia(t, upstream.Options{}, nil)
		if resp, body := e.send(t, kind, tg.named()); resp.StatusCode != 200 || body != "hello" {
			t.Errorf("got %d %q, want 200 hello", resp.StatusCode, body)
		}
		// Đối chứng cho TestDeadProxyNeverReachesTarget: bộ đếm có hoạt động.
		if n := len(tg.conns.all()); n != 1 {
			t.Errorf("target saw %d connections, want 1", n)
		}
		if !slices.Contains(e.dials.all(), tg.addr) {
			t.Errorf("dial log %v lacks target %s", e.dials.all(), tg.addr)
		}
	})
}

func TestHTTPProxyRequestForm(t *testing.T) {
	each(t, []string{"http", "https"}, func(t *testing.T, scheme, kind string) {
		tg := newTarget(t)
		px := (&fakeProxy{scheme: scheme}).start(t)
		e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
		e.send(t, kind, tg.named())
		want := proxyRequest{method: "GET", uri: "http://" + tg.named() + "/"}
		if kind == "connect" {
			want = proxyRequest{method: "CONNECT", uri: tg.named()}
		}
		got := px.requests.all()
		if len(got) != 1 || got[0].method != want.method || got[0].uri != want.uri {
			t.Errorf("proxy saw %+v, want %+v", got, want)
		}
	})
}

func TestDeadProxyNeverReachesTarget(t *testing.T) {
	const refused, wrongPassword, diesLater = "cổng đóng", "sai mật khẩu", "chết sau một request"
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		for _, mode := range []string{refused, modeClose, modeHang, modeHangReply, modeReject, modeEchoStatus, wrongPassword, diesLater} {
			if mode == modeEchoStatus && strings.HasPrefix(scheme, "socks") {
				continue
			}
			for _, byName := range []bool{true, false} {
				name := mode + "/IP"
				if byName {
					name = mode + "/tên miền"
				}
				t.Run(name, func(t *testing.T) {
					tg := newTarget(t)
					px := &fakeProxy{scheme: scheme, user: "alice", pass: "right"}
					if mode != refused && mode != wrongPassword && mode != diesLater {
						px.mode = mode
					}
					px.start(t)
					up := px.upstream("office")
					if mode == wrongPassword {
						up.Password = "wrong"
					}
					if mode == refused {
						px.kill()
					}
					e := startVia(t, shortTimeouts(100*time.Millisecond), nil, up)
					addr := tg.addr
					if byName {
						addr = tg.named()
					}
					before := 0
					if mode == diesLater {
						if resp, _ := e.send(t, kind, addr); resp.StatusCode != 200 {
							t.Fatalf("status = %d before proxy died", resp.StatusCode)
						}
						before = len(tg.conns.all())
						px.kill()
					}

					resp, body := e.send(t, kind, addr)
					want := 502
					if mode == modeReject && kind == "http" && !strings.HasPrefix(scheme, "socks") {
						want = 503 // trang lỗi của proxy được chuyển nguyên vẹn
					} else if !strings.Contains(body, `upstream "office": `) {
						t.Errorf("body %q does not name the upstream", body)
					}
					if resp.StatusCode != want {
						t.Errorf("status = %d, want %d", resp.StatusCode, want)
					}
					if n := len(tg.conns.all()) - before; n != 0 {
						t.Errorf("target got %d direct connections, want 0", n)
					}
					for _, a := range e.dials.all() {
						if a != px.addr {
							t.Errorf("socket opened to %s, only proxy %s is allowed", a, px.addr)
						}
					}
				})
			}
		}
	})
}

func TestTargetDNS(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		tg := newTarget(t)
		px := (&fakeProxy{scheme: scheme}).start(t)
		e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
		e.send(t, kind, tg.named())

		wantLocal := scheme == "socks5"
		if got := e.dns.asked(targetName); got != wantLocal {
			t.Errorf("local DNS asked for %s = %v, want %v", targetName, got, wantLocal)
		}
		if !strings.HasPrefix(scheme, "socks") {
			return
		}
		reqs := px.requests.all()
		if len(reqs) != 1 {
			t.Fatalf("SOCKS proxy saw %d requests, want 1", len(reqs))
		}
		wantType, wantHost := byte(3), targetName
		if scheme == "socks5" {
			wantType, wantHost = 1, "127.0.0.1"
		}
		if reqs[0].addrType != wantType || reqs[0].host != wantHost {
			t.Errorf("SOCKS request has type %#x host %q, want %#x %q", reqs[0].addrType, reqs[0].host, wantType, wantHost)
		}
	})
}

func TestProxyAuthorizationNeverReachesTarget(t *testing.T) {
	each(t, append([]string{"direct"}, proxySchemes...), func(t *testing.T, scheme, kind string) {
		tg := newTarget(t)
		var proxies []upstream.Proxy
		var px *fakeProxy
		if scheme != "direct" {
			px = (&fakeProxy{scheme: scheme, user: "alice", pass: "pw"}).start(t)
			proxies = append(proxies, px.upstream("office"))
		}
		e := startVia(t, upstream.Options{}, nil, proxies...)
		if resp, _ := e.send(t, kind, tg.named()); resp.StatusCode != 200 {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		raw := tg.raw.String()
		if strings.Contains(strings.ToLower(raw), "proxy-authorization") {
			t.Errorf("target received Proxy-Authorization:\n%s", raw)
		}
		if want := "GET / HTTP/1.1\r\nHost: " + tg.named() + "\r\n\r\n"; kind == "connect" && raw != want {
			t.Errorf("tunnel changed bytes: %q, want %q", raw, want)
		}
		if px == nil {
			return
		}
		want := basicAuth("alice", "pw")
		if strings.HasPrefix(scheme, "socks") {
			want = "alice:pw"
		}
		if reqs := px.requests.all(); len(reqs) != 1 || !slices.Equal(reqs[0].auth, []string{want}) {
			t.Errorf("proxy saw %+v, want one request with only %q", reqs, want)
		}
	})
}

func TestClientProxyAuthorizationDropped(t *testing.T) {
	// Upstream không cần xác thực: không được chuyển giá trị của client cho nó.
	each(t, []string{"http", "https"}, func(t *testing.T, scheme, kind string) {
		tg := newTarget(t)
		px := (&fakeProxy{scheme: scheme}).start(t)
		e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
		e.send(t, kind, tg.named())
		reqs := px.requests.all()
		if len(reqs) != 1 || len(reqs[0].auth) != 0 {
			t.Errorf("proxy saw %+v, want one request without Proxy-Authorization", reqs)
		}
	})
	// Header lặp lại, viết khác kiểu chữ, và nằm trong trailer.
	for _, scheme := range []string{"direct", "socks5", "socks5h"} {
		t.Run(scheme+"/trailer", func(t *testing.T) {
			tg := newTarget(t)
			var proxies []upstream.Proxy
			if scheme != "direct" {
				proxies = append(proxies, (&fakeProxy{scheme: scheme}).start(t).upstream("office"))
			}
			e := startVia(t, upstream.Options{}, nil, proxies...)
			resp, _ := e.raw(t, "POST http://"+tg.named()+"/ HTTP/1.1\r\nHost: "+tg.named()+"\r\n"+
				"proxy-authorization: "+clientAuth+"\r\nPROXY-AUTHORIZATION: "+clientAuth+"\r\n"+
				"Trailer: Proxy-Authorization\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"+
				"2\r\nhi\r\n0\r\nProxy-Authorization: "+clientAuth+"\r\n\r\n")
			if resp.StatusCode != 200 {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if raw := tg.raw.String(); strings.Contains(strings.ToLower(raw), "proxy-authorization") {
				t.Errorf("target received Proxy-Authorization:\n%s", raw)
			}
		})
	}
}

func TestDirectRuleCarriesNoUpstreamCredentials(t *testing.T) {
	tg := newTarget(t)
	px := (&fakeProxy{scheme: "http", user: "alice", pass: "pw"}).start(t)
	e := startVia(t, upstream.Options{}, []upstream.Rule{{Host: "direct.test", Upstream: upstream.DirectName}}, px.upstream("office"))
	for range 3 {
		e.send(t, "http", tg.named())
		e.send(t, "http", net.JoinHostPort("direct.test", tg.port))
	}
	if n := len(px.requests.all()); n != 3 {
		t.Errorf("proxy saw %d requests, want 3", n)
	}
	if raw := tg.raw.String(); strings.Contains(raw, "Proxy-Authorization") {
		t.Errorf("target received Proxy-Authorization:\n%s", raw)
	}
}

func TestUpstreamAuthFailureIs502(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		for _, creds := range [][2]string{{"", ""}, {"alice", "wrong"}} {
			tg := newTarget(t)
			px := (&fakeProxy{scheme: scheme, user: "alice", pass: "right"}).start(t)
			up := px.upstream("office")
			up.Username, up.Password = creds[0], upstream.Secret(creds[1])
			e := startVia(t, upstream.Options{}, nil, up)
			resp, body := e.send(t, kind, tg.named())
			if want := `upstream "office": proxy authentication failed`; resp.StatusCode != 502 || !strings.Contains(body, want) {
				t.Errorf("creds %v: got %d %q, want 502 %q", creds, resp.StatusCode, body, want)
			}
			if h := resp.Header.Get("Proxy-Authenticate"); h != "" {
				t.Errorf("Proxy-Authenticate %q reached the client", h)
			}
		}
	})
	// 407 do chính server đích trả thì không phải lỗi của upstream.
	for _, scheme := range []string{"direct", "socks5h"} {
		t.Run(scheme+"/407 của server", func(t *testing.T) {
			tg := newTarget(t)
			var proxies []upstream.Proxy
			if scheme != "direct" {
				proxies = append(proxies, (&fakeProxy{scheme: scheme}).start(t).upstream("office"))
			}
			e := startVia(t, upstream.Options{}, nil, proxies...)
			resp, _ := e.raw(t, "GET http://"+tg.named()+"/407 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
			if resp.StatusCode != 407 {
				t.Errorf("status = %d, want 407 unchanged", resp.StatusCode)
			}
		})
	}
}

func TestUpstreamErrorKinds(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		for mode, want := range map[string]string{
			"cổng đóng":   "cannot connect to proxy",
			modeReject:    "proxy cannot reach ",
			modeHangReply: "timed out",
		} {
			if mode == modeReject && kind == "http" && !strings.HasPrefix(scheme, "socks") {
				continue
			}
			tg := newTarget(t)
			px := &fakeProxy{scheme: scheme}
			if mode != "cổng đóng" {
				px.mode = mode
			}
			px.start(t)
			if mode == "cổng đóng" {
				px.kill()
			}
			e := startVia(t, shortTimeouts(100*time.Millisecond), nil, px.upstream("office"))
			resp, body := e.send(t, kind, tg.named())
			if resp.StatusCode != 502 || !strings.HasPrefix(body, `upstream "office": `) || !strings.Contains(body, want) {
				t.Errorf("%s: got %d %q, want 502 with %q", mode, resp.StatusCode, body, want)
			}
		}
	})
}

func TestHungUpstreamTimesOutWithoutLeak(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		for _, mode := range []string{modeHang, modeHangReply} {
			tg := newTarget(t)
			px := (&fakeProxy{scheme: scheme, mode: mode}).start(t)
			e := startVia(t, shortTimeouts(20*time.Millisecond), nil, px.upstream("office"))
			checkNoLeak(t, func() {
				start := time.Now()
				resp, body := e.send(t, kind, tg.named())
				if resp.StatusCode != 502 || !strings.Contains(body, "timed out") {
					t.Errorf("%s: got %d %q, want 502 timed out", mode, resp.StatusCode, body)
				}
				if d := time.Since(start); d > wait {
					t.Errorf("%s: took %v", mode, d)
				}
			})
		}
	})
}

func TestClientAbortDuringUpstreamHandshake(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		tg := newTarget(t)
		px := (&fakeProxy{scheme: scheme, mode: modeHangReply}).start(t)
		e := startVia(t, upstream.Options{}, nil, px.upstream("office")) // timeout mặc định rất dài
		checkNoLeak(t, func() {
			// Kết nối cũ trong pool có thể được dùng lại, nên dữ liệu mới cũng tính.
			activity := func() int { return len(px.accepts.all()) + len(px.ignored.String()) }
			n := activity()
			c := e.dial(t)
			if kind == "http" {
				io.WriteString(c, "GET http://"+tg.named()+"/ HTTP/1.1\r\nHost: x\r\n\r\n")
			} else {
				io.WriteString(c, "CONNECT "+tg.named()+" HTTP/1.1\r\nHost: x\r\n\r\n")
			}
			for deadline := time.Now().Add(wait); activity() == n; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("proxy never saw the request")
				}
			}
			c.Close()
		})
	})
}

func TestPasswordNeverLeaks(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		for _, mode := range []string{modeOK, "cổng đóng", "sai mật khẩu", modeClose, modeHang, modeHangReply, modeReject, modeEchoStatus} {
			if mode == modeEchoStatus && strings.HasPrefix(scheme, "socks") {
				continue
			}
			b := make([]byte, 8)
			rand.Read(b)
			pass := "p@ss :/%\"" + hex.EncodeToString(b)
			tg := newTarget(t)
			px := &fakeProxy{scheme: scheme, user: "alice", pass: pass}
			if mode != "cổng đóng" && mode != "sai mật khẩu" {
				px.mode = mode
			}
			px.start(t)
			up := px.upstream("office")
			switch mode {
			case "cổng đóng":
				px.kill()
			case "sai mật khẩu":
				up.Password += "x" // vẫn chứa pass, nên vẫn tìm được
			}
			e := startVia(t, shortTimeouts(50*time.Millisecond), nil, up)
			resp, body := e.send(t, kind, tg.named())
			var hdr strings.Builder
			resp.Header.Write(&hdr)
			output := e.log.String() + resp.Status + hdr.String() + body

			for _, secret := range []string{
				pass, hex.EncodeToString(b), url.QueryEscape(pass), url.PathEscape(pass),
				basicAuth("alice", pass)[6:], basicAuth("alice", pass+"x")[6:],
				base64.StdEncoding.EncodeToString([]byte(pass)),
			} {
				if strings.Contains(output, secret) {
					t.Errorf("%q: found %q in:\n%s", mode, secret, output)
				}
			}
			// Đối chứng: mật khẩu có được gửi thật.
			if mode == modeOK {
				reqs := px.requests.all()
				if len(reqs) != 1 || !slices.Contains([]string{basicAuth("alice", pass), "alice:" + pass}, strings.Join(reqs[0].auth, "")) {
					t.Errorf("proxy did not receive the password: %+v", reqs)
				}
			} else if !strings.Contains(e.log.String(), "request failed") && resp.StatusCode == 502 {
				t.Errorf("%q: failure was not logged, so this check proves nothing", mode)
			}
		}
	})
}

func TestUpstreamTunnelHalfClose(t *testing.T) {
	for _, scheme := range proxySchemes {
		t.Run(scheme, func(t *testing.T) {
			// Server chỉ trả lời sau khi client đóng chiều ghi.
			addr := tcpServer(t, func(c *net.TCPConn) {
				b, _ := io.ReadAll(c)
				io.WriteString(c, "got "+string(b))
			})
			px := (&fakeProxy{scheme: scheme}).start(t)
			e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
			c, br := e.connect(t, addr)
			io.WriteString(c, "ping")
			c.CloseWrite()
			if got, err := io.ReadAll(br); err != nil || string(got) != "got ping" {
				t.Errorf("got %q, %v, want \"got ping\"", got, err)
			}
			if n := len(px.requests.all()); n != 1 {
				t.Errorf("proxy saw %d requests, want 1", n)
			}
		})
	}
}

func TestUpstreamTunnelKeepsEarlyServerBytes(t *testing.T) {
	for _, scheme := range proxySchemes {
		t.Run(scheme, func(t *testing.T) {
			addr := tcpServer(t, func(c *net.TCPConn) { io.WriteString(c, "-late") })
			px := (&fakeProxy{scheme: scheme, early: "220 early"}).start(t)
			e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
			_, br := e.connect(t, addr)
			if got, err := io.ReadAll(br); err != nil || string(got) != "220 early-late" {
				t.Errorf("got %q, %v, want \"220 early-late\"", got, err)
			}
		})
	}
}

func TestLoopThroughUpstream(t *testing.T) {
	each(t, proxySchemes, func(t *testing.T, scheme, kind string) {
		tg := newTarget(t)
		px := (&fakeProxy{scheme: scheme}).start(t)
		e := startVia(t, upstream.Options{}, nil, px.upstream("office"))
		_, port, _ := net.SplitHostPort(e.addr)
		for _, host := range []string{"127.0.0.1", "127.9.8.7", "::1", "::ffff:127.0.0.1", "localhost", "localhost.", "LocalHost"} {
			resp, _ := e.send(t, kind, net.JoinHostPort(host, port))
			if resp.StatusCode != http.StatusLoopDetected {
				t.Errorf("%s: status = %d, want 508", host, resp.StatusCode)
			}
		}
		if n := len(px.accepts.all()); n != 0 {
			t.Errorf("proxy got %d connections for loop targets, want 0", n)
		}
		// Cổng khác vẫn đi qua upstream.
		for _, host := range []string{"127.0.0.1", "localhost", "localhost."} {
			before := len(px.requests.all())
			resp, _ := e.send(t, kind, net.JoinHostPort(host, tg.port))
			if resp.StatusCode != 200 || len(px.requests.all()) != before+1 {
				t.Errorf("%s other port: status = %d, proxy requests %d, want 200 through proxy", host, resp.StatusCode, len(px.requests.all())-before)
			}
		}
	})
}

func TestPoolIsPerUpstream(t *testing.T) {
	tg := newTarget(t)
	// Hai upstream dùng chung địa chỉ proxy, nên chỉ có pool riêng mới tách được chúng.
	px := (&fakeProxy{scheme: "http"}).start(t)
	e := startVia(t, upstream.Options{}, []upstream.Rule{{Host: "b.test", Upstream: "b"}}, px.upstream("a"), px.upstream("b"))
	client, _ := e.client(t)
	for range 3 {
		for _, host := range []string{"a.test", "b.test"} {
			resp, err := client.Get("http://" + net.JoinHostPort(host, tg.port) + "/")
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	if n := len(px.requests.all()); n != 6 {
		t.Errorf("proxy saw %d requests, want 6", n)
	}
	if n := len(px.accepts.all()); n != 2 {
		t.Errorf("proxy got %d connections, want 2: one reused connection per upstream", n)
	}
}

func TestReuseConnections(t *testing.T) {
	const requests = 5
	for _, scheme := range proxySchemes {
		for _, noReuse := range []bool{false, true} {
			name, want := scheme+"/true", 1
			if noReuse {
				name, want = scheme+"/false", requests
			}
			t.Run(name, func(t *testing.T) {
				tg := newTarget(t)
				px := (&fakeProxy{scheme: scheme, user: "alice", pass: "pw"}).start(t)
				up := px.upstream("office")
				up.NoReuse = noReuse
				e := startVia(t, upstream.Options{}, nil, up)
				// Client giữ một kết nối, nên số kết nối tới proxy chỉ phụ thuộc vào tùy chọn.
				client, _ := e.client(t)
				for range requests {
					resp, err := client.Get("http://" + tg.named() + "/")
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil || resp.StatusCode != 200 || string(body) != "hello" {
						t.Fatalf("got %d %q, %v", resp.StatusCode, body, err)
					}
				}
				if n := len(px.accepts.all()); n != want {
					t.Errorf("proxy got %d connections for %d requests, want %d", n, requests, want)
				}
			})
		}
	}
}

func TestNoReuseClosesConnections(t *testing.T) {
	for _, scheme := range proxySchemes {
		t.Run(scheme, func(t *testing.T) {
			tg := newTarget(t)
			px := (&fakeProxy{scheme: scheme}).start(t)
			up := px.upstream("office")
			up.NoReuse = true
			e := startVia(t, upstream.Options{}, nil, up)
			checkNoLeak(t, func() {
				if resp, _ := e.send(t, "http", tg.named()); resp.StatusCode != 200 {
					t.Errorf("status = %d, want 200", resp.StatusCode)
				}
			})
		})
	}
}

func TestUpstreamCAIsScopedToOneUpstream(t *testing.T) {
	tg := newTarget(t)
	conf, pool := newTLS(t, "127.0.0.1")
	trusted := (&fakeProxy{scheme: "https", tls: conf, pool: pool}).start(t)
	// Cùng chứng chỉ nhưng không khai báo CA.
	untrusted := (&fakeProxy{scheme: "https", tls: conf}).start(t)
	// CA đúng nhưng chứng chỉ cấp cho tên khác.
	otherConf, otherPool := newTLS(t, "other.test")
	wrongName := (&fakeProxy{scheme: "https", tls: otherConf, pool: otherPool}).start(t)
	e := startVia(t, upstream.Options{}, []upstream.Rule{
		{Host: "untrusted.test", Upstream: "untrusted"},
		{Host: "wrongname.test", Upstream: "wrongname"},
	}, trusted.upstream("trusted"), untrusted.upstream("untrusted"), wrongName.upstream("wrongname"))
	for _, kind := range kinds {
		if resp, _ := e.send(t, kind, tg.named()); resp.StatusCode != 200 {
			t.Errorf("trusted %s: status = %d, want 200", kind, resp.StatusCode)
		}
		for _, name := range []string{"untrusted", "wrongname"} {
			resp, body := e.send(t, kind, net.JoinHostPort(name+".test", tg.port))
			if resp.StatusCode != 502 || !strings.Contains(body, `upstream "`+name+`": cannot connect to proxy`) || !strings.Contains(body, "x509") {
				t.Errorf("%s %s: got %d %q, want 502 with x509 error", name, kind, resp.StatusCode, body)
			}
		}
	}
	if n := len(trusted.requests.all()); n != 2 {
		t.Errorf("trusted proxy saw %d requests, want 2", n)
	}
	if n := len(untrusted.requests.all()) + len(wrongName.requests.all()); n != 0 {
		t.Errorf("unverified proxies saw %d requests, want 0", n)
	}
}
