package proxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/ca/catest"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

func TestDecryptRecordsPlaintext(t *testing.T) {
	const reqSecret, respSecret = "request-secret-42", "response-secret-43"
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Out", "o")
		w.WriteHeader(201)
		fmt.Fprintf(w, "%s host=%s in=%s %s", respSecret, r.Host, r.Header.Get("X-In"), b)
	})
	e := startDecrypt(t, decryptOptions{real: real})
	url := "https://" + o.named() + "/a%2Fb//c?q=1;2"
	req, _ := http.NewRequest("POST", url, strings.NewReader(reqSecret))
	req.Header.Set("X-In", "i")
	resp, err := e.https(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if want := respSecret + " host=" + o.named() + " in=i " + reqSecret; resp.StatusCode != 201 || body != want {
		t.Errorf("got %d %q, want 201 %q", resp.StatusCode, body, want)
	}
	if !resp.TLS.PeerCertificates[0].Equal(mustLeaf(t, e, targetName)) {
		t.Error("client did not get a certificate from the proxy's CA")
	}
	if resp.TLS.NegotiatedProtocol != "http/1.1" && resp.TLS.NegotiatedProtocol != "" {
		t.Errorf("ALPN = %q", resp.TLS.NegotiatedProtocol)
	}
	f := e.waitFlows(t, 1)[0]
	if f.Method != "POST" || f.URL != url || f.Status != 201 || f.Err != nil || string(f.RequestBody) != reqSecret ||
		string(f.ResponseBody) != body || f.RequestHeader.Get("X-In") != "i" || f.ResponseHeader.Get("X-Out") != "o" {
		t.Errorf("flow = %+v", f)
	}
	if !strings.HasPrefix(o.plain.String(), "POST /a%2Fb//c?q=1;2 HTTP/1.1\r\n") {
		t.Errorf("server received %.60q", o.plain.String())
	}
}

func mustLeaf(t *testing.T, e *decryptEnv, host string) *x509.Certificate {
	t.Helper()
	c, err := e.ca.Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestDecryptNames(t *testing.T) {
	for _, tc := range []struct {
		name, listen, connect string // connect rỗng là địa chỉ IP của server
		sni                   string // rỗng là không gửi SNI
		cert                  string // tên trong chứng chỉ, cả của server lẫn của proxy
	}{
		{"SNI", "", targetName, targetName, targetName},
		{"SNI khác host trong CONNECT", "", "", "other.test", "other.test"},
		{"không có SNI, host là tên", "", targetName, "", targetName},
		{"không có SNI, host là IPv4", "", "", "", "127.0.0.1"},
		{"không có SNI, host là IPv6", "[::1]:0", "", "", "::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := newPKI(t)
			o := newOrigin(t, tc.listen, goodCert(t, real, tc.cert), okHandler)
			e := startDecrypt(t, decryptOptions{real: real})
			addr := o.addr
			if tc.connect != "" {
				addr = net.JoinHostPort(tc.connect, o.port)
			}
			c, err := e.tls(t, addr, &tls.Config{ServerName: tc.sni, InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			peer := c.ConnectionState().PeerCertificates[0]
			if _, err := peer.Verify(x509.VerifyOptions{Roots: e.pool, DNSName: tc.cert}); err != nil {
				t.Errorf("proxy certificate: %v", err)
			}
			resp, body := roundTrip(t, c, "GET / HTTP/1.1\r\nHost: "+tc.cert+"\r\n\r\n")
			if resp.StatusCode != 200 || body != "hello" {
				t.Errorf("got %d %q", resp.StatusCode, body)
			}
		})
	}
}

// Request luôn tới server ghi trong CONNECT, dù Host hay URL ghi gì.
func TestDecryptIgnoresHostHeaderForRouting(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Host) })
	e := startDecrypt(t, decryptOptions{real: real})
	for _, req := range []string{
		"GET / HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n",
		"GET http://elsewhere.test/ HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n",
	} {
		c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
		if err != nil {
			t.Fatal(err)
		}
		if resp, body := roundTrip(t, c, req); resp.StatusCode != 200 || body != "elsewhere.test" {
			t.Errorf("got %d %q", resp.StatusCode, body)
		}
	}
	if e.dns.asked("elsewhere.test") {
		t.Error("proxy looked up the Host header")
	}
}

func TestDecryptConcurrentClientsShareOneCertificate(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	e := startDecrypt(t, decryptOptions{real: real})
	errc := make(chan error, 50)
	for range cap(errc) {
		client := e.https(t)
		go func() {
			resp, err := client.Get("https://" + o.named())
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode != 200 {
					err = errors.New(resp.Status)
				}
			}
			errc <- err
		}()
	}
	for range cap(errc) {
		if err := recv(t, errc, "response"); err != nil {
			t.Error(err)
		}
	}
	if n := e.ca.Issued(); n != 1 {
		t.Errorf("issued %d certificates, want 1", n)
	}
}

func TestDecryptBadServerCertificateIs502(t *testing.T) {
	real, stranger := newPKI(t), newPKI(t)
	selfSigned, _ := newTLS(t, targetName)
	for name, tc := range map[string]struct {
		cert tls.Certificate
		want string // rỗng nếu chứng chỉ tốt
	}{
		"chứng chỉ tốt": {goodCert(t, real, targetName), ""},
		"tự ký":         {selfSigned.Certificates[0], "unknown authority"},
		"CA lạ":         {goodCert(t, stranger, targetName), "unknown authority"},
		"hết hạn":       {real.issue(t, targetName, time.Now().Add(-time.Hour)), "expired"},
		"sai tên":       {goodCert(t, real, "wrong.test"), "wrong.test"},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOrigin(t, "", tc.cert, okHandler)
			e := startDecrypt(t, decryptOptions{real: real})
			client := e.https(t)
			for range 2 { // lần thứ hai không được tốt hơn lần đầu
				resp, err := client.Get("https://" + o.named())
				if err != nil {
					t.Fatal(err)
				}
				body := readBody(t, resp)
				if tc.want == "" {
					if resp.StatusCode != 200 {
						t.Errorf("got %d %q, want 200", resp.StatusCode, body)
					}
					continue
				}
				if resp.StatusCode != 502 || !strings.Contains(body, "server:") || !strings.Contains(body, tc.want) {
					t.Errorf("got %d %q, want 502 naming %q", resp.StatusCode, body, tc.want)
				}
			}
			if tc.want != "" && o.plain.String() != "" {
				t.Errorf("server received HTTP data: %q", o.plain.String())
			}
		})
	}
}

func TestInsecureHostsIsPerHost(t *testing.T) {
	stranger := newPKI(t)
	bad := newOrigin(t, "", goodCert(t, stranger, "x.test"), okHandler)
	e := startDecrypt(t, decryptOptions{insecure: []string{"dev.test"}})
	if resp, body := e.get(t, "https://dev.test:"+bad.port); resp.StatusCode != 200 {
		t.Errorf("insecure host: %d %q", resp.StatusCode, body)
	}
	e.waitLog(t, "WARN", "dev.test", "not checked")
	if resp, _ := e.get(t, "https://other.test:"+bad.port); resp.StatusCode != 502 {
		t.Errorf("other host: %d, want 502", resp.StatusCode)
	}
}

// ca_file của upstream không làm chứng chỉ của server đích được tin.
func TestUpstreamCADoesNotVouchForServers(t *testing.T) {
	proxyPKI := newPKI(t)
	px := (&fakeProxy{scheme: "https", pool: proxyPKI.pool,
		tls: &tls.Config{Certificates: []tls.Certificate{goodCert(t, proxyPKI, "127.0.0.1")}}}).start(t)
	o := newOrigin(t, "", goodCert(t, proxyPKI, targetName), okHandler)
	e := startDecrypt(t, decryptOptions{proxies: []upstream.Proxy{px.upstream("px")}})
	resp, body := e.get(t, "https://"+o.named())
	if resp.StatusCode != 502 || !strings.Contains(body, "unknown authority") {
		t.Errorf("got %d %q, want 502 for an unknown authority", resp.StatusCode, body)
	}
	if px.accepts.all() == nil {
		t.Error("upstream was not used")
	}
}

func TestDecryptThroughUpstreamNeverGoesDirect(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	px := (&fakeProxy{scheme: "http"}).start(t)
	e := startDecrypt(t, decryptOptions{real: real, proxies: []upstream.Proxy{px.upstream("px")}})
	client := e.https(t)
	get := func(want int) {
		t.Helper()
		resp, err := client.Get("https://" + o.named())
		if err != nil {
			t.Fatal(err)
		}
		if body := readBody(t, resp); resp.StatusCode != want {
			t.Errorf("got %d %q, want %d", resp.StatusCode, body, want)
		}
	}
	get(200)
	px.kill()
	get(502) // cùng kết nối của client, proxy phải mở lại đường ra
	for _, d := range e.dials.all() {
		if d != px.addr {
			t.Errorf("direct connection to %s", d)
		}
	}
	if e.dns.asked(targetName) {
		t.Error("target name was resolved locally")
	}
}

func TestDecryptDropsProxyAuthorization(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	e := startDecrypt(t, decryptOptions{real: real})
	c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := roundTrip(t, c, "POST / HTTP/1.1\r\nHost: x\r\nProxy-Authorization: "+clientAuth+
		"\r\nTransfer-Encoding: chunked\r\nTrailer: Proxy-Authorization\r\n\r\n1\r\nx\r\n0\r\nProxy-Authorization: "+clientAuth+"\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if got := o.plain.String(); got == "" || strings.Contains(strings.ToLower(got), "proxy-auth") {
		t.Errorf("server received %q", got)
	}
}

// Server đóng kết nối mở sẵn trước khi client gửi request: phải mở kết nối khác.
func TestDecryptReplacesStaleConnection(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	first := make(chan struct{})
	seen := false
	front := tcpServer(t, func(c *net.TCPConn) {
		if !seen {
			seen = true
			c.Close()
			close(first)
			return
		}
		out, err := net.Dial("tcp", o.addr)
		if err == nil {
			relay(c, c, out)
		}
	})
	e := startDecrypt(t, decryptOptions{real: real})
	c := e.dial(t)
	_, port, _ := net.SplitHostPort(front)
	addr := net.JoinHostPort(targetName, port)
	// ClientHello đi liền sau CONNECT, để proxy không coi đây là tunnel đã chết.
	io.WriteString(c, "CONNECT "+addr+" HTTP/1.1\r\nHost: x\r\n\r\n")
	tc := tls.Client(&skipReply{Conn: c}, &tls.Config{ServerName: targetName, RootCAs: e.pool})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	recv(t, first, "server to close the first connection")
	time.Sleep(50 * time.Millisecond)
	if resp, body := roundTrip(t, tc, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 {
		t.Errorf("got %d %q", resp.StatusCode, body)
	}
}

// skipReply bỏ qua phản hồi CONNECT ở đầu luồng đọc.
type skipReply struct {
	net.Conn
	done bool
}

func (c *skipReply) Read(b []byte) (int, error) {
	if !c.done {
		var got []byte
		one := make([]byte, 1)
		for !bytes.HasSuffix(got, []byte("\r\n\r\n")) {
			if _, err := io.ReadFull(c.Conn, one); err != nil {
				return 0, err
			}
			got = append(got, one[0])
		}
		if !bytes.HasPrefix(got, []byte("HTTP/1.1 200")) {
			return 0, fmt.Errorf("CONNECT: %q", got)
		}
		c.done = true
	}
	return c.Conn.Read(b)
}

func TestDecryptWebSocketIsRefusedClearly(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	e := startDecrypt(t, decryptOptions{real: real})
	c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
	if err != nil {
		t.Fatal(err)
	}
	resp, body := roundTrip(t, c, "GET /chat HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: x\r\n\r\n")
	if resp.StatusCode != 501 || !strings.Contains(body, "WebSocket") || !strings.Contains(body, "tls.passthrough") {
		t.Errorf("got %d %q, want 501 with a passthrough hint", resp.StatusCode, body)
	}
	e.waitLog(t, "WARN", "WebSocket", targetName, "tls.passthrough")
	if o.plain.String() != "" {
		t.Errorf("server received %q", o.plain.String())
	}
}

// secrets là các giá trị không bao giờ được xuất hiện trong log.
const (
	secPath   = "s3cret-path"
	secQuery  = "s3cret-query"
	secAuth   = "s3cret-auth"
	secCookie = "s3cret-cookie"
	secBody   = "s3cret-body"
	secReply  = "s3cret-reply"
)

func secretRequest(connection string) string {
	return "POST /" + secPath + "?token=" + secQuery + " HTTP/1.1\r\nHost: " + targetName + "\r\nAuthorization: Bearer " + secAuth +
		"\r\nCookie: sid=" + secCookie + "\r\n" + connection + "Content-Length: 11\r\n\r\n" + secBody
}

// rawOrigin là server TLS trả lời bằng đúng các byte được đưa.
func rawOrigin(t *testing.T, cert tls.Certificate, reply string) string {
	addr := tcpServer(t, func(c *net.TCPConn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		buf := make([]byte, 4096)
		if n, _ := tc.Read(buf); n == 0 {
			return
		}
		io.WriteString(tc, reply)
		tc.CloseWrite()
		tc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		io.Copy(io.Discard, tc)
	})
	_, port, _ := net.SplitHostPort(addr)
	return net.JoinHostPort(targetName, port)
}

func TestDecryptedContentNeverReachesLog(t *testing.T) {
	real := newPKI(t)
	good := goodCert(t, real, targetName)
	all := secPath + secQuery + secAuth + secCookie + secBody + secReply
	dead := (&fakeProxy{scheme: "http"}).start(t)
	for name, tc := range map[string]struct {
		addr       string
		connection string
		proxies    []upstream.Proxy
		before     func()
		logged     string // dòng log phải có, để chắc là lỗi đã xảy ra
	}{
		"thành công": {addr: newOrigin(t, "", good, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", secCookie)
			io.WriteString(w, secReply)
		}).named()},
		"chứng chỉ sai":     {addr: newOrigin(t, "", goodCert(t, newPKI(t), targetName), okHandler).named(), logged: "unknown authority"},
		"status hỏng":       {addr: rawOrigin(t, good, "HTTP/1.1 "+all+"\r\n\r\n"), logged: "status=502"},
		"không phải HTTP":   {addr: rawOrigin(t, good, all+"\r\n\r\n"), logged: "status=502"},
		"header hỏng":       {addr: rawOrigin(t, good, "HTTP/1.1 200 OK\r\n"+all+"\r\n\r\n"), logged: "status=502"},
		"chunk hỏng":        {addr: rawOrigin(t, good, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"+all+"\r\n"), logged: "interrupted"},
		"trailer hỏng":      {addr: rawOrigin(t, good, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n"+all+"\r\n\r\n"), logged: "interrupted"},
		"body bị cắt":       {addr: rawOrigin(t, good, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"+all), logged: "interrupted"},
		"server im lặng":    {addr: rawOrigin(t, good, ""), logged: "status=502"},
		"WebSocket":         {addr: rawOrigin(t, good, ""), connection: "Connection: Upgrade\r\nUpgrade: websocket\r\n", logged: "WebSocket"},
		"upstream chết":     {addr: newOrigin(t, "", good, okHandler).named(), proxies: []upstream.Proxy{dead.upstream("px")}, before: dead.kill, logged: "status=502"},
		"request không hợp": {addr: rawOrigin(t, good, ""), connection: all + "\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := startDecrypt(t, decryptOptions{real: real, proxies: tc.proxies})
			c, err := e.tls(t, tc.addr, &tls.Config{ServerName: targetName, RootCAs: e.pool})
			if err != nil {
				t.Fatal(err)
			}
			if tc.before != nil {
				tc.before()
			}
			io.WriteString(c, secretRequest(tc.connection))
			c.CloseWrite()
			io.Copy(io.Discard, c)
			c.Close()
			if tc.logged != "" {
				e.waitLog(t, tc.logged)
			}
			time.Sleep(20 * time.Millisecond)
			log := e.log.String()
			for _, s := range []string{secPath, secQuery, secAuth, secCookie, secBody, secReply} {
				if strings.Contains(log, s) {
					t.Errorf("log contains %q:\n%s", s, log)
				}
			}
			for _, k := range []any{e.caKey, leafKey(t, e, targetName)} {
				if form := catest.Find(t, log, k); form != "" {
					t.Errorf("log contains a private key as %s", form)
				}
			}
		})
	}
}

func leafKey(t *testing.T, e *decryptEnv, host string) any {
	t.Helper()
	c, err := e.ca.Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	return c.PrivateKey
}

func TestDecryptLogsMethodHostStatus(t *testing.T) {
	o := newOrigin(t, "", goodCert(t, newPKI(t), targetName), okHandler)
	e := startDecrypt(t, decryptOptions{})
	e.get(t, "https://"+o.named()+"/x")
	e.waitLog(t, "method=GET", "host="+targetName, "status=502", "unknown authority")
}

func TestDecryptLargeBodies(t *testing.T) {
	const size = 16 << 20
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Header().Set("X-Got", fmt.Sprint(n))
		io.CopyN(w, zeros{}, size)
	})
	e := startDecrypt(t, decryptOptions{real: real})
	resp, err := e.https(t).Post("https://"+o.named(), "x/y", io.LimitReader(zeros{}, size))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil || resp.Header.Get("X-Got") != fmt.Sprint(size) {
		t.Errorf("received %d (%v), server got %s; want %d both ways", n, err, resp.Header.Get("X-Got"), size)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestDecryptClientAbortNoLeak(t *testing.T) {
	real := newPKI(t)
	hang := make(chan struct{})
	defer close(hang)
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "x")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-hang:
		}
	})
	e := startDecrypt(t, decryptOptions{real: real})
	cfg := &tls.Config{ServerName: targetName, RootCAs: e.pool}
	t.Run("giữa lúc bắt tay", func(t *testing.T) {
		checkNoLeak(t, func() {
			c, _ := e.connect(t, o.named())
			c.Write([]byte{22, 3, 1, 1, 0, 1})
			c.Close()
		})
	})
	t.Run("sau khi bắt tay", func(t *testing.T) {
		checkNoLeak(t, func() {
			c, err := e.tls(t, o.named(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
		})
	})
	t.Run("giữa response", func(t *testing.T) {
		checkNoLeak(t, func() {
			c, err := e.tls(t, o.named(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			if _, err := io.ReadFull(c, make([]byte, 15)); err != nil {
				t.Fatal(err)
			}
			c.NetConn().Close()
		})
	})
}

func TestShutdownWithDecryptedConnections(t *testing.T) {
	real := newPKI(t)
	entered, release := make(chan struct{}), make(chan struct{})
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(entered)
			<-release
		}
		io.WriteString(w, "done")
	})
	e := startDecrypt(t, decryptOptions{real: real})
	idle, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, idle, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	client := e.https(t)
	got := make(chan string, 1)
	go func() {
		resp, err := client.Get("https://" + o.named() + "/slow")
		if err != nil {
			got <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got <- string(b)
	}()
	recv(t, entered, "slow request")
	ctx, cancel := context.WithTimeout(t.Context(), 2*wait)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- e.srv.Shutdown(ctx) }()
	if _, err := io.Copy(io.Discard, idle); err != nil {
		t.Errorf("idle connection: %v", err)
	}
	select {
	case err := <-stopped:
		t.Errorf("Shutdown returned %v while a request was running", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if s := recv(t, got, "slow response"); s != "done" {
		t.Errorf("slow request got %q", s)
	}
	if err := recv(t, stopped, "Shutdown"); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
}

// Header Proxy-Authenticate, 407... của server đích không liên quan tới proxy này.
func TestDecryptPassesServerStatusThrough(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(407) })
	e := startDecrypt(t, decryptOptions{real: real})
	if resp, _ := e.get(t, "https://"+o.named()); resp.StatusCode != 407 {
		t.Errorf("status = %d, want the server's 407", resp.StatusCode)
	}
	if !slices.Contains(e.dials.all(), o.addr) {
		t.Error("server was not dialled")
	}
}
