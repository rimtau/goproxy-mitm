package proxy_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// rewriteConn sửa các lần ghi của client trước khi ra mạng.
type rewriteConn struct {
	net.Conn
	write func(net.Conn, []byte) error
}

func (c *rewriteConn) Write(b []byte) (int, error) {
	if err := c.write(c.Conn, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// byteByByte gửi từng byte trong một gói TCP riêng.
func byteByByte(c net.Conn, b []byte) error {
	for i := range b {
		if _, err := c.Write(b[i : i+1]); err != nil {
			return err
		}
		if i < 600 { // đủ cho ClientHello; sau đó chỉ cần chia nhỏ
			time.Sleep(50 * time.Microsecond)
		}
	}
	return nil
}

// manyRecords chia handshake record đầu tiên thành các record có tối đa 7 byte.
func manyRecords() func(net.Conn, []byte) error {
	first := true
	return func(c net.Conn, b []byte) error {
		if !first {
			_, err := c.Write(b)
			return err
		}
		first = false
		var out []byte
		for len(b) > 0 {
			n := int(b[3])<<8 | int(b[4])
			head, payload := b[:3], b[5:5+n]
			for part := range chunks(payload, 7) {
				out = append(append(out, head...), 0, byte(len(part)))
				out = append(out, part...)
			}
			b = b[5+n:]
		}
		_, err := c.Write(out)
		return err
	}
}

func chunks(b []byte, n int) func(func([]byte) bool) {
	return func(yield func([]byte) bool) {
		for len(b) > 0 {
			k := min(n, len(b))
			if !yield(b[:k]) {
				return
			}
			b = b[k:]
		}
	}
}

func TestClientHelloArrivesInPieces(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	// Khoảng 45 KB: dài hơn một TLS record (16 KB) và nhiều gói TCP.
	large := []string{"http/1.1"}
	for i := range 180 {
		large = append(large, fmt.Sprintf("%0250d", i))
	}
	plain := func(c net.Conn, b []byte) error { _, err := c.Write(b); return err }
	for _, tc := range []struct {
		name   string
		write  func(net.Conn, []byte) error
		protos []string
	}{
		{"từng byte", byteByByte, nil},
		{"nhiều TLS record", manyRecords(), nil},
		{"lớn", plain, large},
	} {
		for _, pass := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, passthrough=%v", tc.name, pass), func(t *testing.T) {
				opts := decryptOptions{real: real}
				if pass {
					opts.passthrough = []string{targetName} // chỉ khớp SNI, vì CONNECT dùng IP
				}
				e := startDecrypt(t, opts)
				if tc.name == "nhiều TLS record" {
					tc.write = manyRecords()
				}
				raw, _ := e.connect(t, o.addr)
				c := tls.Client(&rewriteConn{raw, tc.write}, &tls.Config{ServerName: targetName, InsecureSkipVerify: true, NextProtos: tc.protos})
				if err := c.Handshake(); err != nil {
					t.Fatal(err)
				}
				byServer := bytes.Equal(c.ConnectionState().PeerCertificates[0].Raw, o.cert.Certificate[0])
				if byServer != pass {
					t.Errorf("certificate from the real server = %v, want %v", byServer, pass)
				}
				if resp, body := roundTrip(t, c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 || body != "hello" {
					t.Errorf("got %d %q", resp.StatusCode, body)
				}
			})
		}
	}
}

func TestUnfinishedClientHelloIsClosed(t *testing.T) {
	addr := tcpServer(t, func(c *net.TCPConn) { io.Copy(io.Discard, c) })
	e := startDecrypt(t, decryptOptions{handshake: 100 * time.Millisecond})
	checkNoLeak(t, func() {
		c, br := e.connect(t, addr)
		c.SetReadDeadline(time.Now().Add(wait))
		c.Write([]byte{22, 3, 1, 1, 0, 1, 0})
		if _, err := br.ReadByte(); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("proxy kept the connection open")
		} else if err == nil {
			t.Fatal("proxy sent data instead of closing")
		}
		c.Close()
	})
	e.waitLog(t, "ClientHello")
}

func TestNonTLSIsTunnelled(t *testing.T) {
	echo := tcpServer(t, func(c *net.TCPConn) { io.Copy(c, c) })
	banner := tcpServer(t, func(c *net.TCPConn) {
		io.WriteString(c, "220 ready\r\n")
		io.Copy(c, c)
	})
	e := startDecrypt(t, decryptOptions{handshake: 300 * time.Millisecond})
	t.Run("client gửi trước", func(t *testing.T) {
		for _, msg := range []string{"s", "SSH-2.0-x\r\n", "GET / HTTP/1.1\r\n\r\n", "\x16not really TLS"} {
			c, br := e.connect(t, echo)
			io.WriteString(c, msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != msg {
				t.Errorf("sent %q, got %q, %v", msg, got, err)
			}
			c.CloseWrite()
			if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
				t.Errorf("after half-close: %q, %v", rest, err)
			}
		}
	})
	t.Run("server gửi trước", func(t *testing.T) {
		c, br := e.connect(t, banner)
		if line, err := br.ReadString('\n'); line != "220 ready\r\n" {
			t.Fatalf("banner %q, %v", line, err)
		}
		io.WriteString(c, "EHLO x\r\n")
		if line, err := br.ReadString('\n'); line != "EHLO x\r\n" {
			t.Errorf("echo %q, %v", line, err)
		}
	})
	if n := len(e.flows.Flows()); n != 0 || e.ca.Issued() != 0 {
		t.Errorf("%d flows and %d certificates for non-TLS traffic", n, e.ca.Issued())
	}
}

func TestSilentTunnelIsClosed(t *testing.T) {
	closed := make(chan struct{}, 100)
	addr := tcpServer(t, func(c *net.TCPConn) {
		io.Copy(io.Discard, c)
		closed <- struct{}{}
	})
	for _, mode := range []string{"giải mã", "passthrough", "tắt giải mã"} {
		t.Run(mode, func(t *testing.T) {
			var p *testProxy
			switch mode {
			case "giải mã":
				p = startDecrypt(t, decryptOptions{idle: 50 * time.Millisecond}).testProxy
			case "passthrough":
				p = startDecrypt(t, decryptOptions{idle: 50 * time.Millisecond, passthrough: []string{"127.0.0.1"}}).testProxy
			default:
				p = startProxy(t, options{idle: 50 * time.Millisecond})
			}
			checkNoLeak(t, func() {
				c, br := p.connect(t, addr)
				c.SetReadDeadline(time.Now().Add(wait))
				if _, err := br.ReadByte(); errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("silent tunnel is still open")
				} else if err == nil {
					t.Fatal("got data")
				}
				recv(t, closed, "server side to close")
				c.Close()
			})
		})
	}
}

// Chỉ đóng tunnel chưa có byte nào. Tunnel đã chạy rồi im lặng thì giữ nguyên.
func TestActiveTunnelOutlivesIdleTimeout(t *testing.T) {
	addr := tcpServer(t, func(c *net.TCPConn) { io.Copy(c, c) })
	e := startDecrypt(t, decryptOptions{idle: 50 * time.Millisecond})
	c, br := e.connect(t, addr)
	for range 2 {
		io.WriteString(c, "x")
		if b, err := br.ReadByte(); b != 'x' {
			t.Fatalf("read %q, %v", b, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestPassthrough(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	for _, tc := range []struct{ name, pattern, host, sni string }{
		{"host trong CONNECT", targetName, targetName, targetName},
		{"host trong CONNECT, SNI khác", targetName, targetName, "other.test"},
		{"SNI, CONNECT dùng IP", targetName, "127.0.0.1", targetName},
		{"wildcard", "*.test", targetName, targetName},
		{"chữ hoa và dấu chấm cuối", "TARGET.test", "Target.Test.", targetName},
		{"IP", "127.0.0.1", "127.0.0.1", ""},
		{"mọi host", "*", targetName, targetName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startDecrypt(t, decryptOptions{real: real, passthrough: []string{"unrelated.example", tc.pattern}})
			c, err := e.tls(t, net.JoinHostPort(tc.host, o.port), &tls.Config{ServerName: tc.sni, InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(c.ConnectionState().PeerCertificates[0].Raw, o.cert.Certificate[0]) {
				t.Error("client did not receive the server's own certificate")
			}
			if resp, body := roundTrip(t, c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 200 || body != "hello" {
				t.Errorf("got %d %q", resp.StatusCode, body)
			}
			c.Close()
			if n := len(e.flows.Flows()); n != 0 || e.ca.Issued() != 0 {
				t.Errorf("%d flows recorded, %d certificates issued; want none", n, e.ca.Issued())
			}
		})
	}
	// Đối chứng: host không khớp vẫn bị giải mã.
	e := startDecrypt(t, decryptOptions{real: real, passthrough: []string{"unrelated.example"}})
	if e.get(t, "https://"+o.named()); e.ca.Issued() != 1 || len(e.waitFlows(t, 1)) != 1 {
		t.Error("host outside passthrough was not decrypted")
	}
}

func TestPassthroughFollowsUpstreamRules(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	px := (&fakeProxy{scheme: "socks5h"}).start(t)
	e := startDecrypt(t, decryptOptions{real: real, passthrough: []string{targetName}, proxies: []upstream.Proxy{px.upstream("px")}})
	c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: real.pool})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if r := px.requests.all(); len(r) != 1 || r[0].host != targetName {
		t.Errorf("upstream saw %+v", r)
	}
	px.kill()
	if resp, _ := e.raw(t, "CONNECT "+o.named()+" HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != 502 {
		t.Errorf("dead upstream: %d, want 502", resp.StatusCode)
	}
	for _, d := range e.dials.all() {
		if d != px.addr {
			t.Errorf("direct connection to %s", d)
		}
	}
}

// afterHello cho client gửi xong ClientHello, rồi thay mọi thứ sau đó bằng end.
func afterHello(end func(net.Conn)) func(net.Conn, []byte) error {
	first := true
	return func(c net.Conn, b []byte) error {
		if first {
			first = false
			_, err := c.Write(b)
			return err
		}
		end(c)
		return io.ErrClosedPipe
	}
}

func TestClientRejectionIsExplained(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	badRecord := append([]byte{23, 3, 3, 0, 32}, make([]byte, 32)...)
	for name, tc := range map[string]struct {
		cfg   *tls.Config
		write func(net.Conn, []byte) error
	}{
		"alert, TLS 1.2": {cfg: &tls.Config{MaxVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}},
		"alert, TLS 1.3": {cfg: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: x509.NewCertPool()}},
		// OpenSSL với TLS 1.3 làm Go báo "bad record MAC".
		"record sai khóa":       {&tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}, afterHello(func(c net.Conn) { c.Write(badRecord) })},
		"đóng giữa lúc bắt tay": {&tls.Config{InsecureSkipVerify: true}, afterHello(func(c net.Conn) { c.Close() })},
		"RST giữa lúc bắt tay":  {&tls.Config{InsecureSkipVerify: true}, afterHello(func(c net.Conn) { c.(*net.TCPConn).SetLinger(0); c.Close() })},
	} {
		t.Run(name, func(t *testing.T) {
			e := startDecrypt(t, decryptOptions{real: real})
			raw, _ := e.connect(t, o.named())
			var conn net.Conn = raw
			if tc.write != nil {
				conn = &rewriteConn{raw, tc.write}
			}
			tc.cfg.ServerName = targetName
			if err := tls.Client(conn, tc.cfg).Handshake(); err == nil {
				t.Fatal("handshake succeeded")
			}
			e.waitLog(t, "WARN", "host="+targetName, "rejected", "CA", "pinning", "tls.passthrough")
		})
	}
}

func TestSilentCloseSuggestsPinningAfterThreeTimes(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	open := func(t *testing.T, e *decryptEnv, request bool) {
		t.Helper()
		c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
		if err != nil {
			t.Fatal(err)
		}
		if request {
			roundTrip(t, c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		}
		c.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Run("ba lần", func(t *testing.T) {
		e := startDecrypt(t, decryptOptions{real: real})
		open(t, e, false)
		open(t, e, false)
		if strings.Contains(e.log.String(), "pinning") {
			t.Errorf("warned too early:\n%s", e.log)
		}
		open(t, e, false)
		e.waitLog(t, "WARN", "host="+targetName, "may", "pinning", "tls.passthrough")
	})
	t.Run("đã có request thành công", func(t *testing.T) {
		e := startDecrypt(t, decryptOptions{real: real})
		open(t, e, true)
		for range 4 {
			open(t, e, false)
		}
		if strings.Contains(e.log.String(), "pinning") {
			t.Errorf("warned about a working client:\n%s", e.log)
		}
	})
}

func TestHTTP2OnlyClientIsNotCalledPinning(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	e := startDecrypt(t, decryptOptions{real: real, http1Only: []string{targetName}})
	if _, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool, NextProtos: []string{"h2"}}); err == nil {
		t.Fatal("handshake succeeded")
	}
	e.waitLog(t, "WARN", "host="+targetName, "HTTP/1.1", "tls.passthrough")
	if strings.Contains(e.log.String(), "pinning") {
		t.Errorf("log blames pinning:\n%s", e.log)
	}
}

// Client bắt tay xong mà im lặng thì cũng phải bị đóng.
func TestDecryptedSilentClientIsClosed(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	e := startDecrypt(t, decryptOptions{real: real, header: 100 * time.Millisecond})
	c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: e.pool})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(wait))
	if _, err := bufio.NewReader(c).ReadByte(); err != io.EOF {
		t.Errorf("read = %v, want the proxy to close", err)
	}
	if strings.Contains(e.log.String(), "pinning") {
		t.Errorf("proxy closed the connection itself but blames the client:\n%s", e.log)
	}
}
