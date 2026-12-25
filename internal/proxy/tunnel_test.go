package proxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

func TestConnectHTTPS(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure")
	}))
	defer backend.Close()
	client, tr := startProxy(t, options{}).client(t)
	tr.TLSClientConfig = &tls.Config{RootCAs: backend.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}

	resp, err := client.Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "secure" {
		t.Errorf("got %d %q", resp.StatusCode, body)
	}
	// Chưa giải mã: client phải thấy chứng chỉ của chính server.
	if !resp.TLS.PeerCertificates[0].Equal(backend.Certificate()) {
		t.Error("client did not receive the server's own certificate")
	}
}

func TestConnectForwardsEarlyBytes(t *testing.T) {
	addr := tcpServer(t, func(c *net.TCPConn) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err == nil {
			c.Write(bytes.ToUpper(buf))
		}
	})
	c := startProxy(t, options{}).dial(t)
	io.WriteString(c, "CONNECT "+addr+" HTTP/1.1\r\nHost: x\r\n\r\nearly")
	got, err := io.ReadAll(c)
	if err != nil || !bytes.HasSuffix(got, []byte("\r\n\r\nEARLY")) {
		t.Errorf("got %q, %v", got, err)
	}
}

// Client đóng chiều ghi rồi server mới gửi phản hồi: không được mất byte nào.
func TestHalfCloseKeepsFinalResponse(t *testing.T) {
	const size = 8 << 20
	addr := tcpServer(t, func(c *net.TCPConn) {
		io.Copy(io.Discard, c) // chỉ xong khi CloseWrite của client được chuyển tới
		time.Sleep(50 * time.Millisecond)
		c.Write(make([]byte, size))
	})
	c, br := startProxy(t, options{}).connect(t, addr)
	io.WriteString(c, "request")
	c.CloseWrite()
	n, err := io.Copy(io.Discard, br)
	if err != nil || n != size {
		t.Errorf("got %d bytes, %v; want %d", n, err, size)
	}
}

// Chiều ngược lại: server đóng chiều ghi trước, client vẫn gửi tiếp được.
func TestServerHalfCloseKeepsClientData(t *testing.T) {
	const size = 8 << 20
	got := make(chan int64, 1)
	addr := tcpServer(t, func(c *net.TCPConn) {
		c.CloseWrite()
		n, _ := io.Copy(io.Discard, c)
		got <- n
	})
	c, br := startProxy(t, options{}).connect(t, addr)
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("read = %v, want EOF", err)
	}
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	c.CloseWrite()
	if n := recv(t, got, "client data"); n != size {
		t.Errorf("server got %d bytes, want %d", n, size)
	}
}

// Server không chịu đóng sau half-close: hết thời gian im lặng thì đóng cả hai đầu.
func TestHalfCloseTimeout(t *testing.T) {
	const timeout = 200 * time.Millisecond
	serverClosed := make(chan struct{}, 1)
	addr := tcpServer(t, func(c *net.TCPConn) {
		io.Copy(io.Discard, c)
		// Không gửi gì, không đóng. Ghi thử cho tới khi thấy proxy đã đóng hẳn.
		time.Sleep(2 * timeout)
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				serverClosed <- struct{}{}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	c, br := startProxy(t, options{halfClose: timeout}).connect(t, addr)
	start := time.Now()
	c.CloseWrite()
	n, _ := io.Copy(io.Discard, br)
	if d := time.Since(start); n != 0 || d < timeout*9/10 || d > wait {
		t.Errorf("client closed after %v with %d bytes, want about %v and 0 bytes", d, n, timeout)
	}
	recv(t, serverClosed, "server side to be closed")
}

// Có dữ liệu thì thời gian im lặng tính lại từ đầu.
func TestHalfCloseTimeoutResetsOnData(t *testing.T) {
	const timeout = 400 * time.Millisecond
	const chunks = 12
	addr := tcpServer(t, func(c *net.TCPConn) {
		io.Copy(io.Discard, c)
		for range chunks { // tổng 1,2 giây, gấp ba lần timeout
			time.Sleep(timeout / 4)
			c.Write([]byte("x"))
		}
	})
	c, br := startProxy(t, options{halfClose: timeout}).connect(t, addr)
	c.CloseWrite()
	n, err := io.Copy(io.Discard, br)
	if err != nil || n != chunks {
		t.Errorf("got %d bytes, %v; want %d", n, err, chunks)
	}
}

// Khi chưa half-close thì tunnel im lặng bao lâu cũng được.
func TestIdleTunnelStaysOpen(t *testing.T) {
	addr := tcpServer(t, func(c *net.TCPConn) { io.Copy(c, c) })
	c, br := startProxy(t, options{halfClose: 50 * time.Millisecond}).connect(t, addr)
	time.Sleep(300 * time.Millisecond)
	io.WriteString(c, "x")
	if b, err := br.ReadByte(); b != 'x' {
		t.Errorf("read %q, %v after idle", b, err)
	}
}

// closeRecorder báo khi proxy đóng hẳn kết nối tới server, phân biệt với CloseWrite.
type closeRecorder struct {
	*net.TCPConn
	closed chan struct{}
	once   sync.Once
}

func (c *closeRecorder) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.TCPConn.Close()
}

type recordingUpstream struct {
	*upstream.Direct
	conns chan *closeRecorder
}

func (u *recordingUpstream) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := u.Direct.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	r := &closeRecorder{TCPConn: c.(*net.TCPConn), closed: make(chan struct{})}
	u.conns <- r
	return r, nil
}

// Client ngắt đột ngột (RST): đóng phía server ngay, không đợi timeout half-close.
func TestClientResetClosesServer(t *testing.T) {
	addr := tcpServer(t, func(c *net.TCPConn) {
		c.Write([]byte("x"))
		<-t.Context().Done() // im lặng, không đọc, không đóng
	})
	conns := make(chan *closeRecorder, 1)
	p := startProxy(t, options{
		halfClose: time.Hour,
		wrap: func(d *upstream.Direct) proxy.Upstream {
			return &recordingUpstream{Direct: d, conns: conns}
		},
	})
	c, br := p.connect(t, addr)
	if _, err := br.ReadByte(); err != nil {
		t.Fatal(err)
	}
	c.SetLinger(0)
	c.Close()
	recv(t, recv(t, conns, "server connection").closed, "server connection to be closed")
}

func TestTunnelNoGoroutineLeak(t *testing.T) {
	silent := tcpServer(t, func(c *net.TCPConn) {
		buf := make([]byte, 1)
		for { // không bao giờ tự đóng khi mới thấy EOF
			if _, err := c.Read(buf); err != nil {
				break
			}
		}
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	p := startProxy(t, options{halfClose: 50 * time.Millisecond})
	t.Run("client closes", func(t *testing.T) {
		checkNoLeak(t, func() {
			c, _ := p.connect(t, silent)
			c.Close()
		})
	})
	echo := tcpServer(t, func(c *net.TCPConn) { io.Copy(c, c) })
	t.Run("normal close", func(t *testing.T) {
		checkNoLeak(t, func() {
			c, br := p.connect(t, echo)
			io.WriteString(c, "hi")
			c.CloseWrite()
			if b, err := io.ReadAll(br); string(b) != "hi" {
				t.Errorf("echo = %q, %v", b, err)
			}
		})
	})
}

func TestShutdownClosesTunnels(t *testing.T) {
	addr := tcpServer(t, func(c *net.TCPConn) { io.Copy(c, c) })
	p := startProxy(t, options{halfClose: time.Hour})
	_, br := p.connect(t, addr)
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	if err := p.srv.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Error("tunnel still open after Shutdown")
	}
}
