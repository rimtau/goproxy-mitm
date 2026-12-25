package proxy_test

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// Test dùng net.Dial vì chúng đóng vai client nối vào proxy.

const wait = 5 * time.Second

type options struct {
	halfClose      time.Duration
	responseHeader time.Duration
	wrap           func(*upstream.Direct) proxy.Upstream // thay Upstream trong test
	router         *upstream.RouterConfig                // đi qua Router thay vì Direct
	log            io.Writer                             // nhận log mức Debug
	idle, header   time.Duration
	decrypt        *proxy.Decrypt
	recorder       proxy.Recorder
	never, only    []string
}

type testProxy struct {
	addr string
	srv  *proxy.Server
}

func startProxy(t *testing.T, o options) *testProxy {
	t.Helper()
	ln, err := proxy.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := upstream.NewDirect(upstream.Options{Self: ln.Addr(), ResponseHeaderTimeout: o.responseHeader})
	var dialer proxy.Upstream = up
	if o.wrap != nil {
		dialer = o.wrap(up)
	}
	if o.router != nil {
		cfg := *o.router
		cfg.Self = ln.Addr()
		router, err := upstream.NewRouter(cfg)
		if err != nil {
			ln.Close()
			t.Fatal(err)
		}
		t.Cleanup(router.Close)
		dialer = router
	}
	logger := slog.New(slog.DiscardHandler)
	if o.log != nil {
		logger = slog.New(slog.NewTextHandler(o.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	srv := proxy.New(proxy.Config{
		Upstream:          dialer,
		Logger:            logger,
		HalfCloseTimeout:  o.halfClose,
		IdleTimeout:       o.idle,
		ReadHeaderTimeout: o.header,
		Decrypt:           o.decrypt,
		Recorder:          o.recorder,
		NeverRecord:       hostList(t, o.never),
		OnlyRecord:        hostList(t, o.only),
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		srv.Shutdown(ctx)
		ln.Close()
		<-done
		up.Close()
	})
	return &testProxy{addr: ln.Addr().String(), srv: srv}
}

// client trả về HTTP client đi qua proxy và không theo redirect.
func (p *testProxy) client(t *testing.T) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		Proxy:              http.ProxyURL(&url.URL{Scheme: "http", Host: p.addr}),
		DisableCompression: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport:     tr,
		Timeout:       4 * wait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, tr
}

func (p *testProxy) dial(t *testing.T) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * wait))
	return c.(*net.TCPConn)
}

// raw gửi nguyên văn một request và đọc response.
func (p *testProxy) raw(t *testing.T, request string) (*http.Response, string) {
	t.Helper()
	c := p.dial(t)
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

// connect mở tunnel tới addr và trả về đầu phía client.
func (p *testProxy) connect(t *testing.T, addr string) (*net.TCPConn, *bufio.Reader) {
	t.Helper()
	c := p.dial(t)
	io.WriteString(c, "CONNECT "+addr+" HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	return c, br
}

// tcpServer chạy handle cho từng kết nối TCP tới.
func tcpServer(t *testing.T, handle func(*net.TCPConn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c.(*net.TCPConn))
			}()
		}
	}()
	return ln.Addr().String()
}

func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(wait):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// checkNoLeak chạy f nhiều lần khi proxy vẫn sống, rồi kiểm tra số goroutine về mức ban đầu.
func checkNoLeak(t *testing.T, f func()) {
	t.Helper()
	const rounds, slack = 20, 5
	f()
	settle(0)
	before := runtime.NumGoroutine()
	for range rounds {
		f()
	}
	if after, ok := settle(before + slack); !ok {
		buf := make([]byte, 1<<18)
		buf = buf[:runtime.Stack(buf, true)]
		t.Errorf("goroutines: %d before, %d after %d rounds\n%s", before, after, rounds, buf)
	}
}

// settle đợi số goroutine xuống tới limit. limit 0 nghĩa là đợi ngắn cho ổn định.
func settle(limit int) (int, bool) {
	deadline := time.Now().Add(wait)
	if limit == 0 {
		deadline = time.Now().Add(200 * time.Millisecond)
	}
	for {
		n := runtime.NumGoroutine()
		if n <= limit {
			return n, true
		}
		if time.Now().After(deadline) {
			return n, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}
