package upstream

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func newDirect(t *testing.T, opts Options) *Direct {
	t.Helper()
	d := NewDirect(opts)
	t.Cleanup(d.Close)
	return d
}

func TestDialContextConnects(t *testing.T) {
	ln := listen(t)
	c, err := newDirect(t, Options{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := c.RemoteAddr().String(); got != ln.Addr().String() {
		t.Errorf("remote = %s, want %s", got, ln.Addr())
	}
}

func TestDialErrorNamesServerStage(t *testing.T) {
	ln := listen(t)
	addr := ln.Addr().String()
	ln.Close()
	_, err := newDirect(t, Options{}).DialContext(t.Context(), "tcp", addr)
	var de *DialError
	if !errors.As(err, &de) {
		t.Fatalf("err = %v (%T), want *DialError", err, err)
	}
	if de.Addr != addr || !strings.HasPrefix(err.Error(), "server: ") {
		t.Errorf("err = %q, addr = %q", err, de.Addr)
	}
}

func TestDialRejectsSelf(t *testing.T) {
	ln := listen(t)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := newDirect(t, Options{Self: ln.Addr()})
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "::ffff:127.0.0.1"} {
		c, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(host, port))
		if c != nil {
			c.Close()
		}
		if !errors.Is(err, ErrLoop) {
			t.Errorf("%s: err = %v, want ErrLoop", host, err)
		}
	}
	// Cùng IP nhưng khác cổng thì không phải vòng lặp.
	other := listen(t)
	c, err := d.DialContext(t.Context(), "tcp", other.Addr().String())
	if err != nil {
		t.Fatalf("other port: %v", err)
	}
	c.Close()
}

func TestDialHonoursContext(t *testing.T) {
	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := newDirect(t, Options{}).DialContext(ctx, "tcp", ln.Addr().String())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestRoundTripIgnoresProxyEnv(t *testing.T) {
	proxied := make(chan struct{}, 1)
	envProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied <- struct{}{}
	}))
	defer envProxy.Close()
	t.Setenv("HTTP_PROXY", envProxy.URL)
	t.Setenv("http_proxy", envProxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	// Tên .invalid không bao giờ phân giải được, nên chỉ thành công nếu đi qua proxy.
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://target.invalid/", nil)
	resp, err := newDirect(t, Options{}).RoundTrip(req)
	if err == nil {
		resp.Body.Close()
		t.Error("request succeeded, want DNS failure")
	}
	var de *DialError
	if !errors.As(err, &de) {
		t.Errorf("err = %v, want *DialError", err)
	}
	select {
	case <-proxied:
		t.Error("request went through HTTP_PROXY")
	default:
	}
}

func TestRoundTripResponseHeaderTimeout(t *testing.T) {
	ln := listen(t)
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	d := newDirect(t, Options{ResponseHeaderTimeout: 50 * time.Millisecond})
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+ln.Addr().String()+"/", nil)
	resp, err := d.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("err = %v, want timeout", err)
	}
}
