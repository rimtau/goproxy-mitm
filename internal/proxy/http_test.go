package proxy_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/proxy"
)

func TestListenOnlyLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := proxy.Listen(addr)
		if err != nil {
			t.Errorf("Listen(%q) = %v", addr, err)
			continue
		}
		ln.Close()
	}
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "example.com:0", "127.0.0.1", ""} {
		ln, err := proxy.Listen(addr)
		if err == nil {
			ln.Close()
			t.Errorf("Listen(%q) succeeded, want error", addr)
		}
	}
}

func TestForwardGetAndPost(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.Path, body)
	}))
	defer backend.Close()
	client, _ := startProxy(t, options{}).client(t)

	for _, tc := range []struct{ method, body, want string }{
		{"GET", "", "GET /a "},
		{"POST", "hello", "POST /a hello"},
	} {
		req, _ := http.NewRequest(tc.method, backend.URL+"/a", strings.NewReader(tc.body))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated || string(got) != tc.want {
			t.Errorf("%s: %d %q, want 201 %q", tc.method, resp.StatusCode, got, tc.want)
		}
	}
}

func TestForwardRequestHeaders(t *testing.T) {
	type seen struct {
		header http.Header
		uri    string
		host   string
	}
	got := make(chan seen, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Header.Clone(), r.RequestURI, r.Host}
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	resp, _ := startProxy(t, options{}).raw(t, "GET http://"+host+"/p%2Fq?a=1;b=2&c=%zz HTTP/1.1\r\n"+
		"Host: "+host+"\r\n"+
		"X-Keep: one\r\nX-Keep: two\r\n"+
		"X-Forwarded-For: 192.0.2.7\r\nX-Forwarded-Host: h\r\nX-Forwarded-Proto: https\r\nForwarded: for=192.0.2.7\r\n"+
		"Proxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n"+
		"Connection: close, X-Hop, Upgrade\r\nX-Hop: 1\r\nUpgrade: websocket\r\nKeep-Alive: 5\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	s := recv(t, got, "request")

	if s.uri != "/p%2Fq?a=1;b=2&c=%zz" || s.host != host {
		t.Errorf("uri = %q host = %q", s.uri, s.host)
	}
	want := http.Header{
		"X-Keep":            {"one", "two"},
		"X-Forwarded-For":   {"192.0.2.7"},
		"X-Forwarded-Host":  {"h"},
		"X-Forwarded-Proto": {"https"},
		"Forwarded":         {"for=192.0.2.7"},
	}
	// So sánh toàn bộ, nên header bị thêm hoặc sót đều làm test fail.
	if fmt.Sprint(s.header) != fmt.Sprint(want) {
		t.Errorf("headers = %v\nwant      %v", s.header, want)
	}
}

func TestForwardResponseUnchanged(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, "<html>hello</html>")
	zw.Close()

	addr := tcpServer(t, func(c *net.TCPConn) {
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n"+
			"Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\n\r\n", gz.Len())
		c.Write(gz.Bytes())
	})
	resp, body := startProxy(t, options{}).raw(t, "GET http://"+addr+"/ HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
	if body != gz.String() {
		t.Errorf("body changed: got %d bytes, want %d", len(body), gz.Len())
	}
	if got := resp.Header["Set-Cookie"]; !slices.Equal(got, []string{"a=1", "b=2"}) {
		t.Errorf("Set-Cookie = %q", got)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("Content-Encoding = %q", resp.Header.Get("Content-Encoding"))
	}
	for _, h := range []string{"Date", "Content-Type", "X-Hop"} {
		if v, ok := resp.Header[h]; ok {
			t.Errorf("%s = %q, want absent", h, v)
		}
	}
}

func TestForwardDoesNotFollowRedirect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer backend.Close()
	client, _ := startProxy(t, options{}).client(t)
	resp, err := client.Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/next" {
		t.Errorf("got %d Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestForwardStreamsServerSentEvents(t *testing.T) {
	firstRead := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: 1\n")
		w.(http.Flusher).Flush()
		select { // chỉ gửi tiếp sau khi client đã nhận dòng đầu
		case <-firstRead:
			io.WriteString(w, "data: 2\n")
		case <-r.Context().Done():
		}
	}))
	defer backend.Close()
	client, _ := startProxy(t, options{}).client(t)
	client.Timeout = wait
	resp, err := client.Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); line != "data: 1\n" {
		t.Fatalf("first line = %q, %v", line, err)
	}
	close(firstRead)
	if line, err := br.ReadString('\n'); line != "data: 2\n" {
		t.Fatalf("second line = %q, %v", line, err)
	}
}

func TestForwardLargeBodies(t *testing.T) {
	const size = 32 << 20
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	payload := func() io.Reader {
		return io.LimitReader(&repeat{chunk: chunk}, size)
	}
	h := sha256.New()
	io.Copy(h, payload())
	want := fmt.Sprintf("%x", h.Sum(nil))

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			h := sha256.New()
			io.Copy(h, r.Body)
			fmt.Fprintf(w, "%x", h.Sum(nil))
			return
		}
		io.Copy(w, payload())
	}))
	defer backend.Close()
	client, _ := startProxy(t, options{}).client(t)

	resp, err := client.Post(backend.URL, "application/octet-stream", payload())
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != want {
		t.Errorf("upload hash = %.80s, want %s", got, want)
	}

	resp, err = client.Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.Reset()
	n, err := io.Copy(h, resp.Body)
	resp.Body.Close()
	if err != nil || n != size || fmt.Sprintf("%x", h.Sum(nil)) != want {
		t.Errorf("download: %d bytes, err %v, want %d intact bytes", n, err, size)
	}
}

type repeat struct {
	chunk []byte
	off   int
}

func (r *repeat) Read(p []byte) (int, error) {
	n := copy(p, r.chunk[r.off:])
	r.off = (r.off + n) % len(r.chunk)
	return n, nil
}

func TestErrorResponses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	silent := tcpServer(t, func(c *net.TCPConn) { io.Copy(io.Discard, c) })

	p := startProxy(t, options{responseHeader: 100 * time.Millisecond})
	_, port, _ := net.SplitHostPort(p.addr)

	for _, tc := range []struct {
		name, line string
		status     int
		reason     string
	}{
		{"http refused", "GET http://" + closed + "/", 502, "server: "},
		{"connect refused", "CONNECT " + closed, 502, "server: "},
		{"http header timeout", "GET http://" + silent + "/", 502, "server: "},
		{"http loop", "GET http://" + p.addr + "/", 508, "itself"},
		{"http loop by name", "GET http://localhost:" + port + "/", 508, "itself"},
		{"connect loop", "CONNECT " + p.addr, 508, "itself"},
		{"origin form", "GET /", 400, "client: "},
		{"https absolute form", "GET https://example.invalid/", 400, "client: "},
		{"connect without port", "CONNECT example.invalid", 400, "client: "},
		{"connect bad port", "CONNECT example.invalid:0", 400, "client: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := p.raw(t, tc.line+" HTTP/1.1\r\nHost: x\r\n\r\n")
			if resp.StatusCode != tc.status || !strings.Contains(body, tc.reason) {
				t.Errorf("got %d %q, want %d containing %q", resp.StatusCode, body, tc.status, tc.reason)
			}
		})
	}
}

// Client ngắt ở từng giai đoạn: server phải thấy request bị hủy và proxy không rò goroutine.
func TestClientAbortHTTP(t *testing.T) {
	started := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { stopped <- struct{}{} }()
		switch r.URL.Path {
		case "/upload":
			started <- struct{}{}
			io.Copy(io.Discard, r.Body)
			return
		case "/download":
			io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
		}
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")
	p := startProxy(t, options{})

	for _, tc := range []struct{ name, request string }{
		{"waiting for header", "GET http://" + host + "/wait HTTP/1.1\r\nHost: x\r\n\r\n"},
		{"download", "GET http://" + host + "/download HTTP/1.1\r\nHost: x\r\n\r\n"},
		{"upload", "POST http://" + host + "/upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\npart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkNoLeak(t, func() {
				c := p.dial(t)
				io.WriteString(c, tc.request)
				recv(t, started, "request at server")
				c.Close()
				recv(t, stopped, "cancellation at server")
			})
		})
	}
}

func TestShutdownFinishesActiveRequest(t *testing.T) {
	started, release := make(chan struct{}, 1), make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		io.WriteString(w, "done")
	}))
	defer backend.Close()
	p := startProxy(t, options{})
	client, _ := p.client(t)
	body := make(chan string, 1)
	go func() {
		resp, err := client.Get(backend.URL)
		if err != nil {
			body <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		body <- string(b)
	}()
	recv(t, started, "request")
	time.AfterFunc(50*time.Millisecond, func() { close(release) })
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	if err := p.srv.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
	if got := recv(t, body, "response"); got != "done" {
		t.Errorf("body = %q, want done", got)
	}
}
