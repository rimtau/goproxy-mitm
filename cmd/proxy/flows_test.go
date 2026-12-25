package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startRun chạy proxy với cấu hình yaml. stop tắt nó và trả về toàn bộ output.
func startRun(t *testing.T, path string) (client *http.Client, stop func() string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	out, done := &lockedBuffer{}, make(chan error, 1)
	go func() { done <- run(ctx, []string{"-config", path}, out) }()
	var addr string
	for deadline := time.Now().Add(10 * time.Second); addr == ""; time.Sleep(5 * time.Millisecond) {
		if _, rest, ok := strings.Cut(out.String(), "listening on "); ok && strings.Contains(rest, "\n") {
			addr, _, _ = strings.Cut(rest, "\n")
		} else if time.Now().After(deadline) {
			cancel()
			t.Fatalf("proxy did not start: %v\n%s", <-done, out)
		}
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), DisableCompression: true}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, func() string {
		tr.CloseIdleConnections()
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
		return out.String()
	}
}

func flows(t *testing.T, args ...string) string {
	t.Helper()
	var out, warn bytes.Buffer
	if err := flowsCommand(args, &out, &warn); err != nil {
		t.Fatalf("flows %q: %v", args, err)
	}
	return out.String() + warn.String()
}

func TestCaptureEndToEnd(t *testing.T) {
	newHome(t)
	const secret = "s3cret"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Set-Cookie", "sid="+secret)
		io.WriteString(w, "reply-body")
	}))
	defer backend.Close()
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ncapture:\n  file: my.jsonl\n  redact_query: [session]\n")
	file := filepath.Join(filepath.Dir(path), "my.jsonl") // tương đối so với file cấu hình
	client, stop := startRun(t, path)
	req, _ := http.NewRequest("POST", backend.URL+"/private-path?session="+secret, strings.NewReader("sent-body"))
	req.Header.Set("Cookie", secret)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	out := stop()

	for _, want := range []string{file, "bodies are NOT redacted", "msg=request method=POST"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{secret, "private-path", "reply-body", "sent-body", "no effect"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%s", bad, out)
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) || !bytes.Contains(raw, []byte("sent-body")) {
		t.Errorf("file = %s", raw)
	}

	table := flows(t, "list", "-file", file)
	lines := strings.Split(strings.TrimSpace(table), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "/private-path") {
		t.Fatalf("list:\n%s", table)
	}
	id := strings.Fields(lines[1])[0]
	if s := flows(t, "show", "-file", file, id); !strings.Contains(s, "reply-body") || !strings.Contains(s, "sent-body") || !strings.Contains(s, "[redacted") {
		t.Errorf("show:\n%s", s)
	}
	if s := flows(t, "show", "-file", file, "-body", "request", id); s != "sent-body" {
		t.Errorf("show -body request = %q", s)
	}
	saved := filepath.Join(t.TempDir(), "body")
	flows(t, "show", "-file", file, "-body", "response", "-out", saved, id)
	if b, _ := os.ReadFile(saved); string(b) != "reply-body" {
		t.Errorf("-out wrote %q", b)
	}
	if err := flowsCommand([]string{"show", "-file", file, "-body", "response", "-out", saved, id}, io.Discard, io.Discard); err == nil {
		t.Error("-out replaced an existing file")
	}
	if s := flows(t, "list", "-file", file, "-host", "other.example"); strings.Contains(s, id) {
		t.Errorf("-host was ignored:\n%s", s)
	}
}

func TestNoCaptureFileMeansNoFiles(t *testing.T) {
	newHome(t)
	for _, extra := range []string{"", "capture:\n  max_body_bytes: 10\n"} {
		path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\n"+extra)
		out, err := runBriefly(t, "-config", path)
		if err != nil || strings.Contains(out, "warning: capture") != (extra != "") {
			t.Errorf("%v\n%s", err, out)
		}
		if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
			t.Errorf("created %v", left)
		}
	}
}

func TestCaptureFileProblemsStopStartup(t *testing.T) {
	newHome(t)
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ncapture:\n  file: f.jsonl\n")
	file := filepath.Join(filepath.Dir(path), "f.jsonl")
	os.Mkdir(file, 0o700)
	if out, err := runBriefly(t, "-config", path); err == nil || !strings.Contains(err.Error(), file) || strings.Contains(out, "listening") {
		t.Errorf("err = %v\n%s", err, out)
	}
	os.Remove(file)

	// Cổng đã có chương trình khác dùng: không được tạo file flow.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := runBriefly(t, "-config", path, "-listen", ln.Addr().String()); err == nil {
		t.Error("the port is taken but run succeeded")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("flow file created although the proxy could not listen")
	}
}

func TestCaptureWithEverythingPassthrough(t *testing.T) {
	newHome(t)
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ntls:\n  passthrough: [\"*\"]\ncapture:\n  file: f.jsonl\n")
	if out, err := runBriefly(t, "-config", path); err != nil || !strings.Contains(out, "warning: capture.file") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestFlowsUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"delete"}, {"list", "extra"}, {"show"}, {"show", "a", "b"},
		{"show", "-body", "both", "a"}, {"show", "-out", "x", "a"}, {"list", "-n", "0"}} {
		if err := flowsCommand(args, io.Discard, io.Discard); err == nil || strings.Contains(err.Error(), "not implemented") {
			t.Errorf("flows %q: err = %v", args, err)
		}
	}
}
