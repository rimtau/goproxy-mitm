package proxy_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/capture"
)

func newFlowFile(t *testing.T, cfg capture.Config) (*capture.File, string) {
	t.Helper()
	cfg.Path = filepath.Join(t.TempDir(), "flows.jsonl")
	if cfg.MaxBody == 0 {
		cfg.MaxBody = 1 << 20
	}
	cfg.MaxFile, cfg.MaxFiles, cfg.Logger = 100<<20, 5, slog.New(slog.DiscardHandler)
	f, _, err := capture.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, cfg.Path
}

const content = "s3cret-content"

func leaky(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	w.Header().Set("X-Reply", content)
	io.WriteString(w, content+"-reply")
}

func requestFor(host string) string {
	return "POST /" + content + "?q=" + content + " HTTP/1.1\r\nHost: " + host + "\r\nX-Note: " + content +
		"\r\nContent-Length: " + fmt.Sprint(len(content)) + "\r\n\r\n" + content
}

// Mọi đường tới một host passthrough: không có dòng nào trong file, kể cả khi request
// không đi qua tunnel.
func TestPassthroughHostsAreNeverInTheFlowFile(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), leaky)
	plain := httptest.NewServer(http.HandlerFunc(leaky))
	defer plain.Close()
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())

	for _, tc := range []struct {
		name string
		send func(t *testing.T, e *decryptEnv)
	}{
		{"host trong CONNECT", func(t *testing.T, e *decryptEnv) {
			c, err := e.tls(t, o.named(), &tls.Config{ServerName: targetName, RootCAs: real.pool})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			roundTrip(t, c, requestFor("x"))
		}},
		{"SNI, CONNECT dùng IP", func(t *testing.T, e *decryptEnv) {
			c, err := e.tls(t, o.addr, &tls.Config{ServerName: targetName, RootCAs: real.pool})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			roundTrip(t, c, requestFor("x"))
		}},
		{"header Host trong kết nối đã giải mã", func(t *testing.T, e *decryptEnv) {
			e.open(t, "other.test:"+o.port, "other.test").do(t, requestFor("TARGET.test.:443"))
		}},
		{"HTTP thường", func(t *testing.T, e *decryptEnv) {
			if resp, body := e.raw(t, strings.Replace(requestFor("x"), "POST /", "POST http://"+targetName+":"+plainPort+"/", 1)); resp.StatusCode != 200 || body != content+"-reply" {
				t.Errorf("got %d %q", resp.StatusCode, body)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, path := newFlowFile(t, capture.Config{})
			e := startDecrypt(t, decryptOptions{real: real, passthrough: []string{targetName}, insecure: []string{"other.test"}, recorder: f})
			tc.send(t, e)
			// Đối chứng: host khác vẫn được ghi, nên file trống không phải do bộ ghi hỏng.
			if resp, _ := e.raw(t, "GET http://other.test:"+plainPort+"/control HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); resp.StatusCode != 200 {
				t.Fatalf("control request: %d", resp.StatusCode)
			}
			f.Close()
			data, _ := os.ReadFile(path)
			if n := bytes.Count(data, []byte("\n")); n != 1 || !bytes.Contains(data, []byte("/control")) {
				t.Errorf("%d lines, want only the control flow:\n%s", n, data)
			}
			if bytes.Contains(data, []byte("q="+content)) || bytes.Contains(bytes.ToLower(data), []byte(targetName)) {
				t.Errorf("the file mentions the passthrough host:\n%s", data)
			}
		})
	}
}

func TestOnlyChosenHostsAreRecorded(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), okHandler)
	plain := httptest.NewServer(http.HandlerFunc(okHandler))
	defer plain.Close()
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
	e := startDecrypt(t, decryptOptions{real: real, only: []string{targetName, "*.api.test"}, insecure: []string{"other.test", "a.api.test"}})
	for _, host := range []string{"other.test", "a.api.test", targetName} {
		if _, body := e.get(t, "https://"+host+":"+o.port+"/tls"); body != "hello" {
			t.Errorf("https %s: %q", host, body)
		}
		if _, body := e.get(t, "http://"+host+":"+plainPort+"/plain"); body != "hello" {
			t.Errorf("http %s: %q", host, body)
		}
	}
	if n := e.ca.Issued(); n != 3 {
		t.Errorf("%d certificates issued; hosts outside the list must still be decrypted", n)
	}
	// Tên trong danh sách khớp với host của CONNECT, dù SNI là tên khác.
	c, err := e.tls(t, o.named(), &tls.Config{ServerName: "other.test", RootCAs: e.pool})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, "GET /connect HTTP/1.1\r\nHost: x\r\n\r\n")
	for _, f := range e.waitFlows(t, 5) {
		if strings.Contains(f.URL, "other.test") && !strings.HasSuffix(f.URL, "/connect") {
			t.Errorf("recorded %s", f.URL)
		}
	}
}

var summary = regexp.MustCompile(`(?m)^time=\S+ level=INFO msg=request (.*)$`)

func (e *decryptEnv) waitSummaries(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		var out []string
		for _, m := range summary.FindAllStringSubmatch(e.log.String(), -1) {
			out = append(out, m[1])
		}
		if len(out) == n {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d summary lines, want %d:\n%s", len(out), n, e.log)
		}
	}
}

func TestSummaryLines(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), leaky)
	plain := httptest.NewServer(http.HandlerFunc(leaky))
	defer plain.Close()
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
	size := len(content + "-reply")

	e := startDecrypt(t, decryptOptions{real: real, passthrough: []string{"tunnel.test"}})
	e.open(t, o.named(), targetName).do(t, requestFor("x"))
	e.raw(t, strings.Replace(requestFor("x"), "POST /", "POST http://plain.test:"+plainPort+"/", 1))
	if resp, err := e.https(t).Head("http://plain.test:" + plainPort + "/"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("HEAD: %v, %v", resp, err)
	}
	e.raw(t, "GET http://nope.example/"+content+" HTTP/1.1\r\nHost: x\r\n\r\n")
	c, err := e.tls(t, "tunnel.test:"+o.port, &tls.Config{ServerName: "tunnel.test", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, requestFor("x"))
	c.Close()

	got := strings.Join(e.waitSummaries(t, 5), "\n")
	for _, want := range []string{
		fmt.Sprintf(`(?m)^method=POST host=target\.test:%s status=200 bytes=%d duration=\S+$`, o.port, size),
		fmt.Sprintf(`(?m)^method=POST host=plain\.test:%s status=200 bytes=%d duration=\S+$`, plainPort, size),
		fmt.Sprintf(`(?m)^method=HEAD host=plain\.test:%s status=200 bytes=0 duration=\S+$`, plainPort),
		`(?m)^method=GET host=nope\.example status=502 bytes=\d+ duration=\S+$`,
		fmt.Sprintf(`(?m)^method=CONNECT host=tunnel\.test:%s status=200 bytes=[1-9]\d{2,} duration=\S+$`, o.port),
	} {
		if !regexp.MustCompile(want).MatchString(got) {
			t.Errorf("no line matches %s in:\n%s", want, got)
		}
	}
	if strings.Contains(e.log.String(), content) {
		t.Errorf("log contains request content:\n%s", e.log)
	}
}

// Client ngắt giữa chừng vẫn có một dòng tóm tắt.
func TestSummaryForInterruptedRequest(t *testing.T) {
	real := newPKI(t)
	o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "part")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	e := startDecrypt(t, decryptOptions{real: real})
	resp, err := e.https(t).Get("https://" + o.named() + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadFull(resp.Body, make([]byte, 4))
	resp.Body.Close()
	if got := e.waitSummaries(t, 1)[0]; !strings.Contains(got, "status=200 bytes=4 ") {
		t.Errorf("summary = %s", got)
	}
}

// Host có thể chứa ký tự điều khiển, vì URL cho phép viết chúng dưới dạng %XX.
func TestSummaryEscapesTerminalControls(t *testing.T) {
	e := startDecrypt(t, decryptOptions{})
	for _, host := range []string{"a%C2%9B31mred.example", "a%E2%80%AEred.example"} {
		e.raw(t, "GET http://"+host+"/ HTTP/1.1\r\nHost: x\r\n\r\n")
	}
	e.raw(t, "CONNECT a\u009b31m.example:443 HTTP/1.1\r\nHost: x\r\n\r\n")
	time.Sleep(50 * time.Millisecond)
	log := e.log.String()
	if !strings.Contains(log, "red.example") || len(summary.FindAllString(log, -1)) < 2 {
		t.Errorf("requests were not logged:\n%q", log)
	}
	if strings.ContainsAny(log, "\x1b\u009b\u202e") {
		t.Errorf("log contains control characters: %q", log)
	}
}

// pattern sinh dữ liệu giả ngẫu nhiên mà không giữ gì trong RAM.
type pattern struct {
	left int64
	x    uint64
	sum  hash.Hash
}

func (p *pattern) Read(b []byte) (int, error) {
	if p.left == 0 {
		return 0, io.EOF
	}
	b = b[:min(int64(len(b)), p.left)]
	for i := range b {
		if i%512 == 0 {
			p.x = p.x*6364136223846793005 + 1442695040888963407
		}
		b[i] = byte(p.x >> (i % 8 * 8))
	}
	p.left -= int64(len(b))
	p.sum.Write(b)
	return len(b), nil
}

// 1 GB mỗi chiều cùng lúc, qua HTTPS đã giải mã, có ghi flow.
func TestHugeBodiesDoNotGrowMemory(t *testing.T) {
	const size, limit = 1 << 30, 32 << 20
	sums := make(chan string, 2)
	hexSum := func(h hash.Hash) string { return fmt.Sprintf("%x", h.Sum(nil)) }
	real := newPKI(t)
	cert := goodCert(t, real, targetName)
	// Không dùng newOrigin vì nó giữ lại mọi byte đã nhận.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			h := sha256.New()
			io.Copy(h, r.Body)
			io.WriteString(w, hexSum(h))
			return
		}
		p := &pattern{left: size, x: 1, sum: sha256.New()}
		io.Copy(w, p)
		sums <- hexSum(p.sum)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	f, path := newFlowFile(t, capture.Config{})
	e := startDecrypt(t, decryptOptions{real: real, recorder: f})
	client := e.https(t)
	client.Timeout = 0
	url := "https://" + targetName + ":" + port + "/"

	heap := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse
	}
	runtime.GC()
	before, peak := heap(), uint64(0)
	stop, sampled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				peak = max(peak, heap())
			}
		}
	}()

	uploaded := make(chan error, 1)
	go func() {
		p := &pattern{left: size, x: 2, sum: sha256.New()}
		req, _ := http.NewRequest("PUT", url, p)
		req.ContentLength = size
		resp, err := client.Do(req)
		if err != nil {
			uploaded <- err
			return
		}
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); string(b) != hexSum(p.sum) {
			err = fmt.Errorf("server received different data: %q", b)
		}
		uploaded <- err
	}()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	resp.Body.Close()
	if err != nil || n != size || hexSum(h) != <-sums {
		t.Errorf("download: %d bytes, %v, or the data changed", n, err)
	}
	if err := <-uploaded; err != nil {
		t.Errorf("upload: %v", err)
	}
	close(stop)
	<-sampled
	t.Logf("heap: %d MiB before, peak %d MiB", before>>20, peak>>20)
	if peak > before+limit {
		t.Errorf("heap grew by %d MiB", (peak-before)>>20)
	}
	f.Close()
	data, _ := os.ReadFile(path)
	if c := bytes.Count(data, []byte(`"size":1073741824,"captured":1048576,"truncated":true,"complete":true`)); c != 2 {
		t.Errorf("%d bodies recorded as 1 GB cut to 1 MiB, want 2 (file has %d bytes)", c, len(data))
	}
}
