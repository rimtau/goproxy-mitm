package capture

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/private"
	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const wait = 10 * time.Second

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func config(t *testing.T) (Config, *syncBuffer) {
	log := &syncBuffer{}
	return Config{
		Path: filepath.Join(t.TempDir(), "flows.jsonl"), MaxBody: 1 << 10, MaxFile: 1 << 20, MaxFiles: 3,
		Logger: slog.New(slog.NewTextHandler(log, nil)),
	}, log
}

func open(t *testing.T, cfg Config) *File {
	t.Helper()
	f, warnings, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %q", warnings)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// records đọc các file từ cũ tới mới; mọi dòng phải là JSON trọn vẹn.
func records(t *testing.T, path string) []Record {
	t.Helper()
	var out []Record
	for i := 20; i >= 0; i-- {
		name := path
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		data, err := os.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		out = append(out, parse(t, name, data)...)
	}
	return out
}

func parse(t *testing.T, name string, data []byte) []Record {
	t.Helper()
	var out []Record
	if len(data) > 0 && data[len(data)-1] != '\n' {
		t.Errorf("%s does not end with a newline", name)
	}
	for line := range bytes.Lines(data) {
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("%s: broken line %.200q: %v", name, line, err)
		}
		out = append(out, r)
	}
	return out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(wait); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// chain là một proxy thật đứng giữa client và server, ghi flow bằng f.
type chain struct {
	client *http.Client
	server *httptest.Server
	proxy  *proxy.Server
}

func newChain(t *testing.T, f proxy.Recorder, h http.HandlerFunc) *chain {
	t.Helper()
	backend := httptest.NewServer(h)
	t.Cleanup(backend.Close)
	ln, err := proxy.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := upstream.NewDirect(upstream.Options{Self: ln.Addr()})
	srv := proxy.New(proxy.Config{Upstream: up, Logger: slog.New(slog.DiscardHandler), Recorder: f})
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(ln) }()
	tr := &http.Transport{
		Proxy:              http.ProxyURL(&url.URL{Scheme: "http", Host: ln.Addr().String()}),
		DisableCompression: true, MaxIdleConnsPerHost: 300,
	}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		<-done
		up.Close()
	})
	return &chain{&http.Client{Transport: tr, Timeout: 3 * wait}, backend, srv}
}

func (c *chain) do(t *testing.T, method, path string, body string) string {
	t.Helper()
	req, _ := http.NewRequest(method, c.server.URL+path, strings.NewReader(body))
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%s %s = %d, %v", method, path, resp.StatusCode, err)
	}
	return string(b)
}

func echo(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	w.Write(b)
}

func TestFileRecordsFlows(t *testing.T) {
	cfg, _ := config(t)
	f := open(t, cfg)
	c := newChain(t, f, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=s3cret")
		w.WriteHeader(201)
		io.WriteString(w, "xin chào <b>")
	})
	req, _ := http.NewRequest("POST", c.server.URL+"/p?a=1&token=s3cret", strings.NewReader("ping"))
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	rs := records(t, cfg.Path)
	if len(rs) != 1 {
		t.Fatalf("%d records", len(rs))
	}
	r := rs[0]
	if r.Version != 1 || r.ID == "" || r.State != "done" || r.Error != "" || r.InterruptedBy != "" || r.Method != "POST" ||
		r.Start.IsZero() || r.DurationMS < 0 || r.Host != c.server.Listener.Addr().String() || r.URL != c.server.URL+"/p?a=1&token=[redacted]" {
		t.Errorf("record = %+v", r)
	}
	if q := r.Request; q.Body != "ping" || q.Size != 4 || q.Captured != 4 || q.Truncated || !q.Complete ||
		q.Headers.Get("Authorization") != "Bearer [redacted, 6 bytes]" {
		t.Errorf("request = %+v", q)
	}
	if p := r.Response; p == nil || p.Status != 201 || p.Body != "xin chào <b>" || !p.Complete || p.Truncated ||
		p.Headers.Get("Set-Cookie") != "[redacted, 10 bytes]" {
		t.Errorf("response = %+v", p)
	}
	raw, _ := os.ReadFile(cfg.Path)
	if bytes.Contains(raw, []byte("s3cret")) || !bytes.Contains(raw, []byte("<b>")) {
		t.Errorf("file = %s", raw)
	}
}

// Chạy lại thì ghi nối tiếp. Dòng dở dang do lần trước bị tắt đột ngột không được làm
// hỏng dòng mới.
func TestFileContinuesAfterRestart(t *testing.T) {
	cfg, _ := config(t)
	for i := range 2 {
		f := open(t, cfg)
		newChain(t, f, echo).do(t, "POST", "/", fmt.Sprint("run", i))
		f.Close()
	}
	rs := records(t, cfg.Path)
	if len(rs) != 2 || rs[0].Request.Body != "run0" || rs[1].Request.Body != "run1" || rs[0].ID == rs[1].ID {
		t.Fatalf("records = %+v", rs)
	}
	w, _ := os.OpenFile(cfg.Path, os.O_APPEND|os.O_WRONLY, 0)
	io.WriteString(w, `{"v":1,"id":"torn`)
	w.Close()
	f := open(t, cfg)
	newChain(t, f, echo).do(t, "POST", "/", "run2")
	f.Close()
	raw, _ := os.ReadFile(cfg.Path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if last := lines[len(lines)-1]; !json.Valid([]byte(last)) || !strings.Contains(last, "run2") {
		t.Errorf("last line = %q", last)
	}
}

func TestFileBodyLimit(t *testing.T) {
	for _, limit := range []int64{0, 100} {
		cfg, _ := config(t)
		cfg.MaxBody = limit
		f := open(t, cfg)
		c := newChain(t, f, echo)
		sizes := []int64{0, 99, 100, 101, 1 << 20}
		for _, n := range sizes {
			body := strings.Repeat("abcdefghij", int(n/10)+1)[:n]
			if got := c.do(t, "POST", "/", body); got != body {
				t.Errorf("limit %d, size %d: the client got %d bytes", limit, n, len(got))
			}
		}
		f.Close()
		rs := records(t, cfg.Path)
		if len(rs) != len(sizes) {
			t.Fatalf("%d records", len(rs))
		}
		for i, r := range rs {
			for _, m := range []Message{r.Request, *r.Response} {
				want := min(sizes[i], limit)
				if m.Size != sizes[i] || m.Captured != want || int64(len(m.Body)) != want || m.Truncated != (sizes[i] > limit) || !m.Complete {
					t.Errorf("limit %d, size %d: size=%d captured=%d body=%d truncated=%v complete=%v",
						limit, sizes[i], m.Size, m.Captured, len(m.Body), m.Truncated, m.Complete)
				}
			}
		}
	}
}

func TestFileBodyEncoding(t *testing.T) {
	var all []byte
	for i := range 256 {
		all = append(all, byte(i))
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	io.WriteString(w, "hello")
	w.Close()
	cfg, _ := config(t)
	cfg.MaxBody = 256
	f := open(t, cfg)
	c := newChain(t, f, echo)
	cut := strings.Repeat("a", 255) + "ế" // giới hạn rơi vào giữa ký tự
	tests := []struct {
		body, text string
		raw        []byte
	}{
		{string(all), "", all},
		{gz.String(), "", gz.Bytes()},
		{"dòng 1\r\n\tdòng 2\u2028", "dòng 1\r\n\tdòng 2\u2028", nil},
		{"\x1b[31mred", "", []byte("\x1b[31mred")},
		{cut, cut[:255], nil},
		{"abc\xe1\xba", "", []byte("abc\xe1\xba")},
	}
	for _, tc := range tests {
		c.do(t, "POST", "/", tc.body)
	}
	f.Close()
	rs := records(t, cfg.Path)
	if len(rs) != len(tests) {
		t.Fatalf("%d records", len(rs))
	}
	for i, tc := range tests {
		if m := rs[i].Response; m.Body != tc.text || !bytes.Equal(m.Base64, tc.raw) || m.Captured != int64(len(tc.text)+len(tc.raw)) {
			t.Errorf("%.20q: body = %.40q, base64 = %.40q, captured %d", tc.body, m.Body, m.Base64, m.Captured)
		}
	}
}

func TestFileRotation(t *testing.T) {
	for _, files := range []int{1, 2, 4} {
		cfg, _ := config(t)
		cfg.MaxFile, cfg.MaxFiles = 8<<10, files
		f := open(t, cfg)
		c := newChain(t, f, echo)
		for i := range 60 {
			c.do(t, "POST", "/", fmt.Sprintf("%04d%s", i, strings.Repeat("x", 500)))
		}
		f.Close()
		found, _ := filepath.Glob(cfg.Path + "*")
		found = slices.DeleteFunc(found, func(s string) bool { return strings.HasSuffix(s, ".lock") })
		if len(found) != files {
			t.Errorf("%d files, want %d: %v", len(found), files, found)
		}
		for _, name := range found {
			if fi, _ := os.Stat(name); fi.Size() > cfg.MaxFile {
				t.Errorf("%s has %d bytes", name, fi.Size())
			}
			if err := private.Check(name); err != nil {
				t.Error(err)
			}
		}
		rs := records(t, cfg.Path)
		for i, r := range rs {
			if want := fmt.Sprintf("%04d", 60-len(rs)+i); r.Request.Body[:4] != want {
				t.Errorf("record %d is %s, want %s", i, r.Request.Body[:4], want)
			}
		}
	}
}

func TestFileOpenChecks(t *testing.T) {
	cfg, _ := config(t)
	f := open(t, cfg)
	if _, _, err := Open(cfg); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("second proxy: err = %v", err)
	}
	f.Close()

	for _, suffix := range []string{".1", ".7"} { // cả file đã xoay cũng phải an toàn
		os.Mkdir(cfg.Path+suffix, 0o700)
		if _, _, err := Open(cfg); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("%s is a directory: err = %v", suffix, err)
		}
		os.Remove(cfg.Path + suffix)
	}

	// Giảm max_files không được tự xóa file cũ.
	for _, suffix := range []string{".2", ".3"} {
		p, err := private.Create(cfg.Path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		p.Close()
	}
	f, warnings, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if len(warnings) != 1 || !strings.Contains(warnings[0], cfg.Path+".3") || strings.Contains(warnings[0], cfg.Path+".2") {
		t.Errorf("warnings = %q", warnings)
	}
	if _, err := os.Stat(cfg.Path + ".3"); err != nil {
		t.Error(err)
	}
}

// fakeDisk là đĩa trong RAM có thể đầy, treo, hoặc không cho đổi tên.
type fakeDisk struct {
	mu         sync.Mutex
	files      map[string]*fakeFile
	full       bool
	noRename   bool
	hang       chan struct{} // khác nil thì mọi lần ghi đợi kênh này
	writes     int
	peak       int
	maxPerFile int
}

type fakeFile struct {
	d    *fakeDisk
	data []byte
}

func newFakeDisk() *fakeDisk { return &fakeDisk{files: map[string]*fakeFile{}} }

func (d *fakeDisk) set(f func()) { d.mu.Lock(); defer d.mu.Unlock(); f() }

func (d *fakeDisk) Open(path string) (diskFile, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if f := d.files[path]; f != nil {
		return f, nil
	}
	return nil, fs.ErrNotExist
}

func (d *fakeDisk) Create(path string) (diskFile, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.files[path] != nil {
		return nil, fs.ErrExist
	}
	f := &fakeFile{d: d}
	d.files[path] = f
	return f, nil
}

func (d *fakeDisk) Rename(from, to string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.noRename && !strings.HasSuffix(from, ".1") {
		return errors.New("sharing violation")
	}
	if d.files[from] == nil {
		return fs.ErrNotExist
	}
	d.files[to] = d.files[from]
	delete(d.files, from)
	return nil
}

func (d *fakeDisk) Remove(path string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.files, path)
	return nil
}

func (d *fakeDisk) Exists(path string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.files[path] != nil, nil
}

func (d *fakeDisk) content(path string) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.files[path] == nil {
		return nil
	}
	return bytes.Clone(d.files[path].data)
}

func (f *fakeFile) WriteAt(b []byte, off int64) (int, error) {
	f.d.mu.Lock()
	hang := f.d.hang
	f.d.mu.Unlock()
	if hang != nil {
		<-hang
	}
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	f.d.writes++
	var err error
	if f.d.full {
		b, err = b[:len(b)/2], &fs.PathError{Op: "write", Path: "flows.jsonl", Err: syscall.ENOSPC}
	}
	if int(off) > len(f.data) {
		return 0, errors.New("write past the end")
	}
	f.data = append(f.data[:off], b...)
	total := 0
	for _, x := range f.d.files {
		total += len(x.data)
		f.d.maxPerFile = max(f.d.maxPerFile, len(x.data))
	}
	f.d.peak = max(f.d.peak, total)
	return len(b), err
}

func (f *fakeFile) ReadAt(b []byte, off int64) (int, error) {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	return bytes.NewReader(f.data).ReadAt(b, off)
}

func (f *fakeFile) Truncate(n int64) error {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	f.data = f.data[:n]
	return nil
}

func (f *fakeFile) Size() (int64, error) {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	return int64(len(f.data)), nil
}

func (f *fakeFile) Close() error { return nil }

var countField = regexp.MustCompile(`count=(\d+)`)

func TestFileDiskFull(t *testing.T) {
	cfg, log := config(t)
	d := newFakeDisk()
	cfg.disk, cfg.RetryAfter, cfg.ReportEvery = d, 100*time.Millisecond, time.Hour
	f := open(t, cfg)
	c := newChain(t, f, echo)
	c.do(t, "POST", "/", "before")
	eventually(t, "the first flow", func() bool { return len(d.content(cfg.Path)) > 0 })
	d.set(func() { d.full = true })
	for i := range 20 {
		c.do(t, "POST", "/", fmt.Sprint("lost", i))
	}
	eventually(t, "a warning", func() bool { return strings.Contains(log.String(), "level=WARN") })
	if n := strings.Count(log.String(), "level=WARN"); n != 1 || !strings.Contains(log.String(), syscall.ENOSPC.Error()) {
		t.Errorf("%d warnings:\n%s", n, log)
	}
	if got := parse(t, "disk", d.content(cfg.Path)); len(got) != 1 {
		t.Errorf("%d lines while the disk is full", len(got))
	}
	d.set(func() { d.full = false })
	time.Sleep(2 * cfg.RetryAfter)
	c.do(t, "POST", "/", "after")
	eventually(t, "recording to resume", func() bool { return bytes.Contains(d.content(cfg.Path), []byte("after")) })
	f.Close()
	got := parse(t, "disk", d.content(cfg.Path))
	if len(got) < 2 || got[0].Request.Body != "before" || got[len(got)-1].Request.Body != "after" {
		t.Errorf("records = %+v", got)
	}
	checkTotal(t, log, 22-len(got))
}

// checkTotal đòi dòng log cuối cùng báo đúng tổng số flow đã mất.
func checkTotal(t *testing.T, log *syncBuffer, want int) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	last := lines[len(lines)-1]
	m := countField.FindStringSubmatch(last)
	if m == nil || m[1] != strconv.Itoa(want) || !strings.Contains(last, "total") {
		t.Errorf("last log line = %q, want a total of %d", last, want)
	}
}

// Đĩa treo không được làm request chờ, dù hết RAM hay hết chỗ trong hàng đợi trước.
func TestFileDiskHangs(t *testing.T) {
	t.Run("RAM", func(t *testing.T) { testDiskHangs(t, 64<<10, 0) })
	t.Run("hàng đợi", func(t *testing.T) { testDiskHangs(t, 0, 8) })
}

func testDiskHangs(t *testing.T, memory int64, queue int) {
	cfg, log := config(t)
	d := newFakeDisk()
	d.hang = make(chan struct{})
	defer close(d.hang)
	cfg.disk, cfg.memoryLimit, cfg.queueLength, cfg.CloseTimeout, cfg.ReportEvery = d, memory, queue, 200*time.Millisecond, time.Hour
	f := open(t, cfg)
	c := newChain(t, f, echo)
	start := time.Now()
	const n = 300
	for range n {
		c.do(t, "POST", "/", strings.Repeat("x", 1000))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("requests took %v", d)
	}
	if n := strings.Count(log.String(), "level=WARN"); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, log)
	}
	start = time.Now()
	f.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Close took %v", d)
	}
	checkTotal(t, log, n)
}

func TestFileCannotRotate(t *testing.T) {
	cfg, log := config(t)
	d := newFakeDisk()
	cfg.disk, cfg.MaxFile, cfg.MaxFiles, cfg.RetryAfter = d, 4<<10, 3, time.Millisecond
	f := open(t, cfg)
	c := newChain(t, f, echo)
	send := func(prefix string, n int) {
		for i := range n {
			c.do(t, "POST", "/", fmt.Sprint(prefix, i, strings.Repeat("x", 500)))
			time.Sleep(3 * time.Millisecond)
		}
	}
	send("a", 12) // đủ để có .1 và .2
	eventually(t, "rotation", func() bool { return d.content(cfg.Path+".1") != nil })
	d.set(func() { d.noRename = true })
	send("b", 20)
	oldest := parse(t, ".1", d.content(cfg.Path+".1"))
	kept := parse(t, ".2", d.content(cfg.Path+".2"))
	if len(oldest)+len(kept) == 0 {
		t.Error("failed rotations destroyed the older files")
	}
	d.set(func() { d.noRename = false })
	send("c", 10)
	f.Close()
	if d.maxPerFile > int(cfg.MaxFile) || d.peak > int(cfg.MaxFile)*cfg.MaxFiles {
		t.Errorf("largest file %d, peak total %d", d.maxPerFile, d.peak)
	}
	last := parse(t, "current", d.content(cfg.Path))
	if len(last) == 0 || !strings.HasPrefix(last[len(last)-1].Request.Body, "c9") {
		t.Errorf("recording did not resume")
	}
	if !strings.Contains(log.String(), "sharing violation") {
		t.Errorf("log:\n%s", log)
	}
}

// Vượt giới hạn RAM thì mất nguyên flow, không có flow bị cắt ngầm.
func TestFileMemoryLimit(t *testing.T) {
	cfg, log := config(t)
	cfg.MaxBody, cfg.memoryLimit, cfg.MaxFile = 64<<10, 1<<20, 64<<20
	f := open(t, cfg)
	const n = 200
	var ready sync.WaitGroup
	ready.Add(n)
	release := make(chan struct{})
	half := bytes.Repeat([]byte("y"), 32<<10)
	c := newChain(t, f, func(w http.ResponseWriter, r *http.Request) {
		w.Write(half)
		w.(http.Flusher).Flush()
		<-release
		w.Write(half)
	})
	var peak atomic.Int64
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			resp, err := c.client.Get(c.server.URL)
			if err != nil {
				t.Error(err)
				ready.Done()
				return
			}
			defer resp.Body.Close()
			io.ReadFull(resp.Body, make([]byte, len(half)))
			ready.Done()
			if k, err := io.Copy(io.Discard, resp.Body); err != nil || k != int64(len(half)) {
				t.Errorf("rest of body = %d, %v", k, err)
			}
		})
	}
	ready.Wait()
	peak.Store(f.memoryUsed())
	close(release)
	wg.Wait()
	f.Close()
	if p := peak.Load(); p > cfg.memoryLimit || p == 0 {
		t.Errorf("holding %d bytes, limit %d", p, cfg.memoryLimit)
	}
	if used := f.memoryUsed(); used != 0 {
		t.Errorf("%d bytes still reserved after Close", used)
	}
	rs := records(t, cfg.Path)
	for _, r := range rs {
		if r.State != "done" || r.Response.Truncated || r.Response.Size != 64<<10 || r.Response.Captured != 64<<10 {
			t.Errorf("record %s: %s, size %d, captured %d", r.ID, r.State, r.Response.Size, r.Response.Captured)
		}
	}
	if len(rs) == 0 || len(rs) == n {
		t.Errorf("%d of %d flows recorded", len(rs), n)
	}
	checkTotal(t, log, n-len(rs))
}

// stream gửi vài sự kiện SSE rồi giữ kết nối cho tới khi end đóng.
func stream(end <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-end:
			io.WriteString(w, "data: 2\n\n")
		case <-r.Context().Done():
		}
	}
}

func (c *chain) event(t *testing.T) *http.Response {
	t.Helper()
	resp, err := c.client.Get(c.server.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 9)
	if _, err := io.ReadFull(resp.Body, b); err != nil || string(b) != "data: 1\n\n" {
		t.Fatalf("event = %q, %v", b, err)
	}
	return resp
}

func TestFileLongStream(t *testing.T) {
	cfg, _ := config(t)
	cfg.OpenAfter = 50 * time.Millisecond
	f := open(t, cfg)
	end := make(chan struct{})
	c := newChain(t, f, stream(end))
	resp := c.event(t)
	defer resp.Body.Close()
	eventually(t, "the open record", func() bool { b, _ := os.ReadFile(cfg.Path); return len(b) > 0 })
	o := records(t, cfg.Path)[0]
	if o.State != "open" || o.Response == nil || o.Response.Status != 200 || o.Response.Body != "" || o.Response.Headers.Get("Content-Type") != "text/event-stream" {
		t.Errorf("open record = %+v", o)
	}
	close(end)
	io.Copy(io.Discard, resp.Body)
	f.Close()
	rs := records(t, cfg.Path)
	if len(rs) != 2 || rs[1].ID != o.ID || rs[1].State != "done" || rs[1].Response.Body != "data: 1\n\ndata: 2\n\n" {
		t.Errorf("records = %+v", rs)
	}
}

func TestFileInterruptedFlows(t *testing.T) {
	check := func(t *testing.T, cfg Config, by string) {
		t.Helper()
		rs := records(t, cfg.Path)
		if len(rs) != 1 {
			t.Fatalf("%d records", len(rs))
		}
		if r := rs[0]; r.State != "interrupted" || r.InterruptedBy != by || r.Response == nil || r.Response.Complete ||
			r.Response.Body != "data: 1\n\n" || r.Response.Truncated {
			t.Errorf("record = %+v, response %+v", r, r.Response)
		}
	}
	t.Run("client", func(t *testing.T) {
		cfg, _ := config(t)
		f := open(t, cfg)
		c := newChain(t, f, stream(nil))
		c.event(t).Body.Close()
		eventually(t, "the record", func() bool { b, _ := os.ReadFile(cfg.Path); return len(b) > 0 })
		f.Close()
		check(t, cfg, "client")
	})
	t.Run("server", func(t *testing.T) {
		cfg, _ := config(t)
		f := open(t, cfg)
		cut := make(chan struct{})
		c := newChain(t, f, func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "data: 1\n\n")
			w.(http.Flusher).Flush()
			<-cut
			panic(http.ErrAbortHandler)
		})
		resp := c.event(t)
		close(cut)
		if _, err := io.Copy(io.Discard, resp.Body); err == nil {
			t.Error("the client did not see the cut")
		}
		resp.Body.Close()
		f.Close()
		check(t, cfg, "server")
	})
	t.Run("proxy", func(t *testing.T) {
		cfg, _ := config(t)
		f := open(t, cfg)
		c := newChain(t, f, stream(nil))
		resp := c.event(t)
		defer resp.Body.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		c.proxy.Shutdown(ctx)
		f.Close()
		check(t, cfg, "proxy")
	})
	t.Run("no response", func(t *testing.T) {
		cfg, _ := config(t)
		f := open(t, cfg)
		c := newChain(t, f, echo)
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		ln.Close()
		resp, err := c.client.Get("http://" + ln.Addr().String() + "/?token=s3cret")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		f.Close()
		rs := records(t, cfg.Path)
		if len(rs) != 1 || rs[0].State != "failed" || rs[0].Response != nil || !strings.HasPrefix(rs[0].Error, "server: ") {
			t.Errorf("records = %+v", rs)
		}
	})
}

func TestFileLeaksNoGoroutines(t *testing.T) {
	cfg, _ := config(t)
	cfg.OpenAfter = 20 * time.Millisecond
	run := func() {
		f := open(t, cfg)
		c := newChain(t, f, stream(nil))
		c.event(t).Body.Close()
		c.client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		c.proxy.Shutdown(ctx)
		c.server.Close()
		f.Close()
	}
	run()
	before := runtime.NumGoroutine()
	for range 20 {
		run()
	}
	eventually(t, "goroutines to stop", func() bool { return runtime.NumGoroutine() <= before+5 })
}

// Nhiều client cùng lúc, file nhỏ: không dòng nào bị trộn và không flow nào bị ghi hai lần.
func TestFileConcurrentFlows(t *testing.T) {
	cfg, _ := config(t)
	cfg.MaxFile, cfg.MaxFiles = 64<<10, 20
	f := open(t, cfg)
	c := newChain(t, f, echo)
	const n = 300
	var wg sync.WaitGroup
	for w := range 10 {
		wg.Go(func() {
			rnd := rand.New(rand.NewSource(int64(w)))
			for i := range n / 10 {
				body := fmt.Sprintf("%d-%d-%s", w, i, strings.Repeat("z", rnd.Intn(1500)))
				resp, err := c.client.Post(c.server.URL, "text/plain", strings.NewReader(body))
				if err != nil {
					t.Error(err)
					return
				}
				if b, _ := io.ReadAll(resp.Body); string(b) != body {
					t.Errorf("wrong body for %d-%d", w, i)
				}
				resp.Body.Close()
			}
		})
	}
	wg.Wait()
	f.Close()
	ids, bodies := map[string]bool{}, map[string]bool{}
	for _, r := range records(t, cfg.Path) {
		ids[r.ID] = true
		bodies[r.Request.Body] = true
		if r.Request.Body != r.Response.Body {
			t.Errorf("%s: request and response differ", r.ID)
		}
	}
	if len(ids) != n || len(bodies) != n {
		t.Errorf("%d ids, %d bodies, want %d", len(ids), len(bodies), n)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Flow kết thúc đúng lúc proxy tắt vẫn phải được ghi đúng một lần.
func TestFileFlowEndingDuringClose(t *testing.T) {
	for i := range 2000 {
		cfg, _ := config(t)
		d := newFakeDisk()
		cfg.disk = d
		f, _, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		rt := f.Wrap(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(strings.NewReader("x"))}, nil
		}))
		req, _ := http.NewRequest("GET", "http://a.example/", nil)
		resp, _ := rt.RoundTrip(req)
		io.Copy(io.Discard, resp.Body)
		var wg sync.WaitGroup
		wg.Go(func() { resp.Body.Close() })
		f.Close()
		wg.Wait()
		if n := bytes.Count(d.content(cfg.Path), []byte("\n")); n != 1 {
			t.Fatalf("round %d: %d records, want 1", i, n)
		}
	}
}
