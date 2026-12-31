package flowview

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/rimtau/goproxy-mitm/internal/capture"
)

var start = time.Date(2026, 12, 25, 19, 30, 1, 0, time.UTC)

func record(id, host string, body []byte, headers ...string) capture.Record {
	h := http.Header{}
	for i := 0; i < len(headers); i += 2 {
		h.Add(headers[i], headers[i+1])
	}
	var n int
	fmt.Sscanf(id, "r-%d", &n)
	return capture.Record{
		Version: 1, ID: id, State: "done", Start: start.Add(time.Duration(n) * time.Second), DurationMS: 340,
		Method: "GET", Host: host, URL: "https://" + host + "/path?q=hidden",
		Request:  capture.Message{Headers: http.Header{"Accept": {"*/*"}}, Complete: true},
		Response: &capture.Message{Status: 200, Headers: h, Size: int64(len(body)), Captured: int64(len(body)), Complete: true, Base64: body},
	}
}

func write(t *testing.T, path string, rs ...capture.Record) {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range rs {
		if err := json.NewEncoder(&buf).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func flowFile(t *testing.T, rs ...capture.Record) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "flows.jsonl")
	write(t, path, rs...)
	return path
}

func list(t *testing.T, path, host string, n int) (string, string) {
	t.Helper()
	var out, warn bytes.Buffer
	if err := List(&out, &warn, path, host, n); err != nil {
		t.Fatal(err)
	}
	return out.String(), warn.String()
}

func show(t *testing.T, path, id string) string {
	t.Helper()
	var out, warn bytes.Buffer
	if err := Show(&out, &warn, path, id); err != nil {
		t.Fatal(err)
	}
	return out.String() + warn.String()
}

// ids trả về cột đầu tiên, bỏ dòng tiêu đề.
func ids(out string) string {
	var got []string
	for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if i > 0 {
			got = append(got, strings.Fields(line)[0])
		}
	}
	return strings.Join(got, " ")
}

func TestListColumns(t *testing.T) {
	r := record("r-1", "api.example.com", nil)
	r.Response.Size = 5 << 20
	out, _ := list(t, flowFile(t, r), "", 50)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("output:\n%s", out)
	}
	if got := strings.Fields(lines[0]); strings.Join(got, " ") != "ID TIME METHOD HOST STATUS SIZE DURATION PATH" {
		t.Errorf("header = %q", got)
	}
	for _, want := range []string{"r-1", r.Start.Local().Format("2006-01-02 15:04:05"), "GET", "api.example.com", "200", "5.0 MB", "340ms", "/path"} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("line %q lacks %q", lines[1], want)
		}
	}
	if strings.Contains(out, "hidden") {
		t.Errorf("list shows the query:\n%s", out)
	}
}

func TestListFiltersAndRotatedFiles(t *testing.T) {
	path := flowFile(t, record("r-5", "a.example.com:8443", nil), record("r-6", "b.example", nil))
	write(t, path+".1", record("r-3", "example.com", nil), record("r-4", "A.Example.COM", nil))
	write(t, path+".2", record("r-1", "a.example.com", nil), record("r-2", "[::1]:443", nil))
	for _, tc := range []struct {
		host string
		n    int
		want string
	}{
		{"", 50, "r-1 r-2 r-3 r-4 r-5 r-6"},
		{"", 3, "r-4 r-5 r-6"},
		{"*.example.com", 50, "r-1 r-4 r-5"},
		{"*.example.com", 2, "r-4 r-5"},
		{"example.com", 50, "r-3"},
		{"::1", 50, "r-2"},
		{"nope.example", 50, ""},
	} {
		if out, _ := list(t, path, tc.host, tc.n); ids(out) != tc.want {
			t.Errorf("host %q, n %d: %q, want %q", tc.host, tc.n, ids(out), tc.want)
		}
	}
	if err := List(io.Discard, io.Discard, path, "bad host", 5); err == nil {
		t.Error("bad host pattern: no error")
	}
	if err := List(io.Discard, io.Discard, path+"x", "", 5); err == nil {
		t.Error("missing file: no error")
	}
	if !strings.Contains(show(t, path, "r-1"), "a.example.com") {
		t.Error("show does not read rotated files")
	}
	if err := Show(io.Discard, io.Discard, path, "r-9"); err == nil || !strings.Contains(err.Error(), "r-9") {
		t.Errorf("unknown id: err = %v", err)
	}
}

func TestListStates(t *testing.T) {
	opened, final := record("r-1", "sse.example", nil), record("r-1", "sse.example", nil)
	opened.State = "open"
	still := record("r-2", "sse.example", nil)
	still.State = "open"
	cut := record("r-3", "cut.example", nil)
	cut.State, cut.InterruptedBy = "interrupted", "client"
	failed := record("r-4", "bad.example", nil)
	failed.State, failed.Response, failed.Error = "failed", nil, "server: cannot connect"
	path := flowFile(t, still, final, cut, failed)
	write(t, path+".1", opened)
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, append(raw, `{"v":1,"id":"r-5","sta`...), 0o600)

	out, warn := list(t, path, "", 50)
	if ids(out) != "r-1 r-2 r-3 r-4" {
		t.Errorf("ids = %q", ids(out))
	}
	lines := strings.Split(out, "\n")
	for i, want := range []string{"200", "open", "cut", "failed"} {
		if !strings.Contains(lines[i+1][30:], want) || i == 0 && strings.Contains(lines[1], "open") {
			t.Errorf("line %q lacks %q", lines[i+1], want)
		}
	}
	if !strings.Contains(warn, "1 damaged line") {
		t.Errorf("warnings = %q", warn)
	}
	if s := show(t, path, "r-3"); !strings.Contains(s, "interrupted by client") {
		t.Errorf("show:\n%s", s)
	}
	if s := show(t, path, "r-4"); !strings.Contains(s, "server: cannot connect") {
		t.Errorf("show:\n%s", s)
	}
}

func compress(t *testing.T, encoding string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	switch encoding {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "raw deflate":
		w, _ = flate.NewWriter(&buf, 9)
	case "br":
		w = brotli.NewWriterLevel(&buf, 5)
	case "zstd":
		w, _ = zstd.NewWriter(&buf)
	}
	w.Write(data)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestShowDecompresses(t *testing.T) {
	text := "xin chào\n" + strings.Repeat("dòng dài ", 1000)
	for _, tc := range []struct {
		header string
		body   []byte
	}{
		{"gzip", compress(t, "gzip", []byte(text))},
		{"X-GZIP", compress(t, "gzip", []byte(text))},
		{"deflate", compress(t, "deflate", []byte(text))},
		{"deflate", compress(t, "raw deflate", []byte(text))},
		{"br", compress(t, "br", []byte(text))},
		{"zstd", compress(t, "zstd", []byte(text))},
		{"gzip, br", compress(t, "br", compress(t, "gzip", []byte(text)))},
		{"identity", []byte(text)},
	} {
		path := flowFile(t, record("r-1", "a.example", tc.body, "Content-Encoding", tc.header, "Content-Type", "text/plain"))
		if s := show(t, path, "r-1"); !strings.Contains(s, text) || !strings.Contains(s, "q=hidden") || !strings.Contains(s, "Accept: */*") {
			t.Errorf("%s: %.300q", tc.header, s)
		}
		var out, warn bytes.Buffer
		if err := Body(&out, &warn, path, "r-1", "response"); err != nil || out.String() != text || warn.Len() != 0 {
			t.Errorf("%s: Body wrote %d bytes, %v, %q", tc.header, out.Len(), err, &warn)
		}
	}
	unknown := flowFile(t, record("r-1", "a.example", []byte("zzz"), "Content-Encoding", "compress"))
	if s := show(t, unknown, "r-1"); !strings.Contains(s, "cannot decompress") {
		t.Errorf("unknown encoding:\n%s", s)
	}
	lies := flowFile(t, record("r-1", "a.example", []byte("not gzip"), "Content-Encoding", "gzip"))
	if s := show(t, lies, "r-1"); !strings.Contains(s, "cannot decompress") {
		t.Errorf("wrong encoding:\n%s", s)
	}
}

func TestShowTruncatedBody(t *testing.T) {
	var text strings.Builder
	for i := range 200000 {
		fmt.Fprintf(&text, "line %d %d\n", i, i*i*7919%1000003)
	}
	for _, enc := range []string{"gzip", "br", "zstd", "deflate"} {
		full := compress(t, enc, []byte(text.String()))
		r := record("r-1", "a.example", full[:len(full)/2], "Content-Encoding", enc)
		r.Response.Size, r.Response.Truncated = int64(len(full)), true
		path := flowFile(t, r)
		s := show(t, path, "r-1")
		if !strings.Contains(s, "line 0 0\nline 1 7919\n") || !strings.Contains(s, "incomplete") {
			t.Errorf("%s: %.200q ... %.200q", enc, s, s[max(0, len(s)-200):])
		}
		var out, warn bytes.Buffer
		if err := Body(&out, &warn, path, "r-1", "response"); err != nil || out.Len() == 0 || !strings.HasPrefix(text.String(), out.String()) || !strings.Contains(warn.String(), "incomplete") {
			t.Errorf("%s: Body wrote %d bytes, %v, %q", enc, out.Len(), err, &warn)
		}
	}
}

// countWriter đếm mà không giữ dữ liệu.
type countWriter struct {
	n    int64
	tail []byte
}

func (c *countWriter) Write(b []byte) (int, error) {
	c.n += int64(len(b))
	c.tail = append(c.tail[:0], b[max(0, len(b)-300):]...)
	return len(b), nil
}

type zeros struct{ b byte }

func (z zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = z.b
	}
	return len(p), nil
}

// Body nén nhỏ nhưng bung ra 120 MB, một lớp và hai lớp.
func TestDecompressionBombs(t *testing.T) {
	const size = 120 << 20
	bomb := func(encoding string) []byte {
		var buf bytes.Buffer
		var w io.WriteCloser
		switch encoding {
		case "gzip":
			w, _ = gzip.NewWriterLevel(&buf, 1)
		case "br":
			w = brotli.NewWriterLevel(&buf, 2)
		case "zstd":
			w, _ = zstd.NewWriter(&buf)
		}
		io.Copy(w, io.LimitReader(zeros{'a'}, size))
		w.Close()
		return buf.Bytes()
	}
	gz := bomb("gzip")
	for header, make := range map[string]func() []byte{
		"gzip": func() []byte { return gz }, "gzip, gzip": func() []byte { return compress(t, "gzip", gz) },
		"br": func() []byte { return bomb("br") }, "zstd": func() []byte { return bomb("zstd") },
	} {
		t.Run(header, func(t *testing.T) {
			t.Parallel()
			body := make()
			if len(body) > 4<<20 {
				t.Fatalf("bomb has %d bytes", len(body))
			}
			path := flowFile(t, record("r-1", "a.example", body, "Content-Encoding", header))
			var out countWriter
			var warn bytes.Buffer
			if err := Show(&out, &warn, path, "r-1"); err != nil {
				t.Fatal(err)
			}
			if out.n < 10<<20 || out.n > 11<<20 || !strings.Contains(string(out.tail)+warn.String(), "cut at 10 MB") {
				t.Errorf("%s: show wrote %d bytes, ends with %q, warns %q", header, out.n, out.tail, &warn)
			}
			out, warn = countWriter{}, bytes.Buffer{}
			if err := Body(&out, &warn, path, "r-1", "response"); err != nil || out.n != 100<<20 || !strings.Contains(warn.String(), "cut at 100 MB") {
				t.Errorf("%s: Body wrote %d bytes, %v, warns %q", header, out.n, err, &warn)
			}
		})
	}
	many := strings.TrimSuffix(strings.Repeat("gzip, ", 50), ", ")
	if s := show(t, flowFile(t, record("r-1", "a.example", gz, "Content-Encoding", many)), "r-1"); !strings.Contains(s, "cannot decompress") {
		t.Errorf("50 layers: %.300q", s)
	}
}

func TestBinaryBodyIsOnlyDescribed(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0, 1, 2, 0xff}, 512)...)
	path := flowFile(t, record("r-1", "a.example", png, "Content-Type", "image/png"))
	s := show(t, path, "r-1")
	if !strings.Contains(s, "binary body: image/png, 2.0 KB") || strings.Contains(s, "PNG\r") {
		t.Errorf("show:\n%q", s)
	}
	var out bytes.Buffer
	if err := Body(&out, io.Discard, path, "r-1", "response"); err != nil || !bytes.Equal(out.Bytes(), png) {
		t.Errorf("Body: %v, %d bytes", err, out.Len())
	}
}

// Không ký tự điều khiển nào từ client hay server được tới terminal.
func TestTerminalControlsAreEscaped(t *testing.T) {
	const evil = "\x1b[31mRED\x1b]0;title\x07\x9b2J\u009b1m\u202ertl\x7f\x00\x08\r"
	r := record("r-1", "h"+evil, nil, "X-"+evil, evil, "Content-Type", "text/"+evil)
	r.Method, r.URL = "GET"+evil, "https://h/"+evil+"\nfake line"
	r.State, r.InterruptedBy, r.Error = "interrupted", evil, evil
	r.Request.Headers = http.Header{"Cookie" + evil: {evil + "\nInjected: yes"}}
	r.Request.Body, r.Request.Captured, r.Request.Size = "body\tok\nnext\r\nxin chào "+strings.ReplaceAll(strings.ToValidUTF8(evil, ""), "\x00", ""), 1, 1
	r.Response.Base64 = compress(t, "gzip", []byte("zipped \x1b[2Jtext"))
	r.Response.Headers.Set("Content-Encoding", "gzip")
	bin := record("r-2", "b", []byte{0, 1, 2}, "Content-Type", "x/"+evil)
	path := flowFile(t, r, bin)
	out, _ := list(t, path, "", 50)
	all := out + show(t, path, "r-1") + show(t, path, "r-2")
	for _, c := range all {
		if c < 0x20 && c != '\n' && c != '\t' || c >= 0x7f && c < 0xa0 || c == '\u202e' {
			t.Errorf("output contains %q", c)
			break
		}
	}
	if strings.Contains(all, "\nInjected") || strings.Contains(all, "\nfake") {
		t.Errorf("a header or URL started a new line:\n%q", all)
	}
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 3 {
		t.Errorf("list has %d lines:\n%q", n, out)
	}
	for _, want := range []string{"body\tok\nnext\nxin chào ", `\x1b[31mRED`} {
		if !strings.Contains(all, want) {
			t.Errorf("output lacks %q:\n%q", want, all)
		}
	}
}

// Lệnh xem đang mở file thì proxy vẫn phải đổi tên được file đó, kể cả trên Windows.
func TestReadingDoesNotBlockRotation(t *testing.T) {
	path := flowFile(t, record("r-1", "a.example", nil))
	files, err := openFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Errorf("rename while reading: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("%d files", len(files))
	}
	if b, err := io.ReadAll(files[0]); err != nil || !bytes.Contains(b, []byte("r-1")) {
		t.Errorf("read after rename: %q, %v", b, err)
	}
}

func TestShowProtocols(t *testing.T) {
	both, client, old := record("r-1", "a.example", nil), record("r-2", "a.example", nil), record("r-3", "a.example", nil)
	both.ClientProto, both.ServerProto = "HTTP/2", "HTTP/1.1"
	client.ClientProto = "HTTP/2"
	path := flowFile(t, both, client, old)
	if raw, _ := os.ReadFile(path); strings.Count(string(raw), "_proto") != 3 {
		t.Fatalf("a flow without protocols does not look like one from v0.1:\n%s", raw)
	}
	for id, want := range map[string]string{
		"r-1": "Protocol  client HTTP/2, server HTTP/1.1\n",
		"r-2": "Protocol  client HTTP/2, server not recorded\n",
		"r-3": "Protocol  not recorded\n",
	} {
		if out := show(t, path, id); !strings.Contains(out, want) {
			t.Errorf("%s: output lacks %q:\n%s", id, want, out)
		}
	}
	if out, _ := list(t, path, "", 50); strings.Contains(out, "HTTP/2") || ids(out) != "r-1 r-2 r-3" {
		t.Errorf("list:\n%s", out)
	}
}
