package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/ca/catest"
)

const runAsProxy = "GOPROXY_MITM_TEST_MAIN"

// TestMain cho phép test chạy lại chính nó như chương trình thật, và không để test
// nào tạo CA trong thư mục thật của người dùng.
func TestMain(m *testing.M) {
	if os.Getenv(runAsProxy) != "" {
		main()
		return
	}
	dir, err := os.MkdirTemp("", "goproxy-mitm-test")
	if err != nil {
		log.Fatal(err)
	}
	setHome(os.Setenv, dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func setHome[T any](set func(k, v string) T, dir string) {
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "LocalAppData", "AppData"} {
		set(k, dir)
	}
}

// newHome cho test một thư mục người dùng riêng và trả về nơi sẽ chứa CA.
func newHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setHome(func(k, v string) error { t.Setenv(k, v); return nil }, dir)
	if os.PathSeparator == '/' && os.Getenv("XDG_CONFIG_HOME") == "" {
		t.Fatal("no config home")
	}
	return dir
}

// caDir tìm thư mục CA đã tạo trong home.
func caDir(t *testing.T, home string) string {
	t.Helper()
	found := ""
	filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "ca.pem" {
			found = filepath.Dir(path)
		}
		return nil
	})
	return found
}

func TestDecryptionIsOnWithoutConfig(t *testing.T) {
	home := newHome(t)
	out, err := runBriefly(t, "-listen", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := caDir(t, home)
	if dir == "" {
		t.Fatalf("no CA created:\n%s", out)
	}
	for _, want := range []string{"HTTPS decryption: on", "0 passthrough hosts", dir, "SHA-256"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	again, err := runBriefly(t, "-listen", "127.0.0.1:0")
	if err != nil || strings.Contains(again, "created") {
		t.Errorf("second run: %v\n%s", err, again)
	}
}

// Lần đầu chạy phải in cách cài CA cho cả ba hệ điều hành. Tên CA cần cho việc gỡ, nên
// lần nào cũng in.
func TestStartupExplainsCAInstall(t *testing.T) {
	home := newHome(t)
	out, err := runBriefly(t, "-listen", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Windows: certutil -user -addstore Root ca.pem",
		"Debian/Ubuntu: sudo cp ca.pem /usr/local/share/ca-certificates/goproxy-mitm.crt && sudo update-ca-certificates",
		"macOS: security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ca.pem",
		"README.md",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	raw, err := os.ReadFile(filepath.Join(caDir(t, home), "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	again, err := runBriefly(t, "-listen", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{out, again} {
		if name := cert.Subject.CommonName; name == "" || !strings.Contains(o, name) {
			t.Errorf("output lacks the CA name %q:\n%s", name, o)
		}
	}
}

func TestStartupCountsPassthroughHosts(t *testing.T) {
	newHome(t)
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ntls:\n  passthrough: [a.example, \"*.b.example\"]\n")
	if out, err := runBriefly(t, "-config", path); err != nil || !strings.Contains(out, "HTTPS decryption: on") || !strings.Contains(out, "2 passthrough hosts") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestPassthroughEverythingCreatesNoCA(t *testing.T) {
	home := newHome(t)
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ntls:\n  passthrough: [\"*\"]\n")
	out, err := runBriefly(t, "-config", path)
	if err != nil || !strings.Contains(out, "HTTPS decryption: off") {
		t.Errorf("%v\n%s", err, out)
	}
	if left, _ := os.ReadDir(home); len(left) != 0 {
		t.Errorf("created %v", left)
	}
}

func TestBrokenCAStopsStartup(t *testing.T) {
	home := newHome(t)
	if _, err := runBriefly(t, "-listen", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	dir := caDir(t, home)
	if dir == "" {
		t.Fatal("no CA created")
	}
	os.Remove(filepath.Join(dir, "ca-key.pem"))
	out, err := runBriefly(t, "-listen", "127.0.0.1:0")
	if err == nil || !strings.Contains(err.Error(), "ca-key.pem") || strings.Contains(out, "listening") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

func TestCaptureFileIsNotWritten(t *testing.T) {
	newHome(t)
	file := filepath.Join(t.TempDir(), "flows.jsonl")
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ncapture:\n  file: '"+file+"'\n")
	if out, err := runBriefly(t, "-config", path); err != nil || !strings.Contains(out, "warning: capture") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("capture file was created")
	}
}

func TestCAExport(t *testing.T) {
	home := newHome(t)
	var stdout, stderr bytes.Buffer
	if err := caCommand([]string{"export"}, &stdout, &stderr); err == nil || stdout.Len() != 0 {
		t.Errorf("without a CA: %v, %q", err, stdout.String())
	}
	if _, err := runBriefly(t, "-listen", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	dir := caDir(t, home)
	if dir == "" {
		t.Fatal("no CA created")
	}
	key := catest.ReadKey(t, filepath.Join(dir, "ca-key.pem"))
	want, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))

	if err := caCommand([]string{"export"}, &stdout, &stderr); err != nil || !bytes.Equal(stdout.Bytes(), want) {
		t.Errorf("export = %v, %q", err, stdout.String())
	}
	file := filepath.Join(t.TempDir(), "out.pem")
	if err := caCommand([]string{"export", "-out", file}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(file)
	if !bytes.Equal(got, want) {
		t.Errorf("-out wrote %q", got)
	}
	if err := caCommand([]string{"export", "-out", file}, &stdout, &stderr); err == nil {
		t.Error("export overwrote an existing file")
	}
	if form := catest.Find(t, stdout.String()+stderr.String()+string(got), key); form != "" {
		t.Errorf("private key shown as %s", form)
	}
	for _, args := range [][]string{nil, {"import"}, {"export", "extra"}} {
		if err := caCommand(args, io.Discard, io.Discard); err == nil {
			t.Errorf("ca %q: no error", args)
		}
	}
}

// Chạy chương trình thật và đọc đúng stdout, stderr của nó: thư viện chuẩn cũng có
// thể tự ghi vào đó, ngoài log của chương trình.
func TestDecryptedContentNeverReachesStdoutOrStderr(t *testing.T) {
	home := newHome(t)
	const secret = "s3cret"
	good := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+secret+"-extra" {
			// Gửi dư dữ liệu: net/http in phần dư này ra log mặc định.
			c, buf, _ := http.NewResponseController(w).Hijack()
			buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			buf.Flush()
			time.Sleep(100 * time.Millisecond)
			io.WriteString(c, secret+"-reply\r\n\r\n")
			time.Sleep(100 * time.Millisecond)
			c.Close()
			return
		}
		w.Header().Set("Set-Cookie", secret+"-set")
		io.WriteString(w, secret+"-reply")
	}))
	good.Config.ErrorLog = log.New(io.Discard, "", 0)
	good.StartTLS()
	defer good.Close()
	bad := httptest.NewUnstartedServer(good.Config.Handler)
	bad.Config.ErrorLog = log.New(io.Discard, "", 0)
	bad.StartTLS()
	defer bad.Close()

	// Chứng chỉ của httptest không được hệ thống tin; chỉ 127.0.0.1 được bỏ qua kiểm tra.
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ntls:\n  insecure_hosts: [127.0.0.1]\n")
	cmd := exec.Command(os.Args[0], "-config", path)
	cmd.Env = append(os.Environ(), runAsProxy+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	pipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	addr := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		br := bufio.NewReader(pipe)
		for {
			line, err := br.ReadString('\n')
			stderr.WriteString(line)
			if _, a, ok := strings.Cut(line, "listening on "); ok {
				addr <- strings.TrimSpace(a)
			}
			if err != nil {
				return
			}
		}
	}()
	stop := func() {
		cmd.Process.Kill()
		<-done
		cmd.Wait()
	}
	var proxyAddr string
	select {
	case proxyAddr = <-addr:
	case <-time.After(10 * time.Second):
		stop()
		t.Fatalf("proxy did not start:\n%s", stderr.String())
	}
	dir := caDir(t, home)
	if dir == "" {
		time.Sleep(300 * time.Millisecond) // CA được tạo trước khi nghe, chỉ phòng hờ
		dir = caDir(t, home)
	}

	pool := x509.NewCertPool()
	if data, err := os.ReadFile(filepath.Join(dir, "ca.pem")); err == nil {
		pool.AppendCertsFromPEM(data)
	}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	_, badPort, _ := net.SplitHostPort(bad.Listener.Addr().String())
	for _, tc := range []struct {
		base, path string
		want       int
	}{
		{good.URL, "/" + secret + "-path", 200},
		{good.URL, "/" + secret + "-extra", 200},
		{"https://localhost:" + badPort, "/" + secret + "-path", 502},
	} {
		req, _ := http.NewRequest("POST", tc.base+tc.path+"?token="+secret+"-query", strings.NewReader(secret+"-body"))
		req.Header.Set("Authorization", "Bearer "+secret+"-auth")
		req.Header.Set("Cookie", "sid="+secret+"-cookie")
		resp, err := client.Do(req)
		if err != nil {
			t.Errorf("%s: %v", tc.base, strings.ReplaceAll(err.Error(), secret, "***"))
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.base, resp.StatusCode, tc.want)
		}
	}
	time.Sleep(400 * time.Millisecond)
	tr.CloseIdleConnections()
	stop()
	out := stdout.String() + stderr.String()
	if !strings.Contains(out, "status=502") {
		t.Errorf("the failed request was not logged:\n%s", out)
	}
	if strings.Contains(out, secret) {
		t.Errorf("output contains decrypted content:\n%s", out)
	}
	if dir != "" {
		if form := catest.Find(t, out, catest.ReadKey(t, filepath.Join(dir, "ca-key.pem"))); form != "" {
			t.Errorf("output contains the private key as %s", form)
		}
		if b, _ := pem.Decode([]byte(out)); b != nil {
			t.Errorf("output contains PEM %s", b.Type)
		}
	}
}
