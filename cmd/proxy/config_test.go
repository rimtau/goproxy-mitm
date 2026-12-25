package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, yaml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runBriefly chạy proxy một lúc rồi dừng, trả về output và lỗi.
func runBriefly(t *testing.T, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	err := run(ctx, args, &out)
	return out.String(), err
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestConfigListen(t *testing.T) {
	fromFile, fromFlag := freeAddr(t), freeAddr(t)
	path := writeConfig(t, "listen: "+fromFile+"\ndefault: direct\n")
	if out, err := runBriefly(t, "-config", path); err != nil || !strings.Contains(out, "listening on "+fromFile) {
		t.Errorf("file only: %v\n%s", err, out)
	}
	if out, err := runBriefly(t, "-config", path, "-listen", fromFlag); err != nil || !strings.Contains(out, "listening on "+fromFlag) {
		t.Errorf("flag must win: %v\n%s", err, out)
	}
}

func TestConfigListenMustBeLoopback(t *testing.T) {
	bad := writeConfig(t, "listen: 0.0.0.0:0\ndefault: direct\n")
	good := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\n")
	for name, args := range map[string][]string{
		"file":                 {"-config", bad},
		"file hidden by flag":  {"-config", bad, "-listen", "127.0.0.1:0"},
		"flag over valid file": {"-config", good, "-listen", "0.0.0.0:0"},
	} {
		if _, err := runBriefly(t, args...); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s: err = %v, want loopback error", name, err)
		}
	}
}

func TestConfigWarningsArePrinted(t *testing.T) {
	path := writeConfig(t, "listen: 127.0.0.1:0\ndefault: direct\ntls:\n  insecure_hosts: [a.example]\ncapture:\n  file: x.jsonl\n")
	out, err := runBriefly(t, "-config", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"warning: tls", "warning: capture"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestConfigErrorsStopStartup(t *testing.T) {
	t.Setenv("M2_TEST_USER", "alice")
	t.Setenv("M2_TEST_PASS", "c4nary-Pa55")
	self := freeAddr(t)
	for name, tc := range map[string]struct{ yaml, want string }{
		"unknown upstream": {"default: nope\n", "default"},
		"missing env":      {"upstreams:\n  o:\n    url: http://p.example:1\n    username_env: M2_TEST_USER\n    password_env: M2_TEST_NOPE\ndefault: o\n", "upstreams.o.password_env"},
		"points to itself": {"listen: " + self + "\nupstreams:\n  o:\n    url: http://" + strings.Replace(self, "127.0.0.1", "localhost", 1) +
			"\n    username_env: M2_TEST_USER\n    password_env: M2_TEST_PASS\ndefault: o\n", "upstreams.o.url"},
	} {
		out, err := runBriefly(t, "-config", writeConfig(t, tc.yaml))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
			continue
		}
		if strings.Contains(out, "listening") {
			t.Errorf("%s: proxy started anyway:\n%s", name, out)
		}
		if strings.Contains(out+err.Error(), "c4nary") {
			t.Errorf("%s: password shown: %v\n%s", name, err, out)
		}
	}
	if _, err := runBriefly(t, "-config", filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("missing config file: no error")
	}
}
