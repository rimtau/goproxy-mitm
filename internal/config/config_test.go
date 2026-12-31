package config_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/config"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const canary = "c4nary-Pa55"

func fakeEnv(name string) (string, bool) {
	v, ok := map[string]string{
		"OFFICE_PROXY_USER": "alice", "OFFICE_PROXY_PASS": canary,
		"EMPTY": "", "COLON": "a:b", "LONG": strings.Repeat("x", 256),
	}[name]
	return v, ok
}

func load(t *testing.T, yaml string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Load(path, fakeEnv)
}

// specExample lấy đúng YAML mẫu trong SPEC.md, để tài liệu và code không lệch nhau.
func specExample(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "```yaml\n")
	yaml, _, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		t.Fatal("no YAML example in SPEC.md")
	}
	return yaml
}

func TestLoadSpecExample(t *testing.T) {
	c, err := load(t, specExample(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:8080" || c.Default != "tunnel" {
		t.Errorf("listen = %q, default = %q", c.Listen, c.Default)
	}
	wantUp := []upstream.Proxy{
		{Name: "office", Scheme: "http", Addr: "proxy.example:3128", Username: "alice", Password: canary},
		{Name: "tunnel", Scheme: "socks5h", Addr: "127.0.0.1:1080"},
	}
	if !slices.Equal(c.Upstreams, wantUp) {
		t.Errorf("upstreams = %+v", c.Upstreams)
	}
	wantRules := []upstream.Rule{{Host: "*.internal.example", Upstream: "direct"}, {Host: "api.example.com", Upstream: "office"}}
	if !slices.Equal(c.Rules, wantRules) {
		t.Errorf("rules = %+v, want %+v", c.Rules, wantRules)
	}
	if !slices.Equal(c.Passthrough, []string{"*.bank.example"}) || len(c.InsecureHosts) != 0 {
		t.Errorf("passthrough = %q, insecure hosts = %q", c.Passthrough, c.InsecureHosts)
	}
	if len(c.Warnings) != 0 {
		t.Errorf("warnings = %q", c.Warnings)
	}
	p := c.Capture
	if p == nil {
		t.Fatal("capture settings were not read")
	}
	if !filepath.IsAbs(p.File) || filepath.Base(p.File) != "flows.jsonl" || p.MaxBody != 1<<20 || p.MaxFile != 100<<20 || p.MaxFiles != 5 ||
		!slices.Equal(p.Hosts, []string{"*.example.com"}) || !slices.Equal(p.RedactHeaders, []string{"X-Api-Key"}) || !slices.Equal(p.RedactQuery, []string{"session"}) {
		t.Errorf("capture = %+v", p)
	}
}

func TestLoadCapture(t *testing.T) {
	c, err := load(t, "default: direct\ncapture:\n  file: x.jsonl\n")
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Capture; p == nil || p.MaxBody != 1<<20 || p.MaxFile != 100<<20 || p.MaxFiles != 5 || len(p.Hosts) != 0 {
		t.Errorf("defaults = %+v", p)
	}
	c, err = load(t, "default: direct\ncapture:\n  file: x.jsonl\n  max_body_bytes: 0\n  max_file_bytes: 1048576\n")
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Capture; p == nil || p.MaxBody != 0 || p.MaxFile != 1<<20 {
		t.Errorf("max_body_bytes 0 = %+v", p)
	}
	c, err = load(t, "default: direct\ncapture:\n  max_body_bytes: 5\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Capture != nil || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "capture.file") {
		t.Errorf("without a file: %+v, warnings %q", c.Capture, c.Warnings)
	}
}

func TestLoadMinimal(t *testing.T) {
	c, err := load(t, "default: direct\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "" || c.Default != "direct" || len(c.Warnings) != 0 {
		t.Errorf("config = %+v", c)
	}
}

func TestLoadReuseConnections(t *testing.T) {
	c, err := load(t, `upstreams:
  default_on: {url: 'http://p.example:1'}
  on: {url: 'http://p.example:1', reuse_connections: true}
  off: {url: 'socks5h://p.example:1', reuse_connections: false}
default: off
`)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, false, true} {
		if u := c.Upstreams[i]; u.NoReuse != want {
			t.Errorf("%s: NoReuse = %v, want %v", u.Name, u.NoReuse, want)
		}
	}
}

func TestLoadTLS(t *testing.T) {
	c, err := load(t, "default: direct\ntls:\n  passthrough: [\"*\", 10.0.0.1]\n  insecure_hosts: [\"*.dev.example\", old.example]\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Passthrough, []string{"*", "10.0.0.1"}) || !slices.Equal(c.InsecureHosts, []string{"*.dev.example", "old.example"}) {
		t.Errorf("passthrough = %q, insecure hosts = %q", c.Passthrough, c.InsecureHosts)
	}
	all := strings.Join(c.Warnings, "\n")
	if len(c.Warnings) != 2 || !strings.Contains(all, "*.dev.example") || !strings.Contains(all, "old.example") {
		t.Errorf("warnings = %q, want one for each insecure host", c.Warnings)
	}
}

func TestLoadHTTP1Only(t *testing.T) {
	c, err := load(t, "default: direct\ntls:\n  http1_only: [\"*\", \"*.old.example\", 10.0.0.1]\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.HTTP1Only, []string{"*", "*.old.example", "10.0.0.1"}) || len(c.Warnings) != 0 {
		t.Errorf("http1_only = %q, warnings %q", c.HTTP1Only, c.Warnings)
	}
	if _, err := load(t, "default: direct\ntls:\n  http1_only: [\"a:1\"]\n"); err == nil || !strings.Contains(err.Error(), "tls.http1_only[0]") {
		t.Errorf("bad host: %v", err)
	}
}

func TestLoadErrorsNameTheField(t *testing.T) {
	up := func(body string) string {
		return "upstreams:\n  office:\n" + body + "default: office\n"
	}
	auth := func(user, pass string) string {
		return up("    url: http://p.example:1\n    username_env: " + user + "\n    password_env: " + pass + "\n")
	}
	for name, tc := range map[string]struct{ yaml, want string }{
		"empty file":          {"", "default"},
		"missing default":     {"listen: 127.0.0.1:1\n", "default"},
		"unknown default":     {"default: nope\n", "default"},
		"unknown field":       {"default: direct\nlisten_on: x\n", "line 2: listen_on"},
		"unknown tls field":   {"default: direct\ntls:\n  passthru: []\n", "line 3: tls.passthru"},
		"unknown capture":     {"default: direct\ncapture:\n  files: x\n", "capture.files"},
		"unknown in upstream": {up("    url: http://p.example:1\n    user: bob\n"), "line 4: upstreams.office.user"},
		"unknown in rule":     {"default: direct\nrules:\n  - hosts: x\n", "rules[0].hosts"},
		"duplicate field":     {"default: direct\ndefault: direct\n", "line 2: default"},
		"duplicate upstream":  {"upstreams:\n  a: {url: 'http://p:1'}\n  a: {url: 'http://p:1'}\ndefault: a\n", "upstreams.a"},
		"two documents":       {"default: direct\n---\ndefault: direct\n", "one YAML document"},
		"not a mapping":       {"- a\n", "mapping"},
		"syntax":              {"default: direct\nrules: [\n", "YAML"},
		"alias":               {"default: &x direct\nlisten: *x\n", "listen"},
		"wrong type listen":   {"default: direct\nlisten: [a]\n", "listen"},
		"wrong type list":     {"default: direct\ntls:\n  passthrough: x\n", "tls.passthrough"},
		"bad passthrough":     {"default: direct\ntls:\n  passthrough: [ok.example, \"a.*\"]\n", "line 3: tls.passthrough[1]"},
		"insecure everything": {"default: direct\ntls:\n  insecure_hosts: [\"*\"]\n", "tls.insecure_hosts[0]"},
		"wrong type item":     {"default: direct\ntls:\n  insecure_hosts: [{a: b}]\n", "tls.insecure_hosts[0]"},
		"wrong type int":      {"default: direct\ncapture:\n  max_body_bytes: lots\n", "capture.max_body_bytes"},
		"body too large":      {"default: direct\ncapture:\n  file: f\n  max_body_bytes: 16777217\n", "capture.max_body_bytes"},
		"file too small":      {"default: direct\ncapture:\n  file: f\n  max_file_bytes: 5242879\n", "capture.max_file_bytes"},
		"no files":            {"default: direct\ncapture:\n  file: f\n  max_files: 0\n", "capture.max_files"},
		"too many files":      {"default: direct\ncapture:\n  file: f\n  max_files: 1001\n", "capture.max_files"},
		"bad header name":     {"default: direct\ncapture:\n  file: f\n  redact_headers: ['X Key:']\n", "capture.redact_headers[0]"},
		"bad capture host":    {"default: direct\ncapture:\n  file: f\n  hosts: [a.example, 'a*b']\n", "capture.hosts[1]"},
		"negative int":        {"default: direct\ncapture:\n  max_body_bytes: -1\n", "capture.max_body_bytes"},
		"reserved name":       {"upstreams:\n  direct: {url: 'http://p:1'}\ndefault: direct\n", "upstreams.direct"},
		"no url":              {up("    username_env: OFFICE_PROXY_USER\n    password_env: OFFICE_PROXY_PASS\n"), "upstreams.office.url"},
		"bad scheme":          {up("    url: ftp://p.example:1\n"), "upstreams.office.url"},
		"no port":             {up("    url: http://p.example\n"), "upstreams.office.url"},
		"bad port":            {up("    url: http://p.example:70000\n"), "upstreams.office.url"},
		"port zero":           {up("    url: http://p.example:0\n"), "upstreams.office.url"},
		"no host":             {up("    url: http://:3128\n"), "upstreams.office.url"},
		"path":                {up("    url: http://p.example:1/x\n"), "upstreams.office.url"},
		"query":               {up("    url: http://p.example:1?x=1\n"), "upstreams.office.url"},
		"username only":       {up("    url: http://p.example:1\n    username_env: OFFICE_PROXY_USER\n"), "upstreams.office.password_env"},
		"password only":       {up("    url: http://p.example:1\n    password_env: OFFICE_PROXY_PASS\n"), "upstreams.office.username_env"},
		"user env unset":      {auth("NOPE", "OFFICE_PROXY_PASS"), "line 4: upstreams.office.username_env"},
		"pass env unset":      {auth("OFFICE_PROXY_USER", "NOPE"), "line 5: upstreams.office.password_env"},
		"user env empty":      {auth("EMPTY", "OFFICE_PROXY_PASS"), "upstreams.office.username_env"},
		"pass env empty":      {auth("OFFICE_PROXY_USER", "EMPTY"), "upstreams.office.password_env"},
		"colon in user":       {auth("COLON", "OFFICE_PROXY_PASS"), "upstreams.office.username_env"},
		"socks long pass":     {strings.Replace(auth("OFFICE_PROXY_USER", "LONG"), "http:", "socks5:", 1), "upstreams.office.password_env"},
		"rule upstream":       {"default: direct\nrules:\n  - {host: a, upstream: nope}\n", "line 3: rules[0].upstream"},
		"rule no host":        {"default: direct\nrules:\n  - {upstream: direct}\n", "rules[0].host"},
		"rule no upstream":    {"default: direct\nrules:\n  - {host: a}\n", "rules[0].upstream"},
		"rule star":           {"default: direct\nrules:\n  - {host: '*', upstream: direct}\n", "rules[0].host"},
		"rule inner star":     {"default: direct\nrules:\n  - {host: 'a.*.b', upstream: direct}\n", "rules[0].host"},
		"rule with port":      {"default: direct\nrules:\n  - {host: 'a.b:80', upstream: direct}\n", "rules[0].host"},
		"rule not ascii":      {"default: direct\nrules:\n  - {host: 'việt.vn', upstream: direct}\n", "rules[0].host"},
		"ca on http":          {up("    url: http://p.example:1\n    ca_file: ca.pem\n"), "upstreams.office.ca_file"},
		"reuse not bool":      {up("    url: http://p.example:1\n    reuse_connections: maybe\n"), "line 4: upstreams.office.reuse_connections: must be true or false"},
		"reuse empty":         {up("    url: http://p.example:1\n    reuse_connections:\n"), "upstreams.office.reuse_connections: must be true or false"},
		"ca missing":          {up("    url: https://p.example:1\n    ca_file: nope.pem\n"), "upstreams.office.ca_file"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, tc.yaml)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.HasPrefix(err.Error(), "config: ") || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %q, want \"config: \" and %q", err, tc.want)
			}
		})
	}
	if _, err := config.Load(filepath.Join(t.TempDir(), "nope.yaml"), fakeEnv); err == nil {
		t.Error("missing file: no error")
	}
}

func TestLoadErrorsNeverShowPassword(t *testing.T) {
	for _, yaml := range []string{
		"upstreams:\n  o:\n    url: http://u:" + canary + "@p.example:1\ndefault: o\n",
		"upstreams:\n  o:\n    url: http://u:" + canary + "@p.example:bad\ndefault: o\n",
		"upstreams:\n  o:\n    url: 'http://u:" + canary + " %zz@p.example'\ndefault: o\n",
		"upstreams:\n  o:\n    url: http://p.example:1\n    password: " + canary + "\ndefault: o\n",
		"upstreams:\n  o:\n    url: http://p.example:1\n    username_env: OFFICE_PROXY_USER\n    password_env: " + canary + "\ndefault: o\n",
		"upstreams:\n  o: {url: 'http://p.example:1', password:" + canary + "}\ndefault: o\n",
		"upstreams:\n  o:\n    url: http://p.example:1\n    password_env: [" + canary + "]\ndefault: o\n",
		"upstreams:\n  o: " + canary + "\ndefault: o\n",
		"upstreams: " + canary + "\ndefault: direct\n",
		"capture:\n  max_body_bytes: " + canary + "\ndefault: direct\n",
		"default: direct\nlisten: *" + canary + "\n",
		"default: direct\nx: \"" + canary + "\n",
		"default: direct\n" + canary + "\n",
	} {
		_, err := load(t, yaml)
		if err == nil {
			t.Errorf("no error for:\n%s", yaml)
		} else if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), canary) {
			t.Errorf("error shows the password: %v", err)
		}
	}
}

func TestLoadCAFile(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"p.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(filepath.Join(dir, "garbage.pem"), []byte("not a certificate"), 0o600)
	loadCA := func(file string) (*config.Config, error) {
		path := filepath.Join(dir, "proxy.yaml")
		os.WriteFile(path, []byte("upstreams:\n  a:\n    url: https://p.example:1\n    ca_file: "+file+
			"\n  b:\n    url: https://p.example:2\ndefault: a\n"), 0o600)
		return config.Load(path, fakeEnv)
	}

	c, err := loadCA("ca.pem") // tương đối so với file cấu hình
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Upstreams) != 2 {
		t.Fatalf("got %d upstreams, want 2", len(c.Upstreams))
	}
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "p.example", Roots: c.Upstreams[0].RootCAs}); err != nil {
		t.Errorf("upstream a does not trust its ca_file: %v", err)
	}
	if c.Upstreams[1].RootCAs != nil {
		t.Error("ca_file of a also changed upstream b")
	}
	if _, err := loadCA("garbage.pem"); err == nil || !strings.Contains(err.Error(), "upstreams.a.ca_file") {
		t.Errorf("garbage CA: err = %v", err)
	}
}
