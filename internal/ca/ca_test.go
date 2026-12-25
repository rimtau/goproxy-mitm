package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/ca/catest"
)

const day = 24 * time.Hour

func newDir(t *testing.T) string { return filepath.Join(t.TempDir(), "app", "ca") }

func open(t *testing.T, dir string) *Authority {
	t.Helper()
	a, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func within(t *testing.T, what string, got, want time.Time) {
	t.Helper()
	if d := got.Sub(want).Abs(); d > time.Minute {
		t.Errorf("%s = %v, want about %v", what, got, want)
	}
}

func TestOpenCreatesPrivateCA(t *testing.T) {
	dir := newDir(t)
	a, created, err := Open(dir)
	if err != nil || !created {
		t.Fatalf("Open = created %v, %v; want a new CA", created, err)
	}
	certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	certPEM, keyPEM := read(t, certFile), read(t, keyFile)
	checkOwnerOnly(t, dir, keyFile)

	c := a.Certificate()
	if !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 0 || !c.MaxPathLenZero {
		t.Errorf("IsCA = %v, path length = %d (zero set: %v); want CA with path length 0", c.IsCA, c.MaxPathLen, c.MaxPathLenZero)
	}
	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		t.Errorf("public key is %T, want ECDSA P-256", c.PublicKey)
	}
	within(t, "NotBefore", c.NotBefore, time.Now().Add(-day))
	within(t, "NotAfter", c.NotAfter, time.Now().AddDate(10, 0, 0))

	b, created, err := Open(dir)
	if err != nil || created {
		t.Fatalf("second Open = created %v, %v; want the existing CA", created, err)
	}
	if !b.Certificate().Equal(c) {
		t.Error("second Open returned a different CA")
	}
	if !bytes.Equal(read(t, certFile), certPEM) || !bytes.Equal(read(t, keyFile), keyPEM) {
		t.Error("second Open changed the files")
	}
	other := open(t, newDir(t))
	if other.Certificate().Equal(c) || catest.ReadKey(t, keyFile).Equal(other.key) {
		t.Error("two directories share one CA")
	}
}

func TestOpenConcurrentlyCreatesOneCA(t *testing.T) {
	dir := newDir(t)
	certs := make([]*x509.Certificate, 8)
	var wg sync.WaitGroup
	for i := range certs {
		wg.Go(func() {
			a, _, err := Open(dir)
			if err != nil {
				t.Error(err)
				return
			}
			certs[i] = a.Certificate()
		})
	}
	wg.Wait()
	for _, c := range certs {
		if c == nil || !c.Equal(certs[0]) {
			t.Fatal("concurrent Open calls returned different CAs")
		}
	}
	left, err := os.ReadDir(filepath.Dir(dir))
	if err != nil || len(left) != 1 {
		t.Errorf("left in parent directory: %v, %v; want only ca", left, err)
	}
}

// writeCA ghi một cặp file vào dir đã có quyền đúng.
func writeCA(t *testing.T, dir string, edit func(*x509.Certificate)) {
	t.Helper()
	key := catest.NewKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edited"},
		NotBefore: time.Now().Add(-day), NotAfter: time.Now().Add(300 * day),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	edit(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	overwrite(t, filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	overwrite(t, filepath.Join(dir, "ca-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

// overwrite giữ nguyên quyền của file đang có.
func overwrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenStopsOnBrokenCA(t *testing.T) {
	for name, tc := range map[string]struct {
		damage func(t *testing.T, dir, cert, key string)
		want   string
	}{
		"missing key":     {func(t *testing.T, _, _, key string) { os.Remove(key) }, "ca-key.pem"},
		"missing cert":    {func(t *testing.T, _, cert, _ string) { os.Remove(cert) }, "ca.pem"},
		"empty directory": {func(t *testing.T, _, cert, key string) { os.Remove(cert); os.Remove(key) }, "ca.pem"},
		"garbage cert":    {func(t *testing.T, _, cert, _ string) { overwrite(t, cert, []byte("junk")) }, "ca.pem"},
		"garbage key":     {func(t *testing.T, _, _, key string) { overwrite(t, key, []byte("junk")) }, "ca-key.pem"},
		"truncated key": {func(t *testing.T, _, _, key string) {
			b := read(t, key)
			overwrite(t, key, b[:len(b)/2])
		}, "ca-key.pem"},
		"damaged key body": {func(t *testing.T, _, _, key string) {
			block, _ := pem.Decode(read(t, key))
			overwrite(t, key, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes[:len(block.Bytes)-9]}))
		}, "ca-key.pem"},
		"key swapped into cert": {func(t *testing.T, _, cert, key string) { overwrite(t, cert, read(t, key)) }, "ca.pem"},
		"key of another CA": {func(t *testing.T, _, _, key string) {
			other := newDir(t)
			open(t, other)
			overwrite(t, key, read(t, filepath.Join(other, "ca-key.pem")))
		}, "does not match"},
		"not a CA": {func(t *testing.T, dir, _, _ string) {
			writeCA(t, dir, func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false })
		}, "not a CA"},
		"expired": {func(t *testing.T, dir, _, _ string) {
			writeCA(t, dir, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) })
		}, "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newDir(t)
			open(t, dir)
			cert, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
			keys := []*ecdsa.PrivateKey{catest.ReadKey(t, key)}
			tc.damage(t, dir, cert, key)
			before := snapshot(t, dir)
			_, created, err := Open(dir)
			if err == nil || created {
				t.Fatalf("Open = created %v, %v; want an error", created, err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), dir) {
				t.Errorf("error %q lacks %q or the path", err, tc.want)
			}
			for _, k := range keys {
				if form := catest.Find(t, err.Error(), k); form != "" {
					t.Errorf("error shows the private key as %s", form)
				}
			}
			if after := snapshot(t, dir); after != before {
				t.Errorf("Open changed the directory:\n%s\n->\n%s", before, after)
			}
		})
	}
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%s=%x\n", e.Name(), read(t, filepath.Join(dir, e.Name())))
	}
	return b.String()
}

func leaf(t *testing.T, a *Authority, host string) *x509.Certificate {
	t.Helper()
	c, err := a.Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	return parseLeaf(t, c)
}

func parseLeaf(t *testing.T, c *tls.Certificate) *x509.Certificate {
	t.Helper()
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestLeaf(t *testing.T) {
	a := open(t, newDir(t))
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	long := strings.Repeat("a.", 60) + "example"
	for host, want := range map[string]string{
		"www.example.com": "www.example.com", "WWW.Example.COM.": "www.example.com",
		"192.0.2.7": "192.0.2.7", "2001:db8::7": "2001:db8::7", "::ffff:192.0.2.7": "192.0.2.7",
		"under_score.example": "under_score.example", "localhost": "localhost", long: long,
	} {
		c := leaf(t, a, host)
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: want}); err != nil {
			t.Errorf("%s: %v", host, err)
		}
		isIP := strings.ContainsAny(want, ":") || want == "192.0.2.7"
		if isIP && (len(c.IPAddresses) != 1 || len(c.DNSNames) != 0) || !isIP && (len(c.DNSNames) != 1 || len(c.IPAddresses) != 0) {
			t.Errorf("%s: DNS %v, IP %v", host, c.DNSNames, c.IPAddresses)
		}
		if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
			t.Errorf("%s: key is not P-256", host)
		}
		if c.IsCA {
			t.Errorf("%s: leaf is a CA", host)
		}
		within(t, "NotBefore", c.NotBefore, time.Now().Add(-day))
		if life := c.NotAfter.Sub(c.NotBefore); life > 397*day || life < 390*day {
			t.Errorf("%s: lifetime %v, want just under 397 days", host, life)
		}
	}
	for _, bad := range []string{"", "ví-dụ.example"} {
		if _, err := a.Leaf(bad); err == nil {
			t.Errorf("Leaf(%q): no error", bad)
		}
	}
}

func TestLeafNeverOutlivesCA(t *testing.T) {
	dir := newDir(t)
	open(t, dir)
	writeCA(t, dir, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(30 * day) })
	a := open(t, dir)
	if c := leaf(t, a, "x.example"); !c.NotAfter.Equal(a.Certificate().NotAfter) {
		t.Errorf("leaf ends %v, CA ends %v", c.NotAfter, a.Certificate().NotAfter)
	}
	a.now = func() time.Time { return time.Now().Add(31 * day) }
	if _, err := a.Leaf("y.example"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("err = %v after the CA expired", err)
	}
}

func TestLeafConcurrentRequestsShareOne(t *testing.T) {
	a := open(t, newDir(t))
	got := make([]*tls.Certificate, 50)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() { got[i], _ = a.Leaf("same.example") })
	}
	wg.Wait()
	for _, c := range got {
		if c == nil || c != got[0] {
			t.Fatal("concurrent requests got different certificates")
		}
	}
	if n := a.Issued(); n != 1 {
		t.Errorf("issued %d certificates, want 1", n)
	}
}

func TestLeafCacheIsBoundedLRU(t *testing.T) {
	a := open(t, newDir(t))
	if a.maxLeaves != 1000 {
		t.Errorf("cache holds %d hosts, want 1000", a.maxLeaves)
	}
	a.maxLeaves = 2
	first := leaf(t, a, "a.example")
	leaf(t, a, "b.example")
	leaf(t, a, "a.example") // a mới dùng, nên c sẽ đẩy b ra
	leaf(t, a, "c.example")
	if !leaf(t, a, "a.example").Equal(first) || a.Issued() != 3 {
		t.Errorf("issued %d, want a.example still cached after 3", a.Issued())
	}
	leaf(t, a, "b.example")
	if a.Issued() != 4 {
		t.Errorf("issued %d, want b.example issued again", a.Issued())
	}
}

func TestLeafIsRenewedAfterExpiry(t *testing.T) {
	a := open(t, newDir(t))
	leaf(t, a, "a.example")
	a.now = func() time.Time { return time.Now().Add(400 * day) }
	if c := leaf(t, a, "a.example"); c.NotAfter.Before(a.now()) {
		t.Error("got an expired certificate from the cache")
	}
}

// Bộ tìm kiếm phải bắt được từng dạng, nếu không các test dùng nó vô nghĩa.
func TestFindDetectsEveryForm(t *testing.T) {
	key, other := catest.NewKey(t), catest.NewKey(t)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	sec1, _ := x509.MarshalECPrivateKey(key)
	planted := []string{
		string(pem.EncodeToMemory(&pem.Block{Type: "X", Bytes: pkcs8})),
		fmt.Sprintf("%q", pem.EncodeToMemory(&pem.Block{Type: "X", Bytes: sec1})),
		fmt.Sprintf("%x", pkcs8), fmt.Sprintf("%X", sec1), fmt.Sprintf("%v", pkcs8),
		string(pkcs8), fmt.Sprintf("%+v", key),
	}
	for _, form := range catest.Forms(t, key) {
		planted = append(planted, form)
	}
	for i, s := range planted {
		if catest.Find(t, "before "+s+" after", key) == "" {
			t.Errorf("form %d not detected: %.60q", i, s)
		}
		if form := catest.Find(t, "before "+s+" after", other); form != "" {
			t.Errorf("form %d: false match as %s", i, form)
		}
	}
}

func TestAuthorityNeverPrintsKey(t *testing.T) {
	dir := newDir(t)
	a := open(t, dir)
	key := catest.ReadKey(t, filepath.Join(dir, "ca-key.pem"))
	var out strings.Builder
	type holder struct{ A *Authority }
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb+"\n", a)
		fmt.Fprintf(&out, verb+"\n", holder{a})
	}
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(h).Info("x", "ca", a, "holder", holder{a})
	}
	if b, err := json.Marshal(a); err == nil {
		out.Write(b)
	}
	if form := catest.Find(t, out.String(), key); form != "" {
		t.Errorf("private key printed as %s:\n%s", form, out.String())
	}
}

func TestExport(t *testing.T) {
	dir := newDir(t)
	if _, err := Export(dir); err == nil {
		t.Error("export without a CA: no error")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("export created a CA")
	}
	a := open(t, dir)
	certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	key, keyPEM := catest.ReadKey(t, keyFile), read(t, keyFile)

	// Không có file key mà vẫn chạy: export không hề đọc file đó.
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	out, err := Export(dir)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(out)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, a.Certificate().Raw) {
		t.Errorf("export is not exactly one CA certificate:\n%s", out)
	}
	if form := catest.Find(t, string(out), key); form != "" {
		t.Errorf("export contains the private key as %s", form)
	}

	// Người dùng lỡ dán key vào ca.pem.
	overwrite(t, certFile, append(append([]byte{}, out...), keyPEM...))
	out, err = Export(dir)
	if form := catest.Find(t, string(out)+fmt.Sprint(err), key); form != "" {
		t.Errorf("export of a mixed file shows the private key as %s", form)
	}
}
