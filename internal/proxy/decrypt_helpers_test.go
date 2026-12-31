package proxy_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/ca"
	"github.com/rimtau/goproxy-mitm/internal/ca/catest"
	"github.com/rimtau/goproxy-mitm/internal/capture"
	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// pki là CA giả của các server đích, khác với CA của proxy.
type pki struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{key: catest.NewKey(t), pool: x509.NewCertPool()}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "real CA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	if p.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	p.pool.AddCert(p.cert)
	return p
}

// issue cấp chứng chỉ server cho name.
func (p *pki) issue(t *testing.T, name string, notAfter time.Time) tls.Certificate {
	t.Helper()
	key := catest.NewKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-24 * time.Hour), NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// origin là server HTTPS giả. Nó đếm byte HTTP nhận được sau khi bắt tay.
type origin struct {
	addr, port string
	cert       tls.Certificate
	conns      atomic.Int64 // kết nối TCP
	plain      syncBuffer   // mọi byte HTTP đã nhận
}

func (o *origin) named() string { return net.JoinHostPort(targetName, o.port) }

func okHandler(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }

type teeConn struct {
	net.Conn
	w io.Writer
}

func (c teeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.w.Write(b[:n])
	return n, err
}

type connListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l connListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(c), nil
}

// newOrigin chạy server HTTPS trên listenAddr (rỗng là IPv4 loopback).
func newOrigin(t *testing.T, listenAddr string, cert tls.Certificate, h http.HandlerFunc) *origin {
	t.Helper()
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", listenAddr, err)
	}
	o := &origin{addr: ln.Addr().String(), cert: cert}
	_, o.port, _ = net.SplitHostPort(o.addr)
	srv := &http.Server{Handler: h}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
	go srv.Serve(connListener{ln, func(c net.Conn) net.Conn {
		o.conns.Add(1)
		return teeConn{tls.Server(c, cfg), &o.plain}
	}})
	t.Cleanup(func() { srv.Close() })
	return o
}

// decryptEnv là proxy đang giải mã, cùng mọi thứ cần để quan sát nó.
type decryptEnv struct {
	*env
	ca    *ca.Authority
	caKey *ecdsa.PrivateKey
	pool  *x509.CertPool // tin CA của proxy
	flows *capture.Memory
	real  *pki
}

type decryptOptions struct {
	real                  *pki // nil thì tạo mới
	passthrough, insecure []string
	http1Only             []string
	handshake, idle       time.Duration
	header                time.Duration // hạn nhận header của request
	opts                  upstream.Options
	rules                 []upstream.Rule
	proxies               []upstream.Proxy
	recorder              proxy.Recorder // thay cho bộ ghi trong RAM
	only                  []string
}

func hostList(t *testing.T, patterns []string) upstream.HostList {
	t.Helper()
	l, err := upstream.ParseHostList(patterns)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func startDecrypt(t *testing.T, o decryptOptions) *decryptEnv {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ca")
	authority, _, err := ca.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if o.real == nil {
		o.real = newPKI(t)
	}
	e := &decryptEnv{
		env: &env{dns: &fakeDNS{}, dials: &syncList[string]{}, log: &syncBuffer{}},
		ca:  authority, pool: x509.NewCertPool(), flows: &capture.Memory{}, real: o.real,
	}
	e.pool.AddCert(authority.Certificate())
	o.opts.Resolver, o.opts.OnDial = e.dns.resolver(), e.dials.add
	def := upstream.DirectName
	if len(o.proxies) > 0 {
		def = o.proxies[0].Name
	}
	if o.handshake == 0 {
		o.handshake = 2 * wait
	}
	var rec proxy.Recorder = e.flows
	if o.recorder != nil {
		rec = o.recorder
	}
	// Chạy sau khi proxy dừng. net/http giữ kết nối bị ngắt thêm tối đa 2 phút, và qua đó giữ
	// mọi body đã ghi trong RAM, làm sai số đo của các test bộ nhớ chạy sau.
	t.Cleanup(e.flows.Clear)
	e.testProxy = startProxy(t, options{
		log:      e.log,
		idle:     o.idle,
		header:   o.header,
		router:   &upstream.RouterConfig{Options: o.opts, Proxies: o.proxies, Rules: o.rules, Default: def},
		recorder: rec,
		never:    o.passthrough,
		only:     o.only,
		decrypt: &proxy.Decrypt{
			CA: authority, RootCAs: o.real.pool, HandshakeTimeout: o.handshake,
			Passthrough: hostList(t, o.passthrough), Insecure: hostList(t, o.insecure), HTTP1Only: hostList(t, o.http1Only),
		},
	})
	e.caKey = catest.ReadKey(t, filepath.Join(dir, "ca-key.pem"))
	return e
}

// https trả về client tin CA của proxy.
func (e *decryptEnv) https(t *testing.T) *http.Client {
	c, tr := e.client(t)
	tr.TLSClientConfig = &tls.Config{RootCAs: e.pool}
	return c
}

// get gửi GET và trả về response cùng body.
func (e *decryptEnv) get(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := e.https(t).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp, readBody(t, resp)
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tls mở CONNECT tới addr rồi bắt tay TLS theo cfg.
func (e *decryptEnv) tls(t *testing.T, addr string, cfg *tls.Config) (*tls.Conn, error) {
	t.Helper()
	c, br := e.connect(t, addr)
	if br.Buffered() > 0 {
		t.Fatal("proxy spoke before the client")
	}
	tc := tls.Client(c, cfg)
	return tc, tc.Handshake()
}

// roundTrip gửi nguyên văn một request trên c.
func roundTrip(t *testing.T, c net.Conn, request string) (*http.Response, string) {
	t.Helper()
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp, readBody(t, resp)
}

// waitLog đợi tới khi log có đủ mọi chuỗi trên cùng một dòng.
func (e *decryptEnv) waitLog(t *testing.T, parts ...string) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		for line := range strings.SplitSeq(e.log.String(), "\n") {
			ok := true
			for _, p := range parts {
				ok = ok && strings.Contains(line, p)
			}
			if ok {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Errorf("no log line has all of %q:\n%s", parts, e.log)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitFlows đợi có đúng n flow.
func (e *decryptEnv) waitFlows(t *testing.T, n int) []capture.Flow {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		f := e.flows.Flows()
		if len(f) == n {
			return f
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d flows, want %d", len(f), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func goodCert(t *testing.T, p *pki, name string) tls.Certificate {
	return p.issue(t, name, time.Now().Add(time.Hour))
}
