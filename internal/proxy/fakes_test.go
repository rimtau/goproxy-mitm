package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const targetName = "target.test"

var proxySchemes = []string{"http", "https", "socks5", "socks5h"}

// syncBuffer là bộ đệm ghi được từ nhiều goroutine.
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

// syncList là danh sách ghi được từ nhiều goroutine.
type syncList[T any] struct {
	mu    sync.Mutex
	items []T
}

func (l *syncList[T]) add(v T) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.items = append(l.items, v)
}

func (l *syncList[T]) all() []T {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.items)
}

// target là server đích giả: đếm kết nối và ghi nguyên văn mọi byte nhận được.
type target struct {
	addr, port string
	conns      syncList[string]
	raw        syncBuffer
}

func newTarget(t *testing.T) *target {
	t.Helper()
	tg := &target{}
	tg.addr = tcpServer(t, func(c *net.TCPConn) {
		tg.conns.add(c.RemoteAddr().String())
		br := bufio.NewReader(io.TeeReader(c, &tg.raw))
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			io.Copy(io.Discard, req.Body)
			if req.URL.Path == "/407" {
				io.WriteString(c, "HTTP/1.1 407 Mine\r\nContent-Length: 0\r\n\r\n")
				continue
			}
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
		}
	})
	_, tg.port, _ = net.SplitHostPort(tg.addr)
	return tg
}

// named trả về địa chỉ đích theo tên miền, chỉ DNS giả mới phân giải được.
func (tg *target) named() string { return net.JoinHostPort(targetName, tg.port) }

// fakeDNS trả lời mọi tên .test bằng 127.0.0.1 và ghi lại các tên được hỏi.
type fakeDNS struct{ queries syncList[string] }

func (d *fakeDNS) resolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go d.serve(server)
			return client, nil
		},
	}
}

// serve nói DNS qua TCP: mỗi thông điệp có 2 byte độ dài ở đầu.
func (d *fakeDNS) serve(c net.Conn) {
	defer c.Close()
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return
	}
	query := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, query); err != nil {
		return
	}
	var m dnsmessage.Message
	if m.Unpack(query) != nil || len(m.Questions) == 0 {
		return
	}
	q := m.Questions[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	d.queries.add(name)
	m.Response = true
	m.Additionals = nil
	switch {
	case !strings.HasSuffix(name, ".test"):
		m.RCode = dnsmessage.RCodeNameError
	case q.Type == dnsmessage.TypeA:
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1},
			Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
		}}
	}
	reply, err := m.Pack()
	if err != nil {
		return
	}
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
}

func (d *fakeDNS) asked(name string) bool { return slices.Contains(d.queries.all(), name) }

// Các kiểu hỏng của proxy giả.
const (
	modeOK         = ""
	modeClose      = "nhận rồi ngắt"
	modeHang       = "im lặng ngay từ TCP"
	modeHangReply  = "im lặng khi chờ trả lời"
	modeReject     = "báo không tới được đích"
	modeEchoStatus = "trả rác có mật khẩu"
	modeDenyAuth   = "không nhận mật khẩu nữa"
)

type proxyRequest struct {
	method, uri string
	auth        []string // Proxy-Authorization, hoặc "user:pass" với SOCKS5
	addrType    byte     // chỉ SOCKS5
	host        string   // chỉ SOCKS5
}

type fakeProxy struct {
	t          *testing.T
	scheme     string
	user, pass string // rỗng nếu không đòi xác thực
	mode       string
	// Nếu lateMode được đặt, các kết nối sau goodConns kết nối đầu dùng lateMode.
	lateMode  string
	goodConns int
	early     string // gửi liền sau phản hồi thành công

	addr     string
	tls      *tls.Config
	pool     *x509.CertPool
	accepts  syncList[string]
	requests syncList[proxyRequest]
	ignored  syncBuffer // dữ liệu nhận được khi proxy đang treo
	ln       net.Listener
	mu       sync.Mutex
	conns    []net.Conn
}

// start chạy proxy giả. Proxy chuyển mọi tên miền tới 127.0.0.1 với cổng được yêu cầu.
func (p *fakeProxy) start(t *testing.T) *fakeProxy {
	t.Helper()
	p.t = t
	if p.scheme == "https" && p.tls == nil {
		p.tls, p.pool = newTLS(t, "127.0.0.1")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.ln, p.addr = ln, ln.Addr().String()
	t.Cleanup(p.kill)
	go func() {
		for n := 0; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mode := p.mode
			if p.lateMode != "" && n >= p.goodConns {
				mode = p.lateMode
			}
			p.accepts.add(c.RemoteAddr().String())
			p.mu.Lock()
			p.conns = append(p.conns, c)
			p.mu.Unlock()
			go p.serve(c, mode)
		}
	}()
	return p
}

// kill đóng cổng nghe và mọi kết nối, như khi proxy chết.
func (p *fakeProxy) kill() {
	p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
}

func (p *fakeProxy) upstream(name string) upstream.Proxy {
	return upstream.Proxy{
		Name: name, Scheme: p.scheme, Addr: p.addr, RootCAs: p.pool,
		Username: p.user, Password: upstream.Secret(p.pass),
	}
}

func (p *fakeProxy) serve(c net.Conn, mode string) {
	defer c.Close()
	switch mode {
	case modeClose:
		return
	case modeHang:
		io.Copy(&p.ignored, c)
		return
	}
	if p.tls != nil {
		tc := tls.Server(c, p.tls)
		if tc.Handshake() != nil {
			return
		}
		c = tc
	}
	if mode == modeHangReply {
		io.Copy(&p.ignored, c)
		return
	}
	if strings.HasPrefix(p.scheme, "socks") {
		p.serveSOCKS(c, mode)
	} else {
		p.serveHTTP(c, mode)
	}
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func (p *fakeProxy) serveHTTP(c net.Conn, mode string) {
	br := bufio.NewReader(c)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		auth := req.Header.Values("Proxy-Authorization")
		p.requests.add(proxyRequest{method: req.Method, uri: req.RequestURI, auth: auth})
		echo := strings.Join(auth, ",") + p.pass
		if mode == modeEchoStatus {
			// Không có dấu cách thì net/http chép nguyên dòng này vào thông báo lỗi.
			io.WriteString(c, strings.ReplaceAll(echo, " ", "_")+"\r\n\r\n")
			return
		}
		if mode == modeDenyAuth || p.user != "" && !slices.Equal(auth, []string{basicAuth(p.user, p.pass)}) {
			io.WriteString(c, "HTTP/1.1 407 "+echo+"\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: "+
				strconv.Itoa(len(echo))+"\r\n\r\n"+echo)
			return
		}
		if mode == modeReject {
			io.WriteString(c, "HTTP/1.1 503 "+echo+"\r\nContent-Length: 0\r\n\r\n")
			return
		}
		_, port, _ := net.SplitHostPort(req.Host)
		out, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if req.Method == http.MethodConnect {
			io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"+p.early)
			relay(c, br, out)
			return
		}
		req.Header.Del("Proxy-Authorization")
		req.Write(out)
		resp, err := http.ReadResponse(bufio.NewReader(out), req)
		if err == nil {
			resp.Write(c)
		}
		out.Close()
	}
}

func (p *fakeProxy) serveSOCKS(c net.Conn, mode string) {
	br := bufio.NewReader(c)
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return make([]byte, n)
		}
		return b
	}
	methods := read(int(read(2)[1]))
	var r proxyRequest
	if p.user == "" {
		c.Write([]byte{5, 0})
	} else {
		if !slices.Contains(methods, 2) {
			c.Write([]byte{5, 0xff})
			return
		}
		c.Write([]byte{5, 2})
		user := string(read(int(read(2)[1])))
		pass := string(read(int(read(1)[0])))
		r.auth = []string{user + ":" + pass}
		if mode == modeDenyAuth || user != p.user || pass != p.pass {
			p.requests.add(r)
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	}
	r.addrType = read(4)[3]
	switch r.addrType {
	case 1:
		r.host = net.IP(read(4)).String()
	case 4:
		r.host = net.IP(read(16)).String()
	case 3:
		r.host = string(read(int(read(1)[0])))
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(read(2))))
	p.requests.add(r)
	if mode == modeReject {
		c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	out, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	c.Write(append([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, p.early...))
	relay(c, br, out)
}

// relay chuyển byte hai chiều, giữ half-close.
func relay(c net.Conn, br io.Reader, out net.Conn) {
	defer out.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(c, out)
		c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	io.Copy(out, br)
	out.(*net.TCPConn).CloseWrite()
	<-done
}

// newTLS tạo chứng chỉ tự ký cho host, mỗi lần một khóa mới.
func newTLS(t *testing.T, host string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake proxy"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}
