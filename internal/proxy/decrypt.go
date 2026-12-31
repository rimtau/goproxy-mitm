package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// intercept giải mã kết nối TLS mà client vừa mở. server là kết nối đã mở sẵn tới đích.
//
// tunnelIt cho biết kết nối phải được tunnel nguyên vẹn; khi đó seen là các byte đã đọc
// từ client. handedOff cho biết kết nối đã được giao cho innerServer và không được đóng ở đây.
func (s *Server) intercept(client, server *readAhead, host, port string) (seen []byte, tunnelIt, handedOff bool) {
	client.SetReadDeadline(time.Now().Add(s.decrypt.HandshakeTimeout))
	hello, seen, err := readClientHello(client)
	if err != nil {
		s.log.Warn("client: ClientHello did not arrive in full; closing", "host", host)
		return nil, false, false
	}
	client.SetReadDeadline(time.Time{})
	if hello == nil {
		s.log.Warn("client: data looks like TLS but is not a valid ClientHello; not decrypting", "host", host)
		return seen, true, false
	}
	name := host
	if hello.serverName != "" {
		name = hello.serverName
	}
	if s.decrypt.Passthrough.Match(name) {
		return seen, true, false
	}

	leaf, err := s.decrypt.CA.Leaf(name)
	if err != nil {
		s.log.Error("cannot decrypt", "host", name, "err", err)
		return nil, false, false
	}
	http1Only := s.decrypt.http1Only(host, name)
	tc := tls.Server(newReadAhead(client, seen), &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   clientProtocols(http1Only),
	})
	ctx, cancel := context.WithTimeout(context.Background(), s.decrypt.HandshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		s.logHandshakeFailure(name, hello, http1Only, err)
		return nil, false, false
	}

	insecure := s.decrypt.Insecure.Match(name)
	if insecure {
		s.log.Warn("server certificate is not checked (tls.insecure_hosts)", "host", name)
	}
	c := &decryptedConn{Conn: tc, server: s, connectHost: host, name: name, port: port, urlHost: urlHost(name, port)}
	c.first.Store(server)
	reuses := s.upstream.Reuses(host)
	c.origin = upstream.NewOrigin(upstream.OriginConfig{
		ServerName: name, RootCAs: s.decrypt.RootCAs, Insecure: insecure, HTTP1Only: http1Only,
		HandshakeTimeout: s.decrypt.HandshakeTimeout, NoReuse: !reuses,
		Dial: func(ctx context.Context) (net.Conn, error) {
			if first := c.first.Swap(nil); first != nil {
				// Lần đọc trước đã xong nghĩa là server đã đóng kết nối, vì
				// server TLS không gửi gì trước client.
				if !first.finished() {
					return first, nil
				}
				first.Close()
			}
			return s.upstream.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
		},
	})
	c.transport = s.record(c.origin)
	if reuses {
		return nil, false, s.inner.conns.put(c)
	}
	return nil, false, s.innerNoReuse.conns.put(c)
}

// urlHost là phần host trong URL https, không có cổng mặc định.
func urlHost(name, port string) string {
	if port != "443" {
		return net.JoinHostPort(name, port)
	}
	if strings.Contains(name, ":") {
		return "[" + name + "]"
	}
	return name
}

type clientHello struct {
	serverName string
	protocols  []string
}

var errStop = errors.New("stop after ClientHello")

// readClientHello đọc trọn ClientHello, dù nó bị chia thành bao nhiêu gói hay record.
// hello là nil nếu dữ liệu không phải TLS. seen là mọi byte đã đọc. err khác nil chỉ khi
// kết nối bị lỗi hoặc hết hạn giữa chừng.
func readClientHello(c net.Conn) (hello *clientHello, seen []byte, err error) {
	r := &helloReader{Conn: c}
	// crypto/tls lo phần phân tích; dừng nó ngay khi đã có ClientHello.
	tls.Server(r, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = &clientHello{serverName: h.ServerName, protocols: slices.Clone(h.SupportedProtos)}
			return nil, errStop
		},
	}).Handshake()
	return hello, r.seen.Bytes(), r.err
}

// helloReader ghi lại những gì đã đọc và không gửi gì cho client.
type helloReader struct {
	net.Conn
	seen bytes.Buffer
	err  error // lỗi đọc khác EOF
}

func (r *helloReader) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.seen.Write(b[:n])
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

func (r *helloReader) Write(b []byte) (int, error) { return len(b), nil }

const (
	rejectedHint = "install the proxy's CA on this client, or, if the app uses certificate pinning, add the host to tls.passthrough"
	silentHint   = "the app may use certificate pinning; if it does not work, add the host to tls.passthrough"
)

func (s *Server) logHandshakeFailure(name string, hello *clientHello, http1Only bool, err error) {
	switch {
	case errors.Is(err, net.ErrClosed): // proxy đang tắt
	case http1Only && slices.Contains(hello.protocols, "h2") && !slices.Contains(hello.protocols, "http/1.1"):
		s.log.Warn("client does not offer HTTP/1.1, and tls.http1_only turns off HTTP/2 for this host", "host", name,
			"hint", "remove the host from tls.http1_only, or add it to tls.passthrough")
	case len(hello.protocols) > 0 && !slices.ContainsFunc(hello.protocols, func(p string) bool { return p == "h2" || p == "http/1.1" }):
		s.log.Warn("client offers neither HTTP/2 nor HTTP/1.1, so it cannot be decrypted", "host", name,
			"hint", "add the host to tls.passthrough")
	case isRejection(err):
		s.log.Warn("client rejected the proxy's certificate", "host", name, "err", "client: "+err.Error(), "hint", rejectedHint)
	default:
		s.log.Warn("TLS handshake failed", "host", name, "err", "client: "+err.Error())
	}
}

// certificateAlerts là các alert client gửi khi không chấp nhận chứng chỉ. crypto/tls
// không xuất kiểu lỗi này, nên phải so chuỗi; test sẽ fail nếu các chuỗi này đổi.
var certificateAlerts = []string{
	"bad certificate", "unsupported certificate", "revoked certificate", "expired certificate",
	"unknown certificate", "unknown certificate authority", "access denied",
}

// isRejection đoán lỗi bắt tay có phải do client không nhận chứng chỉ không. Proxy đã
// gửi chứng chỉ, nên client đóng kết nối ở đây cũng được tính.
func isRejection(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	oe, ok := errors.AsType[*net.OpError](err)
	if !ok || oe.Timeout() {
		return false
	}
	reason := strings.TrimPrefix(oe.Err.Error(), "tls: ")
	switch oe.Op {
	case "remote error":
		return slices.Contains(certificateAlerts, reason)
	case "local error":
		// OpenSSL với TLS 1.3 gửi alert theo cách mà crypto/tls không giải mã được.
		return reason == "bad record MAC"
	}
	return oe.Op == "read" || oe.Op == "write"
}

// decryptedConn là kết nối của client sau khi giải mã, được phục vụ bởi một innerServer.
type decryptedConn struct {
	*tls.Conn
	server      *Server
	connectHost string // host trong CONNECT
	name, port  string // tên trong SNI hoặc CONNECT, và cổng trong CONNECT
	urlHost     string
	origin      *upstream.Origin
	transport   http.RoundTripper
	first       atomic.Pointer[readAhead] // kết nối mở sẵn, chưa dùng

	// requested cho biết đã có request. Với HTTP/2, gotData là chưa đủ, vì client gửi lời
	// chào ngay sau khi bắt tay.
	gotData, requested, clientClosed atomic.Bool
	cancels                          cancelLimit
	closeOnce                        sync.Once
}

type decryptedKey struct{}

func (c *decryptedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.gotData.Store(true)
	}
	if ne, ok := errors.AsType[net.Error](err); err != nil && !(ok && ne.Timeout()) && !errors.Is(err, net.ErrClosed) {
		c.clientClosed.Store(true)
	}
	return n, err
}

func (c *decryptedConn) Close() error {
	c.closeOnce.Do(func() {
		if first := c.first.Swap(nil); first != nil {
			first.Close()
		}
		c.origin.Close()
		silent := !c.gotData.Load() || c.ConnectionState().NegotiatedProtocol == "h2" && !c.requested.Load()
		if c.clientClosed.Load() && silent && c.server.silent.add(c.name) {
			c.server.log.Warn("client keeps closing the connection without sending a request", "host", c.name, "hint", silentHint)
		}
	})
	return c.Conn.Close()
}

// handleDecrypted phục vụ một request bên trong kết nối đã giải mã.
func (s *Server) handleDecrypted(w *summaryWriter, r *http.Request) {
	c := r.Context().Value(decryptedKey{}).(*decryptedConn)
	c.requested.Store(true)
	s.silent.works(c.name)
	if r.ProtoMajor == 2 {
		defer s.countCancel(r, c)
	}
	// Request luôn tới server của kết nối này, dù client ghi URL nào.
	r.URL.Scheme, r.URL.Host = "https", c.urlHost
	switch {
	case r.Method == http.MethodConnect:
		s.badRequest(w, "client: CONNECT is not allowed inside a decrypted connection")
	case isWebSocket(r.Header):
		s.log.Warn("WebSocket does not work on decrypted hosts", "method", r.Method, "host", c.name,
			"status", http.StatusNotImplemented, "hint", "add the host to tls.passthrough")
		http.Error(w, "proxy: WebSocket does not work on decrypted hosts; add "+c.name+" to tls.passthrough", http.StatusNotImplemented)
	case r.ProtoMajor == 2 && !s.checkHTTP2(w, r, c): // đã trả lời
	default:
		s.forward(w, r, s.pickTransport(c.origin, c.transport, r, c.connectHost, c.name))
	}
}

func isWebSocket(h http.Header) bool {
	return namedInConnection(h, "Upgrade") && slices.ContainsFunc(h["Upgrade"], func(v string) bool {
		return strings.Contains(strings.ToLower(v), "websocket")
	})
}

const (
	silentLimit    = 3
	maxSilentHosts = 1000
)

// silentCloses đếm số lần liên tiếp client bắt tay xong rồi đóng mà không gửi gì.
type silentCloses struct {
	mu    sync.Mutex
	hosts map[string]int // -1 nếu host đã từng nhận request
}

// add ghi nhận một lần đóng. Trả về true khi đến lúc cảnh báo.
func (s *silentCloses) add(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.hosts[host]
	if n < 0 {
		return false
	}
	s.set(host, (n+1)%silentLimit)
	return n+1 == silentLimit
}

func (s *silentCloses) works(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set(host, -1)
}

func (s *silentCloses) set(host string, n int) {
	if _, ok := s.hosts[host]; !ok && len(s.hosts) >= maxSilentHosts || s.hosts == nil {
		s.hosts = make(map[string]int) // quên hết thì chỉ đếm lại từ đầu
	}
	s.hosts[host] = n
}

// connQueue là net.Listener nhận các kết nối đã giải mã.
type connQueue struct {
	conns  chan net.Conn
	closed chan struct{}
	once   *sync.Once
}

func newConnQueue() connQueue {
	return connQueue{make(chan net.Conn), make(chan struct{}), new(sync.Once)}
}

// put giao c cho Accept. Trả về false nếu hàng đợi đã đóng.
func (q connQueue) put(c net.Conn) bool {
	select {
	case q.conns <- c:
		return true
	case <-q.closed:
		return false
	}
}

func (q connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.closed:
		return nil, net.ErrClosed
	}
}

func (q connQueue) Close() error {
	q.once.Do(func() { close(q.closed) })
	return nil
}

func (q connQueue) Addr() net.Addr { return &net.TCPAddr{} }
