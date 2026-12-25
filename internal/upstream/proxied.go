package upstream

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// maxConnectHeader giới hạn phần header proxy trả lời CONNECT.
const maxConnectHeader = 64 << 10

const authHeader = "Proxy-Authorization"

// proxied đi qua một upstream proxy. Nó không bao giờ tự nối thẳng tới đích:
// mọi socket đều mở tới cfg.Addr.
type proxied struct {
	cfg          Proxy
	dialer       *dialer
	tlsTimeout   time.Duration
	replyTimeout time.Duration
	transport    *http.Transport
}

func newProxied(cfg Proxy, opts Options, d *dialer) (*proxied, error) {
	p := &proxied{
		cfg:          cfg,
		dialer:       d,
		tlsTimeout:   orDefault(opts.ProxyTLSTimeout, defaultProxyTLSTimeout),
		replyTimeout: orDefault(opts.ProxyReplyTimeout, defaultProxyReplyTimeout),
	}
	switch cfg.Scheme {
	case "http", "https":
		// Transport gửi URL đầy đủ tới proxy. TLS do dialProxy lo, nên URL ở đây luôn là http.
		p.transport = newTransport(opts, func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.dialProxy(ctx)
		})
		p.transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: cfg.Addr})
		p.transport.MaxIdleConnsPerHost = 32 // mọi host đều dùng chung một proxy
	case "socks5", "socks5h":
		p.transport = newTransport(opts, p.DialContext)
	default:
		return nil, fmt.Errorf("unsupported scheme %q", cfg.Scheme)
	}
	p.transport.DisableKeepAlives = cfg.NoReuse
	return p, nil
}

func (p *proxied) fail(f proxyFailure, err error) *ProxyError {
	return &ProxyError{Upstream: p.cfg.Name, Failure: f, Err: err}
}

// dialProxy mở kết nối tới proxy, kèm TLS nếu là https.
func (p *proxied) dialProxy(ctx context.Context) (net.Conn, error) {
	conn, err := p.dialer.dial(ctx, "tcp", p.cfg.Addr)
	if err != nil {
		return nil, p.fail(failConnect, err)
	}
	if p.cfg.Scheme != "https" {
		return conn, nil
	}
	host, _, _ := net.SplitHostPort(p.cfg.Addr)
	tc := tls.Client(conn, &tls.Config{
		ServerName: strings.TrimSuffix(host, "."),
		RootCAs:    p.cfg.RootCAs,
		NextProtos: []string{"http/1.1"},
	})
	ctx, cancel := context.WithTimeout(ctx, p.tlsTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, p.fail(failConnect, fmt.Errorf("TLS: %w", err))
	}
	return tc, nil
}

// DialContext mở tunnel tới addr qua proxy.
func (p *proxied) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	switch p.cfg.Scheme {
	case "socks5":
		return p.dialSOCKSLocalDNS(ctx, addr)
	case "socks5h":
		return p.dialSOCKS(ctx, addr)
	default:
		return p.dialCONNECT(ctx, addr)
	}
}

func (p *proxied) dialCONNECT(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := p.dialProxy(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.replyTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	tunnel, err := p.connect(conn, addr)
	if !stop() {
		conn.Close()
		return nil, p.fail(failExchange, context.Cause(ctx))
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return tunnel, nil
}

// connect gửi CONNECT và đọc phản hồi trên conn.
func (p *proxied) connect(conn net.Conn, addr string) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: http.Header{"User-Agent": {""}}, // rỗng để net/http không tự thêm
	}
	p.authorize(req.Header)
	if err := req.Write(conn); err != nil {
		return nil, p.fail(failExchange, err)
	}
	br := bufio.NewReader(io.LimitReader(conn, maxConnectHeader))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, p.fail(failExchange, err)
	}
	// Không đọc body và không chép dòng trạng thái: proxy có thể gửi lại mật khẩu trong đó.
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return nil, p.fail(failAuth, codeError("status 407"))
	case resp.StatusCode/100 != 2:
		return nil, p.targetError(addr, fmt.Sprintf("status %d", resp.StatusCode))
	}
	early, _ := br.Peek(br.Buffered())
	if len(early) == 0 {
		return conn, nil
	}
	return &prefixedConn{Conn: conn, prefix: early}, nil
}

func (p *proxied) targetError(addr, reason string) *ProxyError {
	e := p.fail(failTarget, codeError(reason))
	e.Target = addr
	return e
}

// authorize đặt Proxy-Authorization của upstream này.
func (p *proxied) authorize(h http.Header) {
	if p.cfg.Username != "" {
		cred := p.cfg.Username + ":" + string(p.cfg.Password)
		h.Set(authHeader, "Basic "+base64.StdEncoding.EncodeToString([]byte(cred)))
	}
}

// dialSOCKSLocalDNS phân giải tên tại local rồi thử từng IP qua proxy.
func (p *proxied) dialSOCKSLocalDNS(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, &DialError{Addr: addr, Err: err}
	}
	ips, err := p.lookup(ctx, host)
	if err != nil {
		return nil, &DialError{Addr: addr, Err: err}
	}
	var firstErr error
	for _, ip := range ips {
		ipAddr := net.JoinHostPort(ip.Unmap().WithZone("").String(), port)
		if p.dialer.isLoop(ipAddr) {
			return nil, &DialError{Addr: addr, Err: ErrLoop}
		}
		conn, err := p.dialSOCKS(ctx, ipAddr)
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		// Chỉ thử IP khác khi proxy vẫn tốt nhưng không tới được IP này.
		if pe, ok := errors.AsType[*ProxyError](err); !ok || pe.Failure != failTarget {
			return nil, err
		}
	}
	return nil, firstErr
}

func (p *proxied) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	// localhost luôn là loopback (RFC 6761). File hosts của Windows không có tên này,
	// và "localhost." thì hệ nào cũng có thể hỏi ra DNS.
	if normalizeHost(host) == "localhost" {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.dialer.timeout)
	defer cancel()
	resolver := p.dialer.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err == nil && len(ips) == 0 {
		err = errors.New("no IP address found")
	}
	return ips, err
}

func (p *proxied) dialSOCKS(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := p.dialProxy(ctx)
	if err != nil {
		return nil, err
	}
	var auth *proxy.Auth
	if p.cfg.Username != "" {
		auth = &proxy.Auth{User: p.cfg.Username, Password: string(p.cfg.Password)}
	}
	d, err := proxy.SOCKS5("tcp", p.cfg.Addr, auth, existingConn{conn})
	if err != nil {
		conn.Close()
		return nil, p.fail(failExchange, err)
	}
	ctx, cancel := context.WithTimeout(ctx, p.replyTimeout)
	defer cancel()
	// Kết nối trả về bọc conn và không có CloseWrite, nên dùng thẳng conn cho tunnel.
	if _, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", addr); err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, p.fail(failExchange, ctx.Err())
		}
		return nil, p.socksError(addr, err)
	}
	return conn, nil
}

// socksError phân loại lỗi của x/net. Thư viện chỉ trả lỗi dạng chuỗi, nên phải so
// chuỗi; phiên bản đã ghim và test sẽ fail nếu các chuỗi này đổi.
func (p *proxied) socksError(addr string, err error) error {
	reason := err
	if oe, ok := errors.AsType[*net.OpError](err); ok {
		reason = oe.Err
	}
	switch msg := reason.Error(); {
	case msg == "username/password authentication failed", msg == "no acceptable authentication methods":
		return p.fail(failAuth, nil)
	case strings.HasPrefix(msg, "unknown error "):
		return p.targetError(addr, "SOCKS5 "+strings.TrimPrefix(msg, "unknown error "))
	}
	return p.fail(failExchange, reason)
}

// existingConn đưa một kết nối đã mở cho x/net, để x/net không tự mở socket.
type existingConn struct{ conn net.Conn }

func (c existingConn) Dial(string, string) (net.Conn, error) { return c.conn, nil }
func (c existingConn) DialContext(context.Context, string, string) (net.Conn, error) {
	return c.conn, nil
}

// RoundTrip gửi một request HTTP thường qua proxy. req không được chứa
// Proxy-Authorization của client; Router đã xóa.
func (p *proxied) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.transport.Proxy == nil {
		return roundTrip(p.transport, req) // SOCKS: phía sau tunnel là server đích
	}
	p.authorize(req.Header)
	resp, err := roundTrip(p.transport, req)
	if err != nil {
		if pe, ok := errors.AsType[*ProxyError](err); ok {
			return nil, pe
		}
		return nil, p.fail(failExchange, err)
	}
	if resp.StatusCode == http.StatusProxyAuthRequired {
		resp.Body.Close()
		return nil, p.fail(failAuth, codeError("status 407"))
	}
	return resp, nil
}

func (p *proxied) Close() { p.transport.CloseIdleConnections() }

// prefixedConn trả lại những byte đã đọc dư trước khi đọc tiếp từ Conn.
type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// CloseWrite đóng chiều ghi, cần cho half-close của tunnel.
func (c *prefixedConn) CloseWrite() error {
	cw, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("connection does not support half-close")
	}
	return cw.CloseWrite()
}
