package upstream

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
)

// DirectName là tên dành riêng cho kết nối không qua proxy.
const DirectName = "direct"

// Proxy mô tả một upstream proxy.
type Proxy struct {
	Name     string
	Scheme   string // http, https, socks5 hoặc socks5h
	Addr     string // host:port
	Username string // rỗng nếu không xác thực
	Password Secret
	// RootCAs dùng để kiểm tra chứng chỉ của riêng proxy này. nil là CA của hệ thống.
	RootCAs *x509.CertPool
	// NoReuse mở kết nối mới tới proxy cho mỗi request HTTP, không giữ lại trong pool.
	NoReuse bool
}

// Rule chọn upstream cho các host khớp mẫu Host.
type Rule struct {
	Host     string
	Upstream string
}

// RouterConfig cấu hình Router.
type RouterConfig struct {
	Options
	Proxies []Proxy
	Rules   []Rule
	Default string
}

// egress là một đường ra ngoài: trực tiếp hoặc qua một proxy.
type egress interface {
	http.RoundTripper
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close()
}

type route struct {
	pattern  hostPattern
	upstream string
}

// Router chọn upstream theo host và mở kết nối qua upstream đó.
type Router struct {
	dialer *dialer
	egress map[string]egress
	routes []route
	def    string
}

// NewRouter tạo Router. Gọi Close khi không dùng nữa.
func NewRouter(cfg RouterConfig) (*Router, error) {
	r := &Router{
		dialer: newDialer(cfg.Options),
		egress: map[string]egress{DirectName: NewDirect(cfg.Options)},
		def:    cfg.Default,
	}
	for _, p := range cfg.Proxies {
		field := "upstreams." + p.Name
		if _, ok := r.egress[p.Name]; ok {
			return nil, fmt.Errorf("%s: name is reserved or already used", field)
		}
		if r.dialer.isLoop(p.Addr) {
			return nil, fmt.Errorf("%s.url: %w", field, ErrLoop)
		}
		e, err := newProxied(p, cfg.Options, r.dialer)
		if err != nil {
			return nil, fmt.Errorf("%s.url: %w", field, err)
		}
		r.egress[p.Name] = e
	}
	for i, rule := range cfg.Rules {
		pattern, err := parseHostPattern(rule.Host)
		if err != nil {
			return nil, fmt.Errorf("rules[%d].host: %w", i, err)
		}
		if _, ok := r.egress[rule.Upstream]; !ok {
			return nil, fmt.Errorf("rules[%d].upstream: no upstream named %q", i, rule.Upstream)
		}
		r.routes = append(r.routes, route{pattern, rule.Upstream})
	}
	if _, ok := r.egress[r.def]; !ok {
		return nil, fmt.Errorf("default: no upstream named %q", r.def)
	}
	return r, nil
}

// route trả về tên upstream dành cho host. Rule khớp đầu tiên thắng.
func (r *Router) route(host string) string {
	host = normalizeHost(host)
	for _, rt := range r.routes {
		if rt.pattern.match(host) {
			return rt.upstream
		}
	}
	return r.def
}

// pick chọn đường ra cho addr và chặn vòng lặp qua upstream.
func (r *Router) pick(host, addr string) (egress, error) {
	name := r.route(host)
	// Đường trực tiếp tự so IP thật lúc mở kết nối.
	if name != DirectName && r.dialer.isLoop(addr) {
		return nil, &DialError{Addr: addr, Err: ErrLoop}
	}
	return r.egress[name], nil
}

// DialContext mở kết nối tới addr qua upstream phù hợp.
func (r *Router) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, &DialError{Addr: addr, Err: err}
	}
	e, err := r.pick(host, addr)
	if err != nil {
		return nil, err
	}
	return e.DialContext(ctx, network, addr)
}

// Reuses cho biết upstream dành cho host có dùng lại kết nối cho nhiều request không.
func (r *Router) Reuses(host string) bool {
	p, ok := r.egress[r.route(host)].(*proxied)
	return !ok || !p.cfg.NoReuse
}

// RoundTrip gửi một request HTTP qua upstream phù hợp. Proxy-Authorization của
// client luôn bị bỏ, kể cả tên đã khai báo trong trailer.
func (r *Router) RoundTrip(req *http.Request) (*http.Response, error) {
	host, port := req.URL.Hostname(), req.URL.Port()
	if port == "" {
		port = "80"
	}
	e, err := r.pick(host, net.JoinHostPort(host, port))
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return e.RoundTrip(withoutProxyAuth(req))
}

// withoutProxyAuth trả về bản sao của req, không có Proxy-Authorization của client. Trailer
// chỉ xuất hiện sau khi đọc hết body thì package proxy phải lọc.
func withoutProxyAuth(req *http.Request) *http.Request {
	out := req.WithContext(req.Context()) // bản sao: không được sửa req
	out.Header = req.Header.Clone()
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	out.Header.Del(authHeader)
	if _, ok := req.Trailer[authHeader]; ok {
		out.Trailer = req.Trailer.Clone()
		out.Trailer.Del(authHeader)
	}
	return out
}

// Close đóng các kết nối đang rảnh.
func (r *Router) Close() {
	for _, e := range r.egress {
		e.Close()
	}
}
