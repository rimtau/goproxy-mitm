package upstream

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
)

// DirectName là tên dành riêng cho kết nối không qua proxy.
const DirectName = "direct"

// Secret là chuỗi không được phép in ra. KHUNG: chưa che.
type Secret string

// Proxy mô tả một upstream proxy.
type Proxy struct {
	Name     string
	Scheme   string // http, https, socks5 hoặc socks5h
	Addr     string // host:port
	Username string // rỗng nếu không xác thực
	Password Secret
	// RootCAs dùng để kiểm tra chứng chỉ của riêng proxy này. nil là CA của hệ thống.
	RootCAs *x509.CertPool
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

// Router chọn upstream theo host và mở kết nối qua upstream đó.
type Router struct{ direct *Direct }

// NewRouter tạo Router. KHUNG: mọi thứ đều đi trực tiếp như M1.
func NewRouter(cfg RouterConfig) (*Router, error) {
	return &Router{direct: NewDirect(cfg.Options)}, nil
}

// route trả về tên upstream dành cho host.
func (r *Router) route(host string) string { return DirectName }

// DialContext mở kết nối tới addr qua upstream phù hợp.
func (r *Router) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return r.direct.DialContext(ctx, network, addr)
}

// RoundTrip gửi một request HTTP qua upstream phù hợp.
func (r *Router) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.direct.RoundTrip(req)
}

// Close đóng các kết nối đang rảnh.
func (r *Router) Close() { r.direct.Close() }
