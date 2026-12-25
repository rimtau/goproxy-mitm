// Package upstream mở mọi kết nối ra ngoài của proxy.
package upstream

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// ErrLoop cho biết đích của kết nối là chính proxy.
var ErrLoop = errors.New("destination is this proxy itself")

// DialError là lỗi khi mở kết nối tới server đích.
type DialError struct {
	Addr string
	Err  error
}

func (e *DialError) Error() string { return "not implemented" }

func (e *DialError) Unwrap() error { return e.Err }

// Options cấu hình kết nối trực tiếp.
type Options struct {
	Self                  net.Addr
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
}

// Direct kết nối thẳng tới server đích, không qua proxy nào.
type Direct struct{}

var errNotImplemented = errors.New("not implemented")

func NewDirect(opts Options) *Direct { return &Direct{} }

func (d *Direct) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errNotImplemented
}

func (d *Direct) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errNotImplemented
}

func (d *Direct) Close() {}
