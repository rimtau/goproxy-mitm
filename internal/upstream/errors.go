package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
)

// proxyFailure là loại lỗi của upstream proxy.
type proxyFailure string

const (
	failConnect  proxyFailure = "cannot connect to proxy"
	failAuth     proxyFailure = "proxy authentication failed"
	failTarget   proxyFailure = "proxy cannot reach"
	failExchange proxyFailure = "no valid response from proxy"
)

// ProxyError là lỗi ở chặng upstream proxy.
type ProxyError struct {
	Upstream string
	Failure  proxyFailure
	Target   string // chỉ với failTarget
	Err      error
}

func (e *ProxyError) Error() string {
	msg := fmt.Sprintf("upstream %q: %s", e.Upstream, e.Failure)
	if e.Target != "" {
		msg += " " + e.Target
	}
	if e.Err != nil {
		msg += ": " + safeReason(e.Err)
	}
	return msg
}

func (e *ProxyError) Unwrap() error { return e.Err }

// codeError là mô tả do chính package này viết, nên an toàn để in ra.
type codeError string

func (e codeError) Error() string { return string(e) }

// Reason mô tả err bằng lời cố định, không chép lại dữ liệu nhận từ mạng. Dùng khi
// ghi log lỗi của một request: lỗi của net/http có thể chứa header hay body.
func Reason(err error) string { return safeReason(err) }

// Describe mô tả err kèm chặng bị lỗi, an toàn để ghi log.
func Describe(err error) string {
	// http.Transport có thể bọc thêm lỗi; lấy đúng lỗi đã ghi rõ chặng. Lỗi khác có
	// thể chứa dữ liệu server gửi, nên chỉ ghi loại lỗi.
	if e, ok := errors.AsType[*DialError](err); ok {
		return e.Error()
	}
	if e, ok := errors.AsType[*ProxyError](err); ok {
		return e.Error()
	}
	if e, ok := errors.AsType[*TLSError](err); ok {
		return e.Error()
	}
	return "server: " + safeReason(err)
}

// safeReason mô tả err mà không chép lại dữ liệu proxy đã gửi. Lỗi phân tích của
// net/http chứa nguyên văn dữ liệu đó, và một proxy hỏng có thể gửi lại mật khẩu.
func safeReason(err error) string {
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	if errors.Is(err, ErrLoop) {
		return ErrLoop.Error()
	}
	if e, ok := errors.AsType[codeError](err); ok {
		return e.Error()
	}
	if _, ok := errors.AsType[streamError](err); ok {
		return "the server reset the HTTP/2 stream"
	}
	if e, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return e.Error()
	}
	if _, ok := errors.AsType[tls.RecordHeaderError](err); ok {
		return "proxy did not answer with TLS"
	}
	if e, ok := errors.AsType[*net.OpError](err); ok && e.Op != "socks connect" {
		return e.Error()
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "connection closed"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return "invalid response"
}
