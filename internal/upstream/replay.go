package upstream

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
)

const (
	errNotReplayed = codeError("connection closed before any response; the request was not sent again")
	errStaleConn   = codeError("connection was already closed; the request was not sent")
)

// roundTrip gửi req qua t và giới hạn việc http.Transport tự gửi lại khi kết nối dùng
// lại bị đứt: chỉ GET và HEAD không có body, tối đa một lần. Tự Transport còn gửi lại
// OPTIONS, TRACE, request có Idempotency-Key, và gửi lại nhiều lần nếu pool có nhiều
// kết nối cùng hỏng.
func roundTrip(t *http.Transport, req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	a := &attempt{cancel: cancel, hasBody: req.Body != nil && req.Body != http.NoBody}
	a.canRetry = !a.hasBody && (req.Method == http.MethodGet || req.Method == http.MethodHead)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c, ok := info.Conn.(*trackedConn); ok {
				c.assign(a)
			}
		},
	})
	resp, err := t.RoundTrip(req.WithContext(withRequestContext(ctx)))
	if err == nil {
		// ctx phải sống tới khi body đọc xong; nó kết thúc cùng context của req.
		return resp, nil
	}
	cancel(nil)
	ne, ok := errors.AsType[net.Error](err)
	if timedOut := ok && ne.Timeout(); a.cut.Load() && !a.mayRetry() && !timedOut && req.Context().Err() == nil {
		return nil, errNotReplayed
	}
	return nil, err
}

// attempt theo dõi một request qua các kết nối mà Transport thử.
type attempt struct {
	cancel            context.CancelCauseFunc
	hasBody, canRetry bool
	lost              func()       // có thể nil; được gọi khi đọc thấy kết nối đứt trước khi có phản hồi
	sent              atomic.Int32 // số kết nối đã bắt đầu nhận request
	cut               atomic.Bool  // kết nối đứt sau khi bắt đầu gửi, trước khi có phản hồi
}

func (a *attempt) mayRetry() bool { return a.canRetry && a.sent.Load() < 2 }

// trackedConn là kết nối trong pool của Transport. Khi nó đứt lúc request đã bắt đầu
// gửi mà chưa có byte phản hồi nào, nó hủy request nếu request không được gửi lại. Việc
// hủy xảy ra trước khi Transport thấy lỗi, và Transport luôn xem context trước khi gửi lại.
type trackedConn struct {
	net.Conn

	mu       sync.Mutex
	current  *attempt // request đang dùng kết nối
	sent     bool     // request hiện tại đã bắt đầu gửi
	answered bool     // đã có byte phản hồi cho request hiện tại
	broken   bool
}

func (c *trackedConn) assign(a *attempt) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current, c.sent, c.answered = a, false, false
}

func (c *trackedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.broken {
		c.mu.Unlock()
		return 0, errStaleConn
	}
	if c.current != nil && !c.sent {
		c.sent = true
		c.current.sent.Add(1)
	}
	c.mu.Unlock()
	n, err := c.Conn.Write(b)
	if err != nil {
		c.fail()
	}
	return n, err
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		c.answered = true
		c.mu.Unlock()
	}
	if err != nil {
		if a := c.fail(); a != nil && a.lost != nil {
			a.lost()
		}
	}
	return n, err
}

// fail trả về request bị cắt trước khi có phản hồi, hoặc nil.
func (c *trackedConn) fail() *attempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.broken = true
	a := c.current
	if a == nil || !c.sent || c.answered {
		return nil
	}
	a.cut.Store(true)
	// Transport không bao giờ gửi lại request có body vì không đọc lại được body. Không
	// hủy ở đây, để response server gửi sớm (như 413) vẫn có cơ hội tới client.
	if !a.hasBody && !a.mayRetry() {
		a.cancel(errNotReplayed)
	}
	return a
}
