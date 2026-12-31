package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	errStreamReset    = codeError("server reset the stream before any response; the request was not sent again")
	errNotProcessed   = codeError("the server did not process the request; it was not sent again, so the client can safely send it again")
	errHeaderTooLarge = codeError("request header is larger than the server accepts")
)

// originConn là một kết nối trong pool của Origin.
type originConn struct {
	cc    *http.ClientConn
	net   *originNetConn
	http2 bool
	idle  *time.Timer
	gone  atomic.Bool // Origin đã đóng, không được bật lại idle
	used  bool        // đã có request giữ chỗ; giữ bởi Origin.mu
	// served cho biết kết nối đã trả lời ít nhất một request. Request hỏng trên kết nối chưa
	// từng trả lời thì không được gửi lại.
	served atomic.Bool
}

type netConnKey struct{}

// dialOriginConn mở một kết nối mới. Kết nối không gắn với ctx sau khi mở xong.
func dialOriginConn(ctx context.Context, t *http.Transport) (*originConn, error) {
	c := &originConn{}
	// ClientConn không cho biết net.Conn bên dưới, nên DialTLSContext giao nó qua context.
	ctx = context.WithValue(ctx, netConnKey{}, &c.net)
	var err error
	// Địa chỉ không có tác dụng: DialTLSContext luôn nối tới server của Origin.
	if c.cc, err = t.NewClientConn(ctx, "https", "origin:443"); err != nil {
		return nil, err
	}
	c.http2 = c.net.http2()
	return c, nil
}

// unusable cho biết vì sao kết nối vừa mở không nhận được request nào.
func (c *originConn) unusable() error {
	switch {
	case c.cc.Err() != nil:
		return errStaleConn
	case c.http2 && c.net.settled() && c.cc.Available() == 0 && c.cc.InFlight() == 0:
		return errNoStreams
	}
	return nil
}

// announce báo kết nối cho request, để bộ ghi flow biết giao thức kể cả khi request hỏng.
func (c *originConn) announce(ctx context.Context) {
	if t := httptrace.ContextClientTrace(ctx); t != nil && t.GotConn != nil {
		t.GotConn(httptrace.GotConnInfo{Conn: c.net, Reused: c.served.Load()})
	}
}

// awaitSettings đợi server HTTP/2 cho biết nó nhận bao nhiêu stream. Server im lặng quá lâu
// thì dùng giới hạn mặc định.
func (c *originConn) awaitSettings(ctx context.Context) error {
	timer := time.NewTimer(settingsTimeout)
	defer timer.Stop()
	select {
	case <-c.net.ready:
	case <-timer.C:
		c.net.settle()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	return nil
}

// result cho biết request đã đi tới đâu khi roundTrip báo lỗi.
type result int

const (
	failed      result = iota // không được thử lại
	notSent                   // kết nối hỏng khi chưa gửi byte nào, và body còn nguyên
	sentNoReply               // đã bắt đầu gửi, chưa có phản hồi nào
)

// roundTrip gửi req đúng một lần. Chỗ cho req phải được giữ trước.
func (c *originConn) roundTrip(req *http.Request) (*http.Response, result, error) {
	c.announce(req.Context())
	var wroteHeader, answered atomic.Bool
	out := req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteHeaderField:     func(string, []string) { wroteHeader.Store(true) },
		GotFirstResponseByte: func() { answered.Store(true) },
	}))
	var body *attemptBody
	if req.Body != nil && req.Body != http.NoBody {
		body = newAttemptBody(req.Body)
		out.Body = body
	}
	var a *attempt
	if !c.http2 {
		// Với HTTP/1.1, header đi qua bộ đệm, nên chỉ kết nối mới biết byte đầu tiên đã
		// được gửi hay chưa.
		a = &attempt{cancel: func(error) {}, hasBody: body != nil}
		if body != nil {
			// net/http đợi việc đọc body dừng rồi mới báo là kết nối đã đứt.
			a.lost = func() { body.Close() }
		}
		c.net.assign(a)
		allowTrailer(out)
	}

	resp, err := c.cc.RoundTrip(out)
	if err == nil {
		c.served.Store(true)
		return resp, failed, nil
	}
	started, cut := wroteHeader.Load(), true
	if a != nil {
		started, cut = a.sent.Load() > 0, a.cut.Load()
	}
	if !started {
		if c.cc.Reserve() == nil {
			c.cc.Release() // kết nối vẫn tốt, vậy lỗi nằm ở chính request
			if strings.Contains(err.Error(), "header list larger") {
				err = errHeaderTooLarge
			}
			return nil, failed, err
		}
		if body.detach() {
			return nil, notSent, errStaleConn
		}
		return nil, failed, errStaleConn
	}
	if answered.Load() {
		c.served.Store(true)
		return nil, failed, err
	}
	if !cut || body.failed() {
		return nil, failed, err
	}
	return nil, sentNoReply, err
}

// allowTrailer đổi request có Content-Length sang dạng chunked nếu nó có trailer, vì HTTP/1.1
// không gửi được trailer theo cách nào khác.
func allowTrailer(req *http.Request) {
	if len(req.Trailer) == 0 || req.ContentLength <= 0 {
		return
	}
	req.ContentLength = -1
	req.Header = maps.Clone(req.Header)
	delete(req.Header, "Content-Length")
}

func canResend(req *http.Request) bool {
	return (req.Body == nil || req.Body == http.NoBody) && (req.Method == http.MethodGet || req.Method == http.MethodHead)
}

// streamError có đúng các trường của lỗi stream trong net/http, nên errors.As điền được nó.
// Kiểu gốc không được xuất ra ngoài.
type streamError struct {
	StreamID uint32
	Code     uint32
	Cause    error
}

func (streamError) Error() string { return "HTTP/2 stream error" }

const codeRefusedStream = 7

// notReplayed là lỗi của request đã bắt đầu gửi, chưa có phản hồi, và không được gửi lại.
func notReplayed(err error) error {
	if se, ok := errors.AsType[streamError](err); ok {
		if se.Code == codeRefusedStream {
			return errNotProcessed
		}
		return errStreamReset
	}
	// net/http không xuất lỗi của stream nằm ngoài phạm vi của GOAWAY, nên phải so chuỗi;
	// test sẽ fail nếu chuỗi này đổi.
	if strings.HasPrefix(err.Error(), "http2: Transport received ") && strings.Contains(err.Error(), "GOAWAY") {
		return errNotProcessed
	}
	return errNotReplayed
}

const attemptBuffer = 32 << 10

// attemptBody là body của request trong một lần thử. Con trỏ nil là không có body.
//
// Khi lần thử hỏng mà body chưa bị đọc, detach tách nó ra để lần thử sau dùng tiếp body gốc.
// Close làm lần đọc đang chờ client kết thúc ngay: net/http đợi việc đọc này dừng rồi mới báo
// lỗi của stream HTTP/2, nên nếu không, client gửi chậm sẽ không biết là server đã hủy.
type attemptBody struct {
	rc   io.ReadCloser
	buf  []byte
	stop chan struct{} // đóng khi Close được gọi

	mu               sync.Mutex
	read, reading    bool // đã có lần đọc; đang có lần đọc
	closed, detached bool
	err              error // lỗi đọc khác EOF
}

func newAttemptBody(rc io.ReadCloser) *attemptBody {
	return &attemptBody{rc: rc, stop: make(chan struct{})}
}

type readResult struct {
	n   int
	err error
}

func (b *attemptBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed || b.detached {
		b.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	b.read, b.reading = true, true
	b.mu.Unlock()
	if b.buf == nil {
		b.buf = make([]byte, attemptBuffer)
	}
	buf := b.buf[:min(len(p), len(b.buf))]
	done := make(chan readResult, 1)
	// Dừng khi client gửi thêm, đóng kết nối, hoặc khi request kết thúc. Sau khi Close được
	// gọi, chỉ goroutine này còn dùng buf.
	go func() {
		n, err := b.rc.Read(buf)
		b.mu.Lock()
		b.reading = false
		closed := b.closed
		if err != nil && err != io.EOF && !closed {
			b.err = err
		}
		b.mu.Unlock()
		if closed {
			b.rc.Close()
		}
		done <- readResult{n, err}
	}()
	select {
	case r := <-done:
		return copy(p, buf[:r.n]), r.err
	case <-b.stop:
		return 0, http.ErrBodyReadAfterClose
	}
}

// Close dừng việc đọc. Body chưa bị đọc thì không bị đóng ở đây, vì lần thử sau có thể cần
// nó; httputil.ReverseProxy luôn đóng nó khi request kết thúc.
func (b *attemptBody) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	close(b.stop)
	now := b.read && !b.reading // đang đọc dở thì goroutine đọc tự đóng khi xong
	b.mu.Unlock()
	if now {
		return b.rc.Close()
	}
	return nil
}

// detach lấy lại body. Trả về false nếu body đã bị đọc, nên không dùng lại được.
func (b *attemptBody) detach() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.detached = !b.read
	return b.detached
}

func (b *attemptBody) failed() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err != nil
}

// originNetConn là kết nối TLS tới server đích.
type originNetConn struct {
	trackedConn
	raw   net.Conn // kết nối bên dưới TLS
	state tls.ConnectionState

	// ready đóng khi SETTINGS đầu tiên của server HTTP/2 đã được xử lý, hoặc không cần đợi nữa.
	ready     chan struct{}
	readyOnce sync.Once
	header    [9]byte // của frame đầu tiên
	got, need int     // số byte đã nhận; độ dài frame đầu tiên, 0 nếu chưa biết
}

func newOriginNetConn(tc *tls.Conn, raw net.Conn) *originNetConn {
	return &originNetConn{trackedConn: trackedConn{Conn: tc}, raw: raw, state: tc.ConnectionState(), ready: make(chan struct{})}
}

// ConnectionState cho net/http biết giao thức đã chọn.
func (c *originNetConn) ConnectionState() tls.ConnectionState { return c.state }

func (c *originNetConn) http2() bool { return c.state.NegotiatedProtocol == protoHTTP2 }

func (c *originNetConn) settle() { c.readyOnce.Do(func() { close(c.ready) }) }

func (c *originNetConn) settled() bool {
	select {
	case <-c.ready:
		return true
	default:
		return false
	}
}

// Read chỉ được gọi từ một goroutine. net/http xử lý xong các frame đã nhận rồi mới đọc tiếp,
// nên lần đọc sau frame SETTINGS cho biết SETTINGS đã có hiệu lực.
func (c *originNetConn) Read(b []byte) (int, error) {
	if c.need > 0 && c.got >= c.need {
		c.settle()
	}
	n, err := c.trackedConn.Read(b)
	if c.need == 0 {
		if c.got < len(c.header) {
			copy(c.header[c.got:], b[:n])
		}
		if h := c.header; c.got+n >= len(h) {
			c.need = len(h) + int(h[0])<<16 + int(h[1])<<8 + int(h[2])
		}
	}
	if c.got < 1<<30 {
		c.got += n
	}
	if err != nil {
		c.settle()
	}
	return n, err
}

// Close không chờ lâu để gửi alert TLS khi server không còn nhận dữ liệu.
func (c *originNetConn) Close() error {
	c.settle() // không để ai chờ SETTINGS của kết nối đã hỏng
	t := time.AfterFunc(250*time.Millisecond, func() { c.raw.Close() })
	defer t.Stop()
	return c.trackedConn.Close()
}
