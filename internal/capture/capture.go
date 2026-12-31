// Package capture ghi lại các flow HTTP đi qua proxy.
package capture

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"
)

// Các trạng thái của flow.
const (
	StateOpen        = "open"        // chưa kết thúc
	StateDone        = "done"        // response đã đi hết
	StateInterrupted = "interrupted" // bị ngắt giữa chừng
	StateFailed      = "failed"      // không có response
)

// Flow là một request và response của nó, như đã gửi tới và nhận từ server.
type Flow struct {
	ID             string
	State          string
	InterruptedBy  string // client, server hoặc proxy
	Method         string
	URL            string
	Host           string // header Host
	Target         string // host trong URL
	RequestHeader  http.Header
	RequestBody    []byte
	Status         int // 0 nếu không có response
	ResponseHeader http.Header
	ResponseBody   []byte
	Start, End     time.Time
	Err            error // lỗi khi gửi request hoặc đọc response
	// Giao thức thật ở mỗi phía, như "HTTP/2" hoặc "HTTP/1.1". ServerProto rỗng nếu chưa biết.
	ClientProto, ServerProto string

	// Size là số byte đã đi qua, có thể lớn hơn phần giữ lại trong body.
	RequestSize, ResponseSize int64
	// Complete cho biết body đã đi hết.
	RequestComplete, ResponseComplete bool
}

// Memory giữ flow trong bộ nhớ, không giới hạn và không che, nên chỉ dùng trong test.
type Memory struct {
	once sync.Once
	core core
	mu   sync.Mutex
	done []Flow
}

// Wrap trả về RoundTripper ghi lại mọi request đi qua next.
func (m *Memory) Wrap(next http.RoundTripper) http.RoundTripper {
	m.once.Do(func() {
		m.core.maxBody = -1
		m.core.emit = func(f Flow, _ int64) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.done = append(m.done, f)
		}
	})
	return &recorder{&m.core, next}
}

// Interrupt báo rằng các request còn lại sắp bị proxy cắt.
func (m *Memory) Interrupt() { m.core.interrupting.Store(true) }

// Clear bỏ các flow đã ghi.
func (m *Memory) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.done = nil
}

// Flows trả về bản sao các flow đã kết thúc.
func (m *Memory) Flows() []Flow {
	m.mu.Lock()
	defer m.mu.Unlock()
	flows := make([]Flow, len(m.done))
	for i, f := range m.done {
		f.RequestHeader, f.ResponseHeader = f.RequestHeader.Clone(), f.ResponseHeader.Clone()
		f.RequestBody, f.ResponseBody = bytes.Clone(f.RequestBody), bytes.Clone(f.ResponseBody)
		flows[i] = f
	}
	return flows
}

// core theo dõi các flow đang chạy và giao chúng cho emit.
type core struct {
	maxBody   int64         // số byte giữ lại của mỗi body; âm là không giới hạn
	redact    *redactor     // nil là không che
	openAfter time.Duration // 0 là không báo flow đang chạy
	memory    *budget       // nil là không giới hạn

	// emit nhận flow đã kết thúc hoặc đang mở (StateOpen), cùng số byte RAM mà flow
	// giữ. emit phải trả về ngay và không được sửa flow.
	emit func(f Flow, held int64)
	// dropped được gọi thay cho emit khi flow không vừa trong RAM.
	dropped func()

	newID        func() string
	interrupting atomic.Bool

	mu     sync.Mutex
	active map[*exchange]struct{}
}

// budget giới hạn tổng số byte mà các flow giữ trong RAM.
type budget struct {
	used  atomic.Int64
	limit int64
}

func (b *budget) reserve(n int64) bool {
	if b == nil {
		return true
	}
	if b.used.Add(n) > b.limit {
		b.used.Add(-n)
		return false
	}
	return true
}

func (b *budget) release(n int64) {
	if b != nil {
		b.used.Add(-n)
	}
}

func (c *core) start(req *http.Request) *exchange {
	x := &exchange{c: c, ctx: req.Context(), flow: Flow{
		State: StateOpen, Method: req.Method, URL: req.URL.String(), Host: req.Host, Target: req.URL.Host,
		RequestHeader: req.Header.Clone(), Start: time.Now(), ClientProto: protoName(req.Proto),
		RequestComplete: req.Body == nil || req.Body == http.NoBody,
	}}
	if c.redact != nil {
		x.flow.URL = c.redact.url(x.flow.URL)
		x.flow.RequestHeader = c.redact.headers(req.Header)
	}
	if c.newID != nil {
		x.flow.ID = c.newID()
	}
	x.hold(int64(len(x.flow.URL)) + headerSize(x.flow.RequestHeader))
	c.mu.Lock()
	if c.active == nil {
		c.active = make(map[*exchange]struct{})
	}
	c.active[x] = struct{}{}
	c.mu.Unlock()
	if c.openAfter > 0 {
		x.mu.Lock()
		x.timer = time.AfterFunc(c.openAfter, x.reportOpen)
		x.mu.Unlock()
	}
	return x
}

// interruptAll kết thúc mọi flow đang chạy vì proxy tắt.
func (c *core) interruptAll() {
	c.interrupting.Store(true)
	c.mu.Lock()
	var all []*exchange
	for x := range c.active {
		all = append(all, x)
	}
	c.mu.Unlock()
	for _, x := range all {
		x.interrupted(context.Canceled)
	}
}

type recorder struct {
	core *core
	next http.RoundTripper
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	x := r.core.start(req)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: x.connected}))
	if req.Body != nil && req.Body != http.NoBody {
		body := req.Body
		req.Body = &tee{ReadCloser: body, x: x, length: req.ContentLength,
			data: &x.flow.RequestBody, size: &x.flow.RequestSize, complete: &x.flow.RequestComplete}
	}
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		if x.ctx.Err() != nil {
			x.interrupted(err)
		} else {
			x.finish(StateFailed, "", err)
		}
		return nil, err
	}
	x.answered(resp)
	length := resp.ContentLength
	if req.Method == http.MethodHead {
		length = -1 // Content-Length của HEAD không nói về body
	}
	resp.Body = &tee{ReadCloser: resp.Body, x: x, length: length, last: true,
		data: &x.flow.ResponseBody, size: &x.flow.ResponseSize, complete: &x.flow.ResponseComplete}
	return resp, nil
}

// exchange là một flow đang chạy. Transport có thể còn đọc body của request sau khi
// response đã về, nên mọi truy cập phải giữ mu.
type exchange struct {
	c   *core
	ctx context.Context

	mu     sync.Mutex
	flow   Flow
	held   int64 // số byte đã đặt chỗ trong c.memory
	tooBig bool  // không đủ RAM, flow sẽ bị bỏ
	ended  bool
	timer  *time.Timer
}

// hold đặt chỗ thêm n byte. Không đủ chỗ thì bỏ nguyên flow. Phải giữ mu, trừ lúc tạo.
func (x *exchange) hold(n int64) {
	if x.tooBig {
		return
	}
	if x.c.memory.reserve(n) {
		x.held += n
		return
	}
	x.tooBig = true
	x.c.memory.release(x.held)
	x.held = 0
	x.flow = Flow{}
}

// connected ghi nhận giao thức của kết nối tới server, để flow lỗi cũng có thông tin này.
func (x *exchange) connected(info httptrace.GotConnInfo) {
	proto := "HTTP/1.1"
	if c, ok := info.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok && c.ConnectionState().NegotiatedProtocol == "h2" {
		proto = "HTTP/2"
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.ended && !x.tooBig {
		x.flow.ServerProto = proto
	}
}

// protoName đổi tên giao thức của net/http sang cách viết thông thường.
func protoName(proto string) string {
	if proto == "HTTP/2.0" {
		return "HTTP/2"
	}
	return proto
}

func (x *exchange) answered(resp *http.Response) {
	h := resp.Header
	if x.c.redact != nil {
		h = x.c.redact.headers(h)
	} else {
		h = h.Clone()
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ended {
		return
	}
	x.flow.Status, x.flow.ResponseHeader, x.flow.ServerProto = resp.StatusCode, h, protoName(resp.Proto)
	x.hold(headerSize(h))
}

// add ghi nhận b vừa đi qua, và giữ lại phần còn trong giới hạn.
func (x *exchange) add(data *[]byte, size *int64, b []byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ended {
		return // flow đã được giao đi, không được sửa nữa
	}
	*size += int64(len(b))
	if x.tooBig {
		return
	}
	if limit := x.c.maxBody; limit >= 0 {
		b = b[:min(int64(len(b)), limit-int64(len(*data)))]
	}
	if len(b) == 0 {
		return
	}
	if need := len(*data) + len(b); need > cap(*data) {
		// Tự tăng chỗ chứa để số byte đặt chỗ đúng bằng số byte cấp phát.
		grown := max(need, 2*cap(*data), 512)
		if limit := x.c.maxBody; limit >= 0 {
			grown = min(grown, int(limit))
		}
		x.hold(int64(grown - cap(*data)))
		if x.tooBig {
			return
		}
		*data = append(make([]byte, 0, grown), *data...)
	}
	*data = append(*data, b...)
}

// interrupted kết thúc flow bị ngắt. err là nil nếu client thôi nhận response.
func (x *exchange) interrupted(err error) {
	by := "server"
	switch {
	case x.c.interrupting.Load():
		by = "proxy"
	case err == nil || x.ctx.Err() != nil:
		by = "client"
	}
	x.finish(StateInterrupted, by, err)
}

func (x *exchange) finish(state, by string, err error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ended {
		return
	}
	x.ended = true
	if x.timer != nil {
		x.timer.Stop()
	}
	// Chỉ rời active sau khi đã giao flow, để interruptAll không bỏ sót flow đang giao dở.
	defer func() {
		x.c.mu.Lock()
		delete(x.c.active, x)
		x.c.mu.Unlock()
	}()
	if x.tooBig {
		x.c.dropped()
		return
	}
	x.flow.State, x.flow.InterruptedBy, x.flow.Err, x.flow.End = state, by, err, time.Now()
	x.c.emit(x.flow, x.held)
}

// reportOpen giao trước phần đầu của một flow chạy lâu.
func (x *exchange) reportOpen() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ended || x.tooBig {
		return
	}
	f := x.flow
	f.End, f.RequestBody, f.ResponseBody = time.Now(), nil, nil
	x.c.emit(f, 0)
}

// tee ghi nhận những gì đọc được. Với last, flow kết thúc khi body được đóng.
type tee struct {
	io.ReadCloser
	x        *exchange
	data     *[]byte
	size     *int64
	complete *bool
	length   int64 // Content-Length, âm nếu không biết
	last     bool
}

func (t *tee) Read(b []byte) (int, error) {
	n, err := t.ReadCloser.Read(b)
	if n > 0 {
		t.x.add(t.data, t.size, b[:n])
	}
	t.x.mu.Lock()
	if !t.x.ended && (err == io.EOF || t.length >= 0 && *t.size >= t.length) {
		*t.complete = true
	}
	t.x.mu.Unlock()
	if err != nil && err != io.EOF && t.last {
		t.x.interrupted(err)
	}
	return n, err
}

func (t *tee) Close() error {
	err := t.ReadCloser.Close()
	if t.last {
		t.x.mu.Lock()
		complete := *t.complete
		t.x.mu.Unlock()
		if complete {
			t.x.finish(StateDone, "", nil)
		} else {
			t.x.interrupted(nil)
		}
	}
	return err
}

func headerSize(h http.Header) int64 {
	n := 0
	for name, values := range h {
		n += len(name) + 64
		for _, v := range values {
			n += len(v) + 16
		}
	}
	return int64(n)
}
