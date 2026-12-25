// Package capture ghi lại các flow HTTP đi qua proxy.
package capture

import (
	"bytes"
	"io"
	"net/http"
	"sync"
	"time"
)

// Flow là một request và response của nó, như đã gửi tới và nhận từ server.
type Flow struct {
	Method         string
	URL            string
	Host           string
	RequestHeader  http.Header
	RequestBody    []byte
	Status         int // 0 nếu không có response
	ResponseHeader http.Header
	ResponseBody   []byte
	Start, End     time.Time
	Err            error // lỗi khi gửi request hoặc đọc response
}

// Memory giữ flow trong bộ nhớ, không giới hạn, nên chỉ dùng trong test.
type Memory struct {
	mu   sync.Mutex
	done []*exchange
}

// Wrap trả về RoundTripper ghi lại mọi request đi qua next.
func (m *Memory) Wrap(next http.RoundTripper) http.RoundTripper { return &recorder{m, next} }

// Flows trả về bản sao các flow đã kết thúc.
func (m *Memory) Flows() []Flow {
	m.mu.Lock()
	defer m.mu.Unlock()
	flows := make([]Flow, len(m.done))
	for i, x := range m.done {
		flows[i] = x.snapshot()
	}
	return flows
}

type recorder struct {
	memory *Memory
	next   http.RoundTripper
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	x := &exchange{memory: r.memory, flow: Flow{
		Method: req.Method, URL: req.URL.String(), Host: req.Host,
		RequestHeader: req.Header.Clone(), Start: time.Now(),
	}}
	if req.Body != nil && req.Body != http.NoBody {
		body := req.Body
		req = req.WithContext(req.Context()) // bản sao: không được sửa request gốc
		req.Body = &tee{ReadCloser: body, x: x, to: &x.flow.RequestBody}
	}
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		x.finish(err)
		return nil, err
	}
	x.mu.Lock()
	x.flow.Status, x.flow.ResponseHeader = resp.StatusCode, resp.Header.Clone()
	x.mu.Unlock()
	resp.Body = &tee{ReadCloser: resp.Body, x: x, to: &x.flow.ResponseBody, last: true}
	return resp, nil
}

// exchange là một flow đang chạy. Transport có thể còn đọc body của request sau khi
// response đã về, nên mọi truy cập phải giữ mu.
type exchange struct {
	memory *Memory
	once   sync.Once
	mu     sync.Mutex
	flow   Flow
}

func (x *exchange) finish(err error) {
	x.once.Do(func() {
		x.mu.Lock()
		x.flow.End, x.flow.Err = time.Now(), err
		x.mu.Unlock()
		x.memory.mu.Lock()
		x.memory.done = append(x.memory.done, x)
		x.memory.mu.Unlock()
	})
}

func (x *exchange) snapshot() Flow {
	x.mu.Lock()
	defer x.mu.Unlock()
	f := x.flow
	f.RequestHeader, f.ResponseHeader = f.RequestHeader.Clone(), f.ResponseHeader.Clone()
	f.RequestBody, f.ResponseBody = bytes.Clone(f.RequestBody), bytes.Clone(f.ResponseBody)
	return f
}

// tee chép những gì đọc được vào flow. Với last, flow kết thúc khi body kết thúc.
type tee struct {
	io.ReadCloser
	x    *exchange
	to   *[]byte
	last bool
}

func (t *tee) Read(b []byte) (int, error) {
	n, err := t.ReadCloser.Read(b)
	t.x.mu.Lock()
	*t.to = append(*t.to, b[:n]...)
	t.x.mu.Unlock()
	if err != nil && err != io.EOF && t.last {
		t.x.finish(err)
	}
	return n, err
}

func (t *tee) Close() error {
	err := t.ReadCloser.Close()
	if t.last {
		t.x.finish(nil)
	}
	return err
}
