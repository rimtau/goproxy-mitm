// Package capture ghi lại các flow HTTP đi qua proxy.
package capture

import (
	"net/http"
	"time"
)

// Flow là một request và response của nó.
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
type Memory struct{}

// Wrap trả về RoundTripper ghi lại mọi request đi qua next.
func (m *Memory) Wrap(next http.RoundTripper) http.RoundTripper { return next }

// Flows trả về bản sao các flow đã kết thúc.
func (m *Memory) Flows() []Flow { return nil }
