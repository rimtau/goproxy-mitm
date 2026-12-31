package capture

import (
	"maps"
	"net/http"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const recordVersion = 1

// Record là một dòng trong file flow.
type Record struct {
	Version       int       `json:"v"`
	ID            string    `json:"id"`
	State         string    `json:"state"`
	InterruptedBy string    `json:"interrupted_by,omitempty"`
	Error         string    `json:"error,omitempty"`
	Start         time.Time `json:"start"`
	DurationMS    int64     `json:"duration_ms"`
	Method        string    `json:"method"`
	Host          string    `json:"host"` // host trong URL
	URL           string    `json:"url"`
	ClientProto   string    `json:"client_proto,omitempty"`
	ServerProto   string    `json:"server_proto,omitempty"`
	Request       Message   `json:"request"`
	Response      *Message  `json:"response,omitempty"`
}

// Message là một chiều của flow.
type Message struct {
	Status    int         `json:"status,omitempty"`
	Headers   http.Header `json:"headers"`
	Size      int64       `json:"size"`           // số byte đã đi qua
	Captured  int64       `json:"captured"`       // số byte có trong bản ghi
	Truncated bool        `json:"truncated"`      // bản ghi ngắn hơn Size
	Complete  bool        `json:"complete"`       // body đã đi hết
	Body      string      `json:"body,omitempty"` // văn bản UTF-8
	Base64    []byte      `json:"body_base64,omitempty"`
}

func newRecord(f *Flow) Record {
	r := Record{
		Version: recordVersion, ID: f.ID, State: f.State, InterruptedBy: f.InterruptedBy,
		Start: f.Start.UTC(), DurationMS: f.End.Sub(f.Start).Milliseconds(),
		Method: f.Method, Host: f.Target, URL: f.URL, ClientProto: f.ClientProto, ServerProto: f.ServerProto,
		Request: newMessage(f.RequestHeader, f.RequestBody, f.RequestSize, f.RequestComplete),
	}
	// net/http tách Host khỏi các header khác.
	h := http.Header{"Host": {f.Host}}
	maps.Copy(h, f.RequestHeader)
	r.Request.Headers = h
	if f.Status != 0 {
		m := newMessage(f.ResponseHeader, f.ResponseBody, f.ResponseSize, f.ResponseComplete)
		m.Status = f.Status
		r.Response = &m
	}
	if f.Err != nil && (f.State == StateFailed || f.InterruptedBy == "server") {
		r.Error = upstream.Describe(f.Err)
	}
	return r
}

func newMessage(h http.Header, body []byte, size int64, complete bool) Message {
	m := Message{Headers: h, Size: size, Complete: complete, Truncated: int64(len(body)) < size}
	if m.Truncated {
		// Giới hạn có thể rơi vào giữa một ký tự; bỏ phần dở để văn bản vẫn là văn bản.
		if whole := trimPartialRune(body); isText(whole) {
			body = whole
		}
	}
	m.Captured = int64(len(body))
	if isText(body) {
		m.Body = string(body)
	} else {
		m.Base64 = body
	}
	return m
}

// trimPartialRune bỏ ký tự UTF-8 bị cắt dở ở cuối b, tối đa 3 byte.
func trimPartialRune(b []byte) []byte {
	for i := 1; i <= min(3, len(b)); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}

// isText cho biết b là UTF-8 và không có ký tự điều khiển nào ngoài tab và xuống dòng.
func isText(b []byte) bool {
	for i := 0; i < len(b); {
		c, n := utf8.DecodeRune(b[i:])
		if c == utf8.RuneError && n == 1 || unicode.IsControl(c) && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
		i += n
	}
	return true
}
