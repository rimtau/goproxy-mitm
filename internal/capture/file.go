package capture

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
)

var errTODO = errors.New("capture: not implemented")

// Config cấu hình việc ghi flow ra file. Giá trị 0 của các khoảng thời gian dùng mặc định.
type Config struct {
	Path     string
	MaxBody  int64 // số byte giữ lại của mỗi body; 0 là không giữ
	MaxFile  int64 // dung lượng tối đa của mỗi file
	MaxFiles int   // số file tối đa, tính cả file đang ghi
	// RedactHeaders và RedactQuery được cộng vào danh sách mặc định.
	RedactHeaders, RedactQuery []string
	Logger                     *slog.Logger

	OpenAfter    time.Duration // flow chưa xong sau khoảng này được ghi trước một dòng "open"
	RetryAfter   time.Duration // thời gian chờ trước khi thử ghi lại sau lỗi đĩa
	ReportEvery  time.Duration // khoảng cách tối thiểu giữa hai cảnh báo mất flow
	CloseTimeout time.Duration // thời gian Close chờ ghi nốt
	memoryLimit  int64
	disk         disk
}

// File ghi flow ra file.
type File struct{}

// Open mở hoặc tạo file flow. warnings là các dòng cần báo cho người dùng.
func Open(cfg Config) (f *File, warnings []string, err error) { return nil, nil, errTODO }

// Wrap trả về RoundTripper ghi lại mọi request đi qua next.
func (f *File) Wrap(next http.RoundTripper) http.RoundTripper { return next }

// Interrupt báo rằng các request còn lại sắp bị proxy cắt.
func (f *File) Interrupt() {}

// Close ghi nốt các flow còn lại.
func (f *File) Close() error { return nil }

// Interrupt không có tác dụng.
func (m *Memory) Interrupt() {}

// disk là các thao tác file mà việc ghi flow cần. Test thay bằng đĩa giả.
type disk interface {
	Open(path string) (diskFile, error) // file có sẵn
	Create(path string) (diskFile, error)
	Rename(from, to string) error
	Remove(path string) error
	Exists(path string) (bool, error)
}

type diskFile interface {
	WriteAt(b []byte, off int64) (int, error)
	ReadAt(b []byte, off int64) (int, error)
	Truncate(size int64) error
	Size() (int64, error)
	Close() error
}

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
	Host          string    `json:"host"`
	URL           string    `json:"url"`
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

func redactHeaders(h http.Header, names map[string]bool, query map[string]bool) http.Header { return h }

func redactURL(s string, query map[string]bool) string { return s }

// nameSet cộng extra vào defaults, viết thường.
func nameSet(defaults, extra []string) map[string]bool { return nil }

var defaultHeaders, defaultQuery []string

func (f *File) memoryUsed() int64 { return 0 }
