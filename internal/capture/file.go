package capture

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultOpenAfter    = 10 * time.Second
	defaultRetryAfter   = 30 * time.Second
	defaultReportEvery  = 30 * time.Second
	defaultCloseTimeout = 5 * time.Second
	defaultMemoryLimit  = 64 << 20
	defaultQueueLength  = 4096
)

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
	queueLength  int
	disk         disk
}

// File ghi flow ra file. Việc ghi chạy trong một goroutine riêng, nên đĩa chậm hay lỗi
// không ảnh hưởng tới request.
type File struct {
	core   core
	cfg    Config
	losses *losses
	files  *rotator
	lock   io.Closer // nil khi dùng đĩa giả
	queue  chan item
	done   chan struct{} // đóng khi goroutine ghi dừng

	mu        sync.Mutex
	closed    bool
	abandoned bool // Close đã thôi chờ
	pending   int  // số flow trong hàng đợi, không tính dòng "open"
}

type item struct {
	flow Flow
	held int64
}

// Open mở hoặc tạo file flow. warnings là các dòng cần báo cho người dùng.
func Open(cfg Config) (f *File, warnings []string, err error) {
	setDefault(&cfg.OpenAfter, defaultOpenAfter)
	setDefault(&cfg.RetryAfter, defaultRetryAfter)
	setDefault(&cfg.ReportEvery, defaultReportEvery)
	setDefault(&cfg.CloseTimeout, defaultCloseTimeout)
	setDefault(&cfg.memoryLimit, defaultMemoryLimit)
	setDefault(&cfg.queueLength, defaultQueueLength)
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	f = &File{cfg: cfg, queue: make(chan item, cfg.queueLength), done: make(chan struct{})}
	if cfg.disk == nil {
		cfg.disk = osDisk{}
		if f.lock, warnings, err = prepare(cfg.Path, cfg.MaxFiles); err != nil {
			return nil, nil, fmt.Errorf("capture.file: %w", err)
		}
	}
	f.files = &rotator{disk: cfg.disk, path: cfg.Path, maxSize: cfg.MaxFile, maxFiles: cfg.MaxFiles}
	if err := f.files.open(); err != nil {
		if f.lock != nil {
			f.lock.Close()
		}
		return nil, nil, fmt.Errorf("capture.file: %w", err)
	}
	f.losses = &losses{log: cfg.Logger, every: cfg.ReportEvery}

	var run [3]byte
	rand.Read(run[:])
	var count atomic.Int64
	f.core = core{
		maxBody: cfg.MaxBody, openAfter: cfg.OpenAfter,
		redact: newRedactor(cfg.RedactHeaders, cfg.RedactQuery),
		memory: &budget{limit: cfg.memoryLimit},
		emit:   f.enqueue, dropped: func() { f.losses.add(overloaded) },
		newID: func() string { return fmt.Sprintf("%s-%d", hex.EncodeToString(run[:]), count.Add(1)) },
	}
	go f.write()
	return f, warnings, nil
}

func setDefault[T comparable](v *T, def T) {
	var zero T
	if *v == zero {
		*v = def
	}
}

// Wrap trả về RoundTripper ghi lại mọi request đi qua next.
func (f *File) Wrap(next http.RoundTripper) http.RoundTripper { return &recorder{&f.core, next} }

// Interrupt báo rằng các request còn lại sắp bị proxy cắt.
func (f *File) Interrupt() { f.core.interrupting.Store(true) }

func (f *File) memoryUsed() int64 { return f.core.memory.used.Load() }

const overloaded = "too many flows are waiting to be written"

// enqueue giao flow cho goroutine ghi, không bao giờ chờ.
func (f *File) enqueue(flow Flow, held int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		select {
		case f.queue <- item{flow, held}:
			if flow.State != StateOpen {
				f.pending++
			}
			return
		default:
		}
	}
	f.core.memory.release(held)
	if flow.State != StateOpen {
		f.losses.add(overloaded)
	}
}

// write là goroutine ghi. Nó dừng khi queue đóng, hoặc sau lần ghi đang dở nếu Close đã
// thôi chờ.
func (f *File) write() {
	defer close(f.done)
	defer func() {
		f.files.close()
		if f.lock != nil {
			f.lock.Close()
		}
	}()
	var buf bytes.Buffer
	var retryAt time.Time // khác 0 khi lần ghi gần nhất bị lỗi
	reason := ""
	for it := range f.queue {
		final := it.flow.State != StateOpen
		lost := ""
		if !retryAt.IsZero() && time.Now().Before(retryAt) {
			lost = reason
		} else if err := encode(&buf, &it.flow); err != nil {
			lost = "cannot encode flow: " + err.Error()
		} else if int64(buf.Len()) > f.cfg.MaxFile {
			lost = "flow is larger than max_file_bytes"
		} else if err := f.files.write(buf.Bytes()); err != nil {
			reason = "cannot write: " + err.Error()
			lost, retryAt = reason, time.Now().Add(f.cfg.RetryAfter)
		} else if !retryAt.IsZero() {
			retryAt = time.Time{}
			f.cfg.Logger.Info("flows are being recorded again", "file", f.cfg.Path)
		}
		if buf.Cap() > 1<<20 {
			buf = bytes.Buffer{}
		}
		f.core.memory.release(it.held)
		if final && !f.settle(lost) {
			return
		}
	}
}

// settle ghi nhận kết quả của một flow. Trả về false nếu Close đã thôi chờ; khi đó flow
// này đã được tính là mất.
func (f *File) settle(lost string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.abandoned {
		return false
	}
	f.pending--
	if lost != "" {
		f.losses.add(lost)
	}
	return true
}

// Close kết thúc các flow còn lại, ghi nốt trong CloseTimeout, rồi báo tổng số flow đã mất.
func (f *File) Close() error {
	f.core.interruptAll()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	close(f.queue)
	f.mu.Unlock()

	var err error
	timer := time.NewTimer(f.cfg.CloseTimeout)
	defer timer.Stop()
	select {
	case <-f.done:
	case <-timer.C:
		f.mu.Lock()
		f.abandoned = true
		f.losses.addMany(f.pending)
		f.mu.Unlock()
		err = fmt.Errorf("capture: gave up writing to %s after %v", f.cfg.Path, f.cfg.CloseTimeout)
	}
	f.losses.close()
	return err
}

func encode(buf *bytes.Buffer, f *Flow) error {
	buf.Reset()
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	return enc.Encode(newRecord(f))
}

// losses đếm các flow không được ghi và cảnh báo gộp, để log không bị tràn.
type losses struct {
	log   *slog.Logger
	every time.Duration

	mu      sync.Mutex
	total   int
	waiting map[string]int // chưa báo, theo lý do
	timer   *time.Timer    // khác nil khi vừa báo xong
	closed  bool
}

func (l *losses) add(reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total++
	if l.closed {
		return
	}
	if l.waiting == nil {
		l.waiting = make(map[string]int)
	}
	l.waiting[reason]++
	if l.timer == nil {
		l.report()
	}
}

// addMany cộng n flow vào tổng mà không cảnh báo riêng.
func (l *losses) addMany(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total += n
}

// report in các flow chưa báo rồi hẹn lần báo sau. Phải giữ mu.
func (l *losses) report() {
	l.timer = nil
	if len(l.waiting) == 0 || l.closed {
		return
	}
	for reason, n := range l.waiting {
		l.log.Warn("flows were not recorded; traffic is not affected", "count", n, "reason", reason)
	}
	clear(l.waiting)
	l.timer = time.AfterFunc(l.every, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.report()
	})
}

func (l *losses) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.timer != nil {
		l.timer.Stop()
	}
	if l.total > 0 {
		l.log.Warn("total flows not recorded in this run", "count", l.total)
	}
}
