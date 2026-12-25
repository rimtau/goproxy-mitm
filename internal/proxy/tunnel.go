package proxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

const tunnelBufferSize = 32 << 10

// connect xử lý CONNECT: nối tới server trước, thành công mới trả 200.
func (s *Server) connect(w *summaryWriter, r *http.Request) {
	addr := r.URL.Host
	host, port, err := net.SplitHostPort(addr)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || host == "" || n == 0 {
		s.badRequest(w, "client: CONNECT needs a host:port target")
		return
	}
	server, err := s.upstream.DialContext(r.Context(), "tcp", addr)
	if err != nil {
		s.upstreamError(w, r, err)
		return
	}
	client, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		server.Close()
		s.log.Error("client: cannot take over connection", "err", err)
		http.Error(w, "client: cannot take over connection", http.StatusInternalServerError)
		return
	}
	w.skip = true
	// Client có thể gửi dữ liệu ngay sau CONNECT mà không đợi 200.
	early, _ := buf.Reader.Peek(buf.Reader.Buffered())

	c, srv := newReadAhead(client, early), newReadAhead(server, nil)
	t := &tunnel{client: c, server: srv, halfClose: s.halfClose}
	handedOff := false
	defer func() {
		if !handedOff {
			t.close()
		}
	}()
	if !s.track(t) {
		return
	}
	defer s.untrack(t)

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		s.log.Debug("client: disconnected before tunnel", "host", addr, "err", err)
		return
	}
	if !s.awaitFirstByte(c, srv) {
		s.log.Debug("tunnel closed: no data from either side", "host", addr)
		return
	}
	if s.decrypt != nil && !s.decrypt.Passthrough.Match(host) && c.looksLikeTLS() && !srv.hasData() {
		var tunnelIt bool
		if early, tunnelIt, handedOff = s.intercept(c, srv, host, port); !tunnelIt {
			return
		}
	} else {
		early = nil // c trả lại các byte này
	}
	err = t.run(early)
	w.skip, w.status, w.bytes = false, http.StatusOK, t.moved.Load()
	if err != nil {
		s.log.Debug("tunnel closed", "host", addr, "err", err)
	}
}

// awaitFirstByte đợi client hoặc server gửi gì đó, hoặc đóng kết nối. Trả về false
// nếu cả hai im lặng quá lâu.
func (s *Server) awaitFirstByte(client, server *readAhead) bool {
	timer := time.NewTimer(s.idle)
	defer timer.Stop()
	select {
	case <-client.done:
	case <-server.done:
	case <-timer.C:
		return false
	}
	return true
}

// track ghi nhận tunnel để Shutdown đóng được. Trả về false nếu server đang tắt.
func (s *Server) track(t *tunnel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.tunnels[t] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(t *tunnel) {
	s.mu.Lock()
	delete(s.tunnels, t)
	s.mu.Unlock()
	s.wg.Done()
}

// tunnel chuyển byte hai chiều giữa client và server.
type tunnel struct {
	client, server net.Conn
	halfClose      time.Duration
	halfClosed     atomic.Bool
	moved          atomic.Int64 // tổng số byte đã chuyển, cả hai chiều
}

func (t *tunnel) close() {
	t.client.Close()
	t.server.Close()
}

// run chuyển dữ liệu tới khi cả hai chiều kết thúc, có lỗi, hoặc hết thời gian
// im lặng sau half-close. Cả hai kết nối đã đóng khi run trả về.
func (t *tunnel) run(early []byte) error {
	errc := make(chan error, 1)
	go func() { errc <- t.pipe(t.client, t.server, nil, "server", "client") }()
	err := t.pipe(t.server, t.client, early, "client", "server")
	return errors.Join(err, <-errc)
}

// pipe chép src sang dst. Gặp EOF thì chỉ đóng chiều ghi của dst;
// gặp lỗi khác thì đóng cả hai kết nối, nhờ đó chiều còn lại cũng dừng.
func (t *tunnel) pipe(dst, src net.Conn, early []byte, srcName, dstName string) error {
	if err := t.copy(dst, src, early, srcName, dstName); err != nil {
		t.close()
		return err
	}
	if t.halfClosed.Swap(true) {
		t.close() // chiều kia đã xong trước đó
		return nil
	}
	if err := closeWrite(dst); err != nil {
		t.close()
		return &stageError{dstName, err}
	}
	// Chiều còn lại có thể đang chờ trong Read hoặc Write, nên đặt hạn từ đây.
	t.extendDeadline()
	return nil
}

func (t *tunnel) copy(dst, src net.Conn, early []byte, srcName, dstName string) error {
	if len(early) > 0 {
		n, err := dst.Write(early)
		t.moved.Add(int64(n))
		if err != nil {
			return &stageError{dstName, err}
		}
	}
	buf := make([]byte, tunnelBufferSize)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			t.extendIfHalfClosed()
			written, err := dst.Write(buf[:n])
			t.moved.Add(int64(written))
			if err != nil {
				return &stageError{dstName, err}
			}
			t.extendIfHalfClosed()
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return &stageError{srcName, rerr}
		}
	}
}

func (t *tunnel) extendIfHalfClosed() {
	if t.halfClosed.Load() {
		t.extendDeadline()
	}
}

// extendDeadline tính lại thời gian im lặng. Sau half-close chỉ còn một chiều chạy,
// nên đặt chung hạn cho cả hai kết nối là đủ.
func (t *tunnel) extendDeadline() {
	deadline := time.Now().Add(t.halfClose)
	t.client.SetDeadline(deadline)
	t.server.SetDeadline(deadline)
}

func closeWrite(c net.Conn) error {
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("connection does not support half-close")
	}
	return cw.CloseWrite()
}

// stageError ghi rõ lỗi xảy ra ở phía client hay server.
type stageError struct {
	stage string
	err   error
}

func (e *stageError) Error() string { return e.stage + ": " + e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }
