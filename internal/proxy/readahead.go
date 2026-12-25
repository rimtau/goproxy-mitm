package proxy

import "net"

// readAhead đọc trước một lần từ kết nối, để biết bên nào gửi dữ liệu trước mà không
// làm mất byte nào. Lần đọc trước kết thúc khi có dữ liệu hoặc khi kết nối đóng.
type readAhead struct {
	net.Conn
	done chan struct{} // đóng khi lần đọc trước xong; data và err chỉ dùng sau đó
	data []byte
	err  error
}

// newReadAhead bắt đầu đọc trước. Nếu đã có sẵn data thì dùng nó thay vì đọc.
func newReadAhead(c net.Conn, data []byte) *readAhead {
	r := &readAhead{Conn: c, done: make(chan struct{}), data: data}
	if len(data) > 0 {
		close(r.done)
		return r
	}
	go func() {
		defer close(r.done)
		buf := make([]byte, 4<<10)
		n, err := c.Read(buf)
		r.data, r.err = buf[:n], err
	}()
	return r
}

func (r *readAhead) Read(b []byte) (int, error) {
	<-r.done
	if len(r.data) > 0 {
		n := copy(b, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if err := r.err; err != nil {
		r.err = nil // lần sau hỏi thẳng kết nối
		return 0, err
	}
	return r.Conn.Read(b)
}

func (r *readAhead) CloseWrite() error { return closeWrite(r.Conn) }

func (r *readAhead) finished() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

func (r *readAhead) hasData() bool { return r.finished() && len(r.data) > 0 }

// looksLikeTLS cho biết byte đầu tiên là của một TLS handshake record.
func (r *readAhead) looksLikeTLS() bool { return r.hasData() && r.data[0] == 0x16 }
