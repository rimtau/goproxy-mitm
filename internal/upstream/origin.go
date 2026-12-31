package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	settingsTimeout         = 10 * time.Second // chờ SETTINGS đầu tiên của server HTTP/2

	maxOriginHeader     = 1 << 20   // header của response
	originStreamWindow  = 1 << 20   // bộ đệm nhận của mỗi stream HTTP/2
	originConnWindow    = 100 << 20 // đủ cho mọi stream, nên một stream nghẽn không chặn stream khác
	maxFreshConnections = 3         // số kết nối mới bị hỏng ngay mà một request chấp nhận thử
	maxMoves            = 10        // số lần một request chưa gửi được chuyển sang kết nối khác
)

const (
	errNoStreams = codeError("server does not accept any HTTP/2 stream")

	protoHTTP1 = "http/1.1"
	protoHTTP2 = "h2"
)

// OriginConfig mô tả server đích của một kết nối HTTPS đã giải mã.
type OriginConfig struct {
	// Dial mở kết nối TCP hoặc tunnel tới server.
	Dial func(ctx context.Context) (net.Conn, error)
	// ServerName là tên để gửi SNI và kiểm tra chứng chỉ.
	ServerName string
	// RootCAs dùng để kiểm tra chứng chỉ. nil là CA của hệ thống.
	RootCAs *x509.CertPool
	// Insecure tắt kiểm tra chứng chỉ. Chỉ đặt cho host trong insecure_hosts.
	Insecure bool
	// HTTP1Only không đề nghị HTTP/2 với server.
	HTTP1Only bool
	// NoReuse mở kết nối mới bằng Dial cho mỗi request.
	NoReuse          bool
	HandshakeTimeout time.Duration
}

// Origin gửi request HTTPS tới đúng một server và giữ pool kết nối riêng. Nó tự quản lý
// pool thay vì dùng http.Transport, vì Transport tự gửi lại request HTTP/2 mà server từ chối.
type Origin struct {
	transport *http.Transport // chỉ để mở từng kết nối; không giữ pool
	noReuse   bool
	ctx       context.Context // kết thúc khi Close
	cancel    context.CancelFunc

	mu      sync.Mutex
	conns   []*originConn
	dialing *originDial // lần mở kết nối mà nhiều request cùng chờ
	http1   bool        // server đã chọn HTTP/1.1, nên mỗi request cần kết nối riêng
	closed  bool
}

// originDial là một lần mở kết nối. Nó không gắn với request nào, và chỉ bị hủy khi không
// còn request nào chờ.
type originDial struct {
	done    chan struct{}
	conn    *originConn // hợp lệ sau khi done đóng, nếu err là nil
	err     error
	waiters int // giữ bởi Origin.mu
	cancel  context.CancelFunc
}

// NewOrigin tạo Origin. Gọi Close khi không dùng nữa.
func NewOrigin(cfg OriginConfig) *Origin {
	timeout := orDefault(cfg.HandshakeTimeout, defaultHandshakeTimeout)
	protos := []string{protoHTTP2, protoHTTP1}
	if cfg.HTTP1Only {
		protos = protos[1:]
	}
	t := newTransport(Options{}, nil)
	t.DialContext = nil
	t.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := cfg.Dial(ctx)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName:         cfg.ServerName,
			RootCAs:            cfg.RootCAs,
			InsecureSkipVerify: cfg.Insecure,
			NextProtos:         protos,
		})
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, &TLSError{Host: cfg.ServerName, Err: err}
		}
		nc := newOriginNetConn(tc, conn)
		*ctx.Value(netConnKey{}).(**originNetConn) = nc
		return nc, nil
	}
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	t.Protocols.SetHTTP2(true)
	t.HTTP2 = &http.HTTP2Config{
		MaxReceiveBufferPerStream:     originStreamWindow,
		MaxReceiveBufferPerConnection: originConnWindow,
	}
	t.MaxResponseHeaderBytes = maxOriginHeader
	t.DisableKeepAlives = cfg.NoReuse
	// Origin tự đóng kết nối rảnh. Timer của net/http bị bật lại khi stream cuối kết thúc sau
	// khi kết nối đã đóng, và giữ mọi thứ của client đó trong bộ nhớ thêm 90 giây.
	t.IdleConnTimeout = 0
	o := &Origin{transport: t, noReuse: cfg.NoReuse}
	o.ctx, o.cancel = context.WithCancel(context.Background())
	return o
}

// RoundTrip gửi request. Mọi request đều tới cùng server, dù URL ghi host nào.
//
// Request có thể được chuyển sang kết nối khác khi chưa gửi byte nào. Đã bắt đầu gửi thì chỉ
// GET và HEAD không có body được gửi lại, tối đa một lần, và chỉ khi kết nối đã từng phục vụ
// request khác.
func (o *Origin) RoundTrip(req *http.Request) (*http.Response, error) {
	req = withoutProxyAuth(req)
	resent := false
	for fresh, moves := 0, 0; ; {
		c, err := o.acquire(req.Context())
		if err != nil {
			return nil, err
		}
		served := c.served.Load()
		resp, result, err := c.roundTrip(req)
		if err == nil {
			return resp, nil
		}
		if req.Context().Err() != nil || isTimeout(err) {
			return nil, err
		}
		switch result {
		case notSent:
			if !served {
				fresh++
			}
			if moves++; fresh < maxFreshConnections && moves < maxMoves {
				continue
			}
		case sentNoReply:
			if served && !resent && canResend(req) {
				resent = true
				continue
			}
			return nil, notReplayed(err)
		}
		return nil, err
	}
}

func isTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

// acquire trả về một kết nối đã giữ chỗ cho một request.
func (o *Origin) acquire(ctx context.Context) (*originConn, error) {
	for dead := 0; ; {
		o.mu.Lock()
		if o.closed {
			o.mu.Unlock()
			return nil, errStaleConn
		}
		if o.noReuse || o.http1 {
			c, _ := o.reserveLocked()
			o.mu.Unlock()
			if c != nil {
				return c, nil
			}
			return o.dialOwn(ctx)
		}
		c, unsettled := o.reserveLocked()
		if c != nil {
			o.mu.Unlock()
			return c, nil
		}
		if unsettled != nil {
			o.mu.Unlock()
			if err := unsettled.awaitSettings(ctx); err != nil {
				return nil, err
			}
			continue
		}
		d := o.dialing
		if d == nil {
			d = o.startDialLocked()
		}
		d.waiters++
		o.mu.Unlock()
		select {
		case <-d.done:
		case <-ctx.Done():
			o.leave(d)
			return nil, context.Cause(ctx)
		}
		if d.err != nil {
			return nil, d.err
		}
		if err := d.conn.unusable(); err != nil {
			if dead++; dead >= maxFreshConnections {
				d.conn.announce(ctx)
				return nil, err
			}
		}
	}
}

// reserveLocked giữ chỗ trên một kết nối có sẵn. unsettled là kết nối HTTP/2 mới mà server
// chưa cho biết nhận được bao nhiêu stream; request nên đợi nó thay vì mở thêm kết nối.
func (o *Origin) reserveLocked() (c, unsettled *originConn) {
	if o.noReuse {
		return nil, nil
	}
	for _, c := range o.conns {
		if c.http2 && c.used && !c.net.settled() {
			unsettled = c
			continue
		}
		if c.cc.Reserve() == nil {
			c.used = true
			c.idle.Stop()
			return c, nil
		}
	}
	return nil, unsettled
}

func (o *Origin) startDialLocked() *originDial {
	ctx, cancel := context.WithCancel(o.ctx)
	d := &originDial{done: make(chan struct{}), cancel: cancel}
	o.dialing = d
	go func() { // dừng khi mở xong, hết hạn, hoặc bị hủy bởi leave hay Close
		defer cancel()
		c, err := dialOriginConn(ctx, o.transport)
		o.mu.Lock()
		if err == nil && !o.addLocked(c) {
			err = errStaleConn
		}
		d.conn, d.err = c, err
		if o.dialing == d {
			o.dialing = nil
		}
		o.mu.Unlock()
		close(d.done)
	}()
	return d
}

// leave thôi chờ d. Người cuối cùng rời đi thì hủy việc mở kết nối.
func (o *Origin) leave(d *originDial) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d.waiters--; d.waiters > 0 {
		return
	}
	d.cancel()
	if o.dialing == d {
		o.dialing = nil // request tới sau không được chờ một lần mở đã bị hủy
	}
}

// dialOwn mở kết nối cho riêng một request và giữ chỗ luôn.
func (o *Origin) dialOwn(ctx context.Context) (*originConn, error) {
	c, err := dialOriginConn(ctx, o.transport)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.addLocked(c) || c.cc.Reserve() != nil {
		go c.cc.Close()
		c.announce(ctx)
		return nil, errStaleConn
	}
	c.used = true
	c.idle.Stop()
	return c, nil
}

// addLocked đưa c vào pool. Trả về false và đóng c nếu Origin đã đóng.
func (o *Origin) addLocked(c *originConn) bool {
	if o.closed {
		go c.cc.Close()
		return false
	}
	o.http1 = !c.http2
	o.conns = append(o.conns, c)
	c.idle = time.AfterFunc(idleConnTimeout, func() { o.closeIdle(c) })
	c.cc.SetStateHook(func(cc *http.ClientConn) {
		// Hàm này có thể chạy khi o.mu đang bị giữ, nên không được khóa o.mu ở đây.
		if cc.Err() != nil {
			c.idle.Stop()
			go o.remove(c)
		} else if cc.InFlight() == 0 {
			c.idle.Reset(idleConnTimeout)
			if c.gone.Load() {
				c.idle.Stop() // stream cuối kết thúc sau khi kết nối đã rời pool
			}
		}
	})
	return true
}

func (o *Origin) remove(c *originConn) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.conns = slices.DeleteFunc(o.conns, func(x *originConn) bool { return x == c })
}

func (o *Origin) closeIdle(c *originConn) {
	o.mu.Lock()
	idle := c.cc.InFlight() == 0
	if idle { // rời pool trước khi đóng, để không request nào kịp giữ chỗ trên nó
		o.conns = slices.DeleteFunc(o.conns, func(x *originConn) bool { return x == c })
	}
	o.mu.Unlock()
	if idle {
		c.cc.Close()
	}
}

// Close đóng mọi kết nối ngay, kể cả kết nối đang bận.
func (o *Origin) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.cancel()
	for _, c := range o.conns {
		c.gone.Store(true) // trước Stop, để state hook không bật lại timer
		c.idle.Stop()
		go c.cc.Close() // có thể chờ gửi alert TLS trong chốc lát
	}
	o.conns = nil
}

// TLSError là lỗi bắt tay TLS với server đích, gồm cả chứng chỉ sai. Lúc này chưa có
// byte HTTP nào được gửi, nên lỗi không thể chứa nội dung request.
type TLSError struct {
	Host string
	Err  error
}

func (e *TLSError) Error() string {
	return fmt.Sprintf("server: TLS with %s failed: %v", e.Host, e.Err)
}

func (e *TLSError) Unwrap() error { return e.Err }
