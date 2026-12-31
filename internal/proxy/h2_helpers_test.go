package proxy_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// Các loại frame, cờ và mã lỗi HTTP/2 mà test dùng.
const (
	frameData, frameHeaders, frameReset, frameSettings = 0, 1, 3, 4
	framePing, frameGoAway, frameWindow, frameCont     = 6, 7, 8, 9

	flagEnd, flagAck, flagEndHeaders = 1, 1, 4

	codeNone, codeInternal, codeRefused, codeCancel, codeCalm = 0, 2, 7, 8, 11

	settingStreams, settingWindow = 3, 4
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

type frame struct {
	kind, flags byte
	stream      uint32
	payload     []byte
	fields      []hpack.HeaderField // với HEADERS, đã gộp CONTINUATION
}

func (f frame) get(name string) string {
	for _, h := range f.fields {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

func (f frame) end() bool {
	return f.flags&flagEnd != 0 && (f.kind == frameData || f.kind == frameHeaders)
}

// h2peer là một đầu HTTP/2 viết tay, để test điều khiển được từng frame.
type h2peer struct {
	net.Conn
	br  *bufio.Reader
	dec *hpack.Decoder

	wmu sync.Mutex
	buf bytes.Buffer
	enc *hpack.Encoder

	settings map[uint16]uint32 // đầu kia đã gửi
	streams  map[uint32]*h2reply
	acked    bool // đã nhận SETTINGS ACK
}

func newH2Peer(c net.Conn) *h2peer {
	p := &h2peer{Conn: c, br: bufio.NewReader(c), dec: hpack.NewDecoder(4096, nil),
		settings: map[uint16]uint32{}, streams: map[uint32]*h2reply{}}
	p.enc = hpack.NewEncoder(&p.buf)
	return p
}

func (p *h2peer) send(kind, flags byte, stream uint32, payload []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	return p.sendLocked(kind, flags, stream, payload)
}

func (p *h2peer) sendLocked(kind, flags byte, stream uint32, payload []byte) error {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(payload))<<8|uint32(kind))
	b = binary.BigEndian.AppendUint32(append(b, flags), stream)
	_, err := p.Conn.Write(append(b, payload...))
	return err
}

// headers gửi các cặp tên, giá trị trong một HEADERS, kèm CONTINUATION nếu dài.
func (p *h2peer) headers(stream uint32, end bool, kv ...string) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.buf.Reset()
	for i := 0; i < len(kv); i += 2 {
		p.enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	kind, flags := byte(frameHeaders), byte(0)
	if end {
		flags = flagEnd
	}
	for block := p.buf.Bytes(); ; {
		part := block[:min(len(block), 16<<10)]
		block = block[len(part):]
		if len(block) == 0 {
			flags |= flagEndHeaders
		}
		if err := p.sendLocked(kind, flags, stream, part); err != nil || len(block) == 0 {
			return err
		}
		kind, flags = frameCont, 0
	}
}

func (p *h2peer) data(stream uint32, end bool, s string) error {
	return p.send(frameData, map[bool]byte{true: flagEnd}[end], stream, []byte(s))
}

func (p *h2peer) reset(stream, code uint32) error {
	return p.send(frameReset, 0, stream, binary.BigEndian.AppendUint32(nil, code))
}

func (p *h2peer) goAway(last, code uint32) error {
	return p.send(frameGoAway, 0, 0, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, last), code))
}

func (p *h2peer) window(stream, n uint32) error {
	return p.send(frameWindow, 0, stream, binary.BigEndian.AppendUint32(nil, n))
}

func (p *h2peer) sendSettings(kv ...uint32) error {
	var b []byte
	for i := 0; i < len(kv); i += 2 {
		b = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(b, uint16(kv[i])), kv[i+1])
	}
	return p.send(frameSettings, 0, 0, b)
}

func (p *h2peer) raw() (frame, error) {
	var h [9]byte
	if _, err := io.ReadFull(p.br, h[:]); err != nil {
		return frame{}, err
	}
	f := frame{kind: h[3], flags: h[4], stream: binary.BigEndian.Uint32(h[5:]) &^ (1 << 31)}
	f.payload = make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
	_, err := io.ReadFull(p.br, f.payload)
	return f, err
}

// next đọc frame tiếp theo. SETTINGS và PING được trả lời ngay và không trả về.
func (p *h2peer) next() (frame, error) {
	for {
		f, err := p.raw()
		if err != nil {
			return f, err
		}
		switch f.kind {
		case frameSettings:
			if f.flags&flagAck == 0 {
				for b := f.payload; len(b) >= 6; b = b[6:] {
					p.settings[binary.BigEndian.Uint16(b)] = binary.BigEndian.Uint32(b[2:])
				}
				p.send(frameSettings, flagAck, 0, nil)
			} else {
				p.acked = true
			}
			continue
		case framePing:
			if f.flags&flagAck == 0 {
				p.send(framePing, flagAck, 0, f.payload)
			}
			continue
		case frameHeaders:
			block := f.payload
			if f.flags&0x20 != 0 { // PRIORITY
				block = block[5:]
			}
			for flags := f.flags; flags&flagEndHeaders == 0; {
				more, err := p.raw()
				if err != nil {
					return f, err
				}
				block, flags = append(block, more.payload...), more.flags
			}
			f.fields, err = p.dec.DecodeFull(block)
			return f, err
		}
		return f, nil
	}
}

// h2reply là những gì client viết tay nhận được trên một stream.
type h2reply struct {
	head, trailer frame
	headers       int // số HEADERS, gồm cả trailer
	body          strings.Builder
	done, reset   bool
	code          uint32
	onlyHeaders   bool // HEADERS đầu tiên cũng là frame cuối
}

func (r *h2reply) status() int {
	n, _ := strconv.Atoi(r.head.get(":status"))
	return n
}

func (r *h2reply) String() string {
	return fmt.Sprintf("status %d, body %q, reset %v (%d)", r.status(), r.body.String(), r.reset, r.code)
}

func (p *h2peer) stream(id uint32) *h2reply {
	if p.streams[id] == nil {
		p.streams[id] = &h2reply{}
	}
	return p.streams[id]
}

// until đọc frame cho tới khi ok trả về true. Dữ liệu nhận được luôn được trả lại window.
func (p *h2peer) until(ok func() bool) error {
	for !ok() {
		f, err := p.next()
		if err != nil {
			return err
		}
		r := p.stream(f.stream)
		switch f.kind {
		case frameHeaders:
			if r.headers++; r.headers == 1 {
				r.head, r.onlyHeaders = f, f.end()
			} else {
				r.trailer = f
			}
		case frameData:
			r.body.Write(f.payload)
			if len(f.payload) > 0 {
				p.window(0, uint32(len(f.payload)))
				p.window(f.stream, uint32(len(f.payload)))
			}
		case frameReset:
			r.reset, r.code = true, binary.BigEndian.Uint32(f.payload)
		case frameGoAway:
			if code := binary.BigEndian.Uint32(f.payload[4:]); code != codeNone {
				return fmt.Errorf("GOAWAY with code %d", code)
			}
		}
		r.done = r.done || f.end() || f.kind == frameReset
	}
	return nil
}

func (p *h2peer) wait(t *testing.T, id uint32) *h2reply {
	t.Helper()
	r := p.stream(id)
	if err := p.until(func() bool { return r.done }); err != nil {
		t.Fatalf("stream %d: %v (%s)", id, err, r)
	}
	return r
}

// request gửi một request trên stream id. authority rỗng thì dùng targetName.
func (p *h2peer) request(id uint32, end bool, method, path string, kv ...string) error {
	return p.headers(id, end, append([]string{":method", method, ":scheme", "https", ":authority", targetName, ":path", path}, kv...)...)
}

// h2raw mở kết nối đã giải mã tới addr và nói HTTP/2 bằng tay.
func (e *decryptEnv) h2raw(t *testing.T, addr, sni string) *h2peer {
	t.Helper()
	cfg := &tls.Config{ServerName: sni, RootCAs: e.pool, NextProtos: []string{"h2"}}
	if sni == "" {
		cfg.InsecureSkipVerify = true // Go đòi ServerName; ở đây client không gửi SNI
	}
	c, err := e.tls(t, addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("client negotiated %q, want h2", got)
	}
	p := newH2Peer(c)
	io.WriteString(c, preface)
	p.sendSettings()
	return p
}

// protocols là giao thức của một phía: "h1" hoặc "h2".
func protocols(name string) *http.Protocols {
	var p http.Protocols
	p.SetHTTP1(name == "h1")
	p.SetHTTP2(name == "h2")
	return &p
}

func alpn(name string) []string {
	if name == "h2" {
		return []string{"h2"}
	}
	return []string{"http/1.1"}
}

func wireName(name string) string { return map[string]string{"h1": "HTTP/1.1", "h2": "HTTP/2"}[name] }

// speaking trả về client chỉ nói giao thức proto với các host được giải mã.
func (e *decryptEnv) speaking(t *testing.T, proto string) (*http.Client, *http.Transport) {
	c, tr := e.client(t)
	tr.TLSClientConfig = &tls.Config{RootCAs: e.pool}
	tr.Protocols = protocols(proto)
	return c, tr
}

// protoOrigin là server HTTPS chỉ nói một giao thức.
type protoOrigin struct {
	*httpOrigin
	reqs   atomic.Int64
	protos syncList[string]
}

type httpOrigin struct {
	addr, port string
	conns      atomic.Int64
	read       atomic.Int64 // số byte TCP đã nhận
}

func (o *httpOrigin) named() string { return net.JoinHostPort(targetName, o.port) }
func (o *httpOrigin) url() string   { return "https://" + o.named() }

type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	return n, err
}

func newProtoOrigin(t *testing.T, cert tls.Certificate, proto string, limits *http.HTTP2Config, h http.HandlerFunc) *protoOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &protoOrigin{httpOrigin: &httpOrigin{addr: ln.Addr().String()}}
	_, o.port, _ = net.SplitHostPort(o.addr)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			o.reqs.Add(1)
			o.protos.add(r.Proto)
			h(w, r)
		}),
		Protocols: protocols(proto), HTTP2: limits,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	go srv.ServeTLS(connListener{ln, func(c net.Conn) net.Conn {
		o.conns.Add(1)
		return countConn{c, &o.read}
	}}, "", "")
	t.Cleanup(func() { srv.Close() })
	return o
}

// awaitAck đợi SETTINGS ACK. Đóng TCP khi còn dữ liệu chưa đọc thì đầu kia nhận RST, và
// Windows bỏ luôn response vừa tới mà chương trình chưa kịp đọc.
func (p *h2peer) awaitAck() {
	for !p.acked {
		f, err := p.raw()
		if err != nil {
			return
		}
		p.acked = f.kind == frameSettings && f.flags&flagAck != 0
	}
}

// h2Origin là server HTTP/2 viết tay. serve chạy cho từng kết nối, sau khi hai bên đã chào nhau.
func h2Origin(t *testing.T, cert tls.Certificate, settings []uint32, serve func(*h2peer)) *httpOrigin {
	t.Helper()
	o := &httpOrigin{}
	o.addr = tcpServer(t, func(raw *net.TCPConn) {
		o.conns.Add(1)
		c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		if c.Handshake() != nil || c.ConnectionState().NegotiatedProtocol != "h2" {
			return
		}
		p := newH2Peer(c)
		if _, err := io.ReadFull(p.br, make([]byte, len(preface))); err != nil {
			return
		}
		p.sendSettings(settings...)
		serve(p)
	})
	_, o.port, _ = net.SplitHostPort(o.addr)
	return o
}

// h2setup tạo CA, chứng chỉ của targetName và proxy đang giải mã.
func h2setup(t *testing.T, opt decryptOptions) (*decryptEnv, tls.Certificate) {
	t.Helper()
	opt.real = newPKI(t)
	return startDecrypt(t, opt), goodCert(t, opt.real, targetName)
}

func (e *decryptEnv) countLog(s string) int { return strings.Count(e.log.String(), s) }

func statusOf(resp *http.Response, err error) string {
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s %v", resp.StatusCode, b, err)
}

// eventually đợi ok, tối đa wait.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(wait); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func isTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

func odd(i int) uint32 { return uint32(2*i + 1) }

func containsAll(s string, parts ...string) bool {
	return !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(s, p) })
}
