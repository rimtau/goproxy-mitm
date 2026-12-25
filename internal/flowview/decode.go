package flowview

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/rimtau/goproxy-mitm/internal/capture"
)

const (
	maxLayers = 4
	// maxLayerOutput giới hạn dữ liệu giữa hai lớp nén, để nhiều lớp lồng nhau không bung
	// ra vô hạn trong khi lớp cuối vẫn nhỏ.
	maxLayerOutput = 200 << 20
	zstdWindow     = 8 << 20 // mức các trình duyệt chấp nhận
)

var errLayerLimit = errors.New("too much data between compression layers")

// bodyOf trả về body như trong file flow.
func bodyOf(m *capture.Message) []byte {
	if m.Base64 != nil {
		return m.Base64
	}
	return []byte(m.Body)
}

// decompress trả về reader giải nén body theo Content-Encoding. Gọi close khi xong.
func decompress(m *capture.Message) (r io.Reader, close func(), err error) {
	var layers []string
	for _, v := range http.Header(m.Headers).Values("Content-Encoding") {
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" && name != "identity" {
				layers = append(layers, name)
			}
		}
	}
	if len(layers) > maxLayers {
		return nil, nil, fmt.Errorf("%d compression layers", len(layers))
	}
	var closers []func()
	close = func() {
		for _, c := range closers {
			c()
		}
	}
	r = bytes.NewReader(bodyOf(m))
	for i := len(layers) - 1; i >= 0; i-- { // lớp ghi sau cùng nằm ngoài cùng
		if i < len(layers)-1 {
			r = &limitReader{r, maxLayerOutput}
		}
		var stop func()
		if r, stop, err = decoder(layers[i], r); err != nil {
			close()
			return nil, nil, err
		}
		if stop != nil {
			closers = append(closers, stop)
		}
	}
	return r, close, nil
}

func decoder(name string, r io.Reader) (io.Reader, func(), error) {
	switch name {
	case "gzip", "x-gzip":
		z, err := gzip.NewReader(r)
		return z, nil, err
	case "deflate":
		// Tên này nghĩa là zlib, nhưng một số server gửi deflate trần.
		br := bufio.NewReader(r)
		if h, err := br.Peek(2); err == nil && h[0]&0x0f == 8 && (uint(h[0])<<8|uint(h[1]))%31 == 0 {
			z, err := zlib.NewReader(br)
			return z, nil, err
		}
		return flate.NewReader(br), nil, nil
	case "br":
		return brotli.NewReader(r), nil, nil
	case "zstd":
		z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(zstdWindow))
		if err != nil {
			return nil, nil, err
		}
		return z, z.Close, nil
	}
	return nil, nil, fmt.Errorf("unknown encoding %q", name)
}

// limitReader báo lỗi, thay vì EOF, khi vượt giới hạn.
type limitReader struct {
	r    io.Reader
	left int64
}

func (l *limitReader) Read(b []byte) (int, error) {
	if l.left <= 0 {
		return 0, errLayerLimit
	}
	n, err := l.r.Read(b[:min(int64(len(b)), l.left)])
	l.left -= int64(n)
	return n, err
}

// copyBody chép tối đa limit byte đã giải nén vào w. problem mô tả phần bị thiếu, rỗng nếu
// body đầy đủ; err là lỗi ghi.
func copyBody(w io.Writer, m *capture.Message, limit int64) (n int64, problem string, err error) {
	r, done, err := decompress(m)
	if err != nil {
		return 0, "cannot decompress the body: " + clean(err.Error()), nil
	}
	defer done()
	out := &errWriter{w: w}
	n, err = io.Copy(out, io.LimitReader(r, limit))
	switch {
	case out.err != nil:
		return n, "", out.err
	case err != nil && n == 0 && !m.Truncated:
		return 0, "cannot decompress the body: " + clean(err.Error()), nil
	case err != nil:
		return n, "the body is incomplete: " + reason(m, err), nil
	}
	if n == limit {
		if extra, _ := io.ReadFull(r, make([]byte, 1)); extra > 0 {
			return n, fmt.Sprintf("the body was cut at %d MB after decompression", limit>>20), nil
		}
	}
	if m.Truncated || !m.Complete {
		return n, "the body is incomplete: " + reason(m, nil), nil
	}
	return n, "", nil
}

func reason(m *capture.Message, err error) string {
	switch {
	case m.Truncated:
		return fmt.Sprintf("only %s of %s was recorded", humanSize(m.Captured), humanSize(m.Size))
	case !m.Complete:
		return "the transfer was interrupted"
	}
	return clean(err.Error())
}

// errWriter phân biệt lỗi ghi với lỗi giải nén.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(b []byte) (int, error) {
	n, err := e.w.Write(b)
	if err != nil {
		e.err = err
	}
	return n, err
}
