package proxy_test

import (
	"bufio"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// trailerPaths là các đường một request có trailer đi qua. start trả về hàm gửi một request
// trên cùng kết nối của client, và hàm lấy nguyên văn mọi byte mà phía sau proxy nhận được.
var trailerPaths = map[string]func(t *testing.T) (send func(method, rest string), received func() string){
	"http": func(t *testing.T) (func(string, string), func() string) {
		tg := newTarget(t)
		return sendPlain(t, startDecrypt(t, decryptOptions{}), tg), tg.raw.String
	},
	// Upstream HTTP nhận thẳng request, nên target đóng luôn vai upstream.
	"http qua upstream": func(t *testing.T) (func(string, string), func() string) {
		tg := newTarget(t)
		up := upstream.Proxy{Name: "office", Scheme: "http", Addr: tg.addr}
		return sendPlain(t, startDecrypt(t, decryptOptions{proxies: []upstream.Proxy{up}}), tg), tg.raw.String
	},
	"decrypted": func(t *testing.T) (func(string, string), func() string) {
		real := newPKI(t)
		o := newOrigin(t, "", goodCert(t, real, targetName), func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
		})
		c := startDecrypt(t, decryptOptions{real: real}).open(t, o.named(), targetName)
		return func(method, rest string) {
			t.Helper()
			if resp, body := c.do(t, method+" / HTTP/1.1\r\nHost: x\r\n"+rest); resp.StatusCode != 200 {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
		}, o.plain.String
	},
}

func sendPlain(t *testing.T, e *decryptEnv, tg *target) func(method, rest string) {
	c := e.dial(t)
	br := bufio.NewReader(c)
	return func(method, rest string) {
		t.Helper()
		if resp, body := do(t, c, br, method+" http://"+tg.named()+"/ HTTP/1.1\r\nHost: x\r\n"+rest); resp.StatusCode != 200 {
			t.Fatalf("got %d %q", resp.StatusCode, body)
		}
	}
}

func TestRequestTrailers(t *testing.T) {
	const secret = "Proxy-Authorization: " + clientAuth + "\r\n"
	for name, tc := range map[string]struct {
		method   string // rỗng là POST
		header   string
		empty    bool // body rỗng
		trailer  string
		want     http.Header
		announce []string // tên trong header Trailer mà server nhận được
	}{
		"có khai báo": {
			header: "Trailer: X-Sum, X-Two\r\n", trailer: "X-Sum: abc\r\nX-Two: 1\r\nX-Two: 2\r\n",
			want: http.Header{"X-Sum": {"abc"}, "X-Two": {"1", "2"}}, announce: []string{"X-Sum", "X-Two"},
		},
		"không khai báo": {trailer: "X-Sum: abc\r\n", want: http.Header{"X-Sum": {"abc"}}},
		"khai báo thiếu": {
			header: "Trailer: X-Sum\r\n", trailer: "X-Sum: abc\r\nX-Two: 1\r\n",
			want: http.Header{"X-Sum": {"abc"}, "X-Two": {"1"}}, announce: []string{"X-Sum"},
		},
		"khai báo mà không gửi": {header: "Trailer: X-Sum\r\n", want: http.Header{}, announce: []string{"X-Sum"}},
		"body rỗng": {
			empty: true, header: "Trailer: X-Sum\r\n", trailer: "X-Sum: abc\r\n",
			want: http.Header{"X-Sum": {"abc"}}, announce: []string{"X-Sum"},
		},
		"GET body rỗng": {
			method: "GET", empty: true, header: "Trailer: X-Sum\r\n", trailer: "X-Sum: abc\r\n",
			want: http.Header{"X-Sum": {"abc"}}, announce: []string{"X-Sum"},
		},
		"Proxy-Authorization có khai báo": {
			header: "Trailer: X-Sum, Proxy-Authorization\r\n", trailer: secret + "X-Sum: abc\r\n",
			want: http.Header{"X-Sum": {"abc"}}, announce: []string{"X-Sum"},
		},
		"Proxy-Authorization không khai báo": {
			header: "Trailer: X-Sum\r\n", trailer: "X-Sum: abc\r\n" + secret,
			want: http.Header{"X-Sum": {"abc"}}, announce: []string{"X-Sum"},
		},
		"chỉ có Proxy-Authorization, không khai báo": {trailer: secret, want: http.Header{}},
		"proxy-authorization viết khác kiểu chữ": {
			header: "Trailer: x-sum, proxy-AUTHORIZATION\r\n", trailer: "x-sum: abc\r\npROXY-authorization: " + clientAuth + "\r\n" + secret,
			want: http.Header{"X-Sum": {"abc"}}, announce: []string{"X-Sum"},
		},
		// Các header này điều khiển từng chặng hoặc độ dài body, nên không được đi tiếp.
		"hop-by-hop": {
			header: "Connection: X-Hop\r\nTrailer: X-Sum, X-Hop, Keep-Alive\r\n",
			trailer: "X-Sum: abc\r\nX-Hop: 1\r\nKeep-Alive: 1\r\nConnection: close\r\nTe: x\r\nUpgrade: x\r\nProxy-Connection: x\r\n" +
				"Proxy-Authenticate: x\r\nTrailer: X\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n",
			want: http.Header{"X-Sum": {"abc"}}, announce: []string{"X-Sum"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			for path, start := range trailerPaths {
				t.Run(path, func(t *testing.T) {
					send, received := start(t)
					method, body := "POST", "hi"
					if tc.method != "" {
						method = tc.method
					}
					chunk := "2\r\nhi\r\n"
					if tc.empty {
						body, chunk = "", ""
					}
					// Request thứ hai đi trên cùng kết nối: trailer không được làm lệch request sau.
					for range 2 {
						send(method, tc.header+"Transfer-Encoding: chunked\r\n\r\n"+chunk+"0\r\n"+tc.trailer+"\r\n")
					}
					raw := received()
					if low := strings.ToLower(raw); strings.Contains(low, "proxy-authorization") || strings.Contains(raw, clientAuth) {
						t.Errorf("server received Proxy-Authorization:\n%s", raw)
					}
					br := bufio.NewReader(strings.NewReader(raw))
					for i := range 2 {
						req, err := http.ReadRequest(br)
						if err != nil {
							t.Fatalf("request %d: %v in\n%s", i, err, raw)
						}
						if names := slices.Sorted(maps.Keys(req.Trailer)); !slices.Equal(names, tc.announce) {
							t.Errorf("request %d announces %q, want %q", i, names, tc.announce)
						}
						if b, err := io.ReadAll(req.Body); err != nil || string(b) != body {
							t.Errorf("request %d body = %q, %v", i, b, err)
						}
						got := http.Header{}
						for k, v := range req.Trailer {
							if v != nil {
								got[k] = v
							}
						}
						if !maps.EqualFunc(got, tc.want, slices.Equal) {
							t.Errorf("request %d trailer = %v, want %v", i, got, tc.want)
						}
					}
				})
			}
		})
	}
}

// Response bắt đầu về trước khi client gửi trailer: trailer vẫn phải tới server.
func TestTrailerAfterEarlyResponse(t *testing.T) {
	eachPath(t, func(t *testing.T, start func(http.HandlerFunc, proxy.Recorder) (net.Conn, string)) {
		c, base := start(func(w http.ResponseWriter, r *http.Request) {
			http.NewResponseController(w).EnableFullDuplex()
			io.WriteString(w, "start ")
			w.(http.Flusher).Flush()
			io.Copy(io.Discard, r.Body)
			io.WriteString(w, r.Trailer.Get("X-Sum"))
		}, nil)
		c.SetDeadline(time.Now().Add(wait))
		io.WriteString(c, "POST "+base+"/ HTTP/1.1\r\nHost: x\r\nTrailer: X-Sum\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("no early response: %v", err)
		}
		io.WriteString(c, "0\r\nX-Sum: abc\r\n\r\n")
		if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "start abc" {
			t.Errorf("got %q, %v", body, err)
		}
	})
}
