package proxy_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/rimtau/goproxy-mitm/internal/capture"
)

// altSvcReply có Alt-Svc ở cả response 103 lẫn response cuối, với tên viết hoa và thường.
const altSvcReply = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\nAlt-Svc: h3=\":443\"\r\n\r\n" +
	"HTTP/1.1 200 OK\r\nX-Kept: yes\r\nalt-svc: h3=\":443\"; ma=86400\r\nAlt-Svc: h3-29=\":443\"\r\nContent-Length: 5\r\n\r\nhello"

var altSvcValues = []string{`h3=":443"; ma=86400`, `h3-29=":443"`}

// exchange gửi một GET trên c và trả về mọi byte nhận được, kể cả response 1xx.
func exchange(t *testing.T, c net.Conn, url string) string {
	t.Helper()
	if _, err := io.WriteString(c, "GET "+url+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Client không được thấy Alt-Svc, nếu không nó chuyển sang HTTP/3 và đi vòng qua proxy.
// Host passthrough thì giữ nguyên.
func TestAltSvc(t *testing.T) {
	real := newPKI(t)
	secure := rawOrigin(t, goodCert(t, real, targetName), altSvcReply)
	_, plainPort, _ := net.SplitHostPort(tcpServer(t, func(c *net.TCPConn) {
		buf := make([]byte, 4096)
		if n, _ := c.Read(buf); n > 0 {
			io.WriteString(c, altSvcReply)
		}
	}))

	overHTTP := func(t *testing.T, e *decryptEnv) string {
		return exchange(t, e.dial(t), "http://"+targetName+":"+plainPort+"/")
	}
	overTLS := func(t *testing.T, e *decryptEnv) string {
		// Client tin cả hai CA, nên cùng một cách gửi dùng được khi giải mã và khi không.
		pool := e.pool.Clone()
		pool.AddCert(real.cert)
		c, err := e.tls(t, secure, &tls.Config{ServerName: targetName, RootCAs: pool})
		if err != nil {
			t.Fatal(err)
		}
		return exchange(t, c, "/")
	}
	for _, tc := range []struct {
		name        string
		send        func(*testing.T, *decryptEnv) string
		passthrough []string
	}{
		{"HTTP thường", overHTTP, nil},
		{"HTTPS đã giải mã", overTLS, nil},
		{"HTTP thường, passthrough", overHTTP, []string{targetName}},
		{"HTTPS, passthrough", overTLS, []string{targetName}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, path := newFlowFile(t, capture.Config{})
			e := startDecrypt(t, decryptOptions{real: real, passthrough: tc.passthrough, recorder: f})
			got := tc.send(t, e)
			for _, want := range []string{"103 Early Hints", "Link: </a.css>", "200 OK", "X-Kept: yes", "hello"} {
				if !strings.Contains(got, want) {
					t.Errorf("client did not receive %q:\n%s", want, got)
				}
			}
			f.Close()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			n := strings.Count(strings.ToLower(got), "alt-svc:")
			if tc.passthrough != nil {
				if n != 3 {
					t.Errorf("client received %d Alt-Svc lines, want all 3 untouched:\n%s", n, got)
				}
				if len(data) > 0 {
					t.Errorf("passthrough host was recorded:\n%s", data)
				}
				return
			}
			if n != 0 {
				t.Errorf("client received %d Alt-Svc lines, want none:\n%s", n, got)
			}
			var rec capture.Record
			if err := json.Unmarshal(bytes.TrimSpace(data), &rec); err != nil {
				t.Fatalf("%v in flow file:\n%s", err, data)
			}
			if rec.Response == nil || !slices.Equal(rec.Response.Headers["Alt-Svc"], altSvcValues) {
				t.Errorf("flow file lost the original Alt-Svc:\n%s", data)
			}
		})
	}
}
