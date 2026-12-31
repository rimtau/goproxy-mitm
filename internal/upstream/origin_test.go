package upstream

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
	"weak"
)

// Origin đóng khi stream còn chạy thì phải được giải phóng ngay khi stream kết thúc. Nếu còn
// một timer trỏ tới nó, mọi flow của client đó nằm lại trong bộ nhớ tới lúc timer chạy.
func TestClosedOriginIsReleased(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	released := func() weak.Pointer[Origin] {
		o := NewOrigin(OriginConfig{ServerName: "example.com", RootCAs: roots,
			Dial: func(ctx context.Context) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}})
		req, err := http.NewRequestWithContext(t.Context(), "GET", "https://example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := o.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 2 {
			t.Fatalf("protocol %s, want HTTP/2", resp.Proto)
		}
		o.Close()
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return weak.Make(o)
	}()

	// net/http giữ kết nối mới hỏng tối đa 5 giây, còn timer của kết nối rảnh là 90 giây.
	for deadline := time.Now().Add(15 * time.Second); released.Value() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the closed Origin is still in memory after 15 seconds")
		}
		runtime.GC()
	}
}
