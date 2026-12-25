package capture

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMemoryRecordsBothDirections(t *testing.T) {
	var m Memory
	rt := m.Wrap(rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return &http.Response{StatusCode: 201, Header: http.Header{"X-Out": {"o"}}, Body: io.NopCloser(strings.NewReader("re:" + string(b)))}, nil
	}))
	req, _ := http.NewRequest("POST", "https://a.example/p?q=1", strings.NewReader("ping"))
	req.Header.Set("X-In", "i")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(m.Flows()); n != 0 {
		t.Errorf("%d flows before the response body was read", n)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "re:ping" {
		t.Errorf("body = %q", b)
	}
	resp.Body.Close()
	resp.Body.Close()
	flows := m.Flows()
	if len(flows) != 1 {
		t.Fatalf("%d flows, want 1", len(flows))
	}
	f := flows[0]
	if f.Method != "POST" || f.URL != "https://a.example/p?q=1" || f.Host != "a.example" || f.Status != 201 || f.Err != nil ||
		string(f.RequestBody) != "ping" || string(f.ResponseBody) != "re:ping" ||
		f.RequestHeader.Get("X-In") != "i" || f.ResponseHeader.Get("X-Out") != "o" || f.Start.IsZero() || f.End.Before(f.Start) {
		t.Errorf("flow = %+v", f)
	}
}

func TestMemoryRecordsFailure(t *testing.T) {
	var m Memory
	boom := errors.New("boom")
	rt := m.Wrap(rtFunc(func(*http.Request) (*http.Response, error) { return nil, boom }))
	req, _ := http.NewRequest("GET", "https://a.example/", nil)
	if _, err := rt.RoundTrip(req); err != boom {
		t.Errorf("err = %v", err)
	}
	if f := m.Flows(); len(f) != 1 || f[0].Err != boom || f[0].Status != 0 {
		t.Errorf("flows = %+v", f)
	}
}
