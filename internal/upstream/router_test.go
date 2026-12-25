package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
)

func newRouter(t *testing.T, cfg RouterConfig) *Router {
	t.Helper()
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func TestRouteFirstMatchWins(t *testing.T) {
	r := newRouter(t, RouterConfig{
		Proxies: []Proxy{
			{Name: "a", Scheme: "http", Addr: "127.0.0.1:1"},
			{Name: "b", Scheme: "socks5h", Addr: "127.0.0.1:2"},
		},
		Rules: []Rule{
			{Host: "api.example.com", Upstream: "a"},
			{Host: "*.example.com", Upstream: DirectName},
			{Host: "api.example.com", Upstream: "b"},
			{Host: "10.0.0.1", Upstream: "a"},
			{Host: "::1", Upstream: "a"},
			{Host: "MiXed.Test.", Upstream: "a"},
		},
		Default: "b",
	})
	for host, want := range map[string]string{
		"api.example.com":  "a",
		"API.Example.COM.": "a",
		"www.example.com":  DirectName,
		"a.b.example.com":  DirectName,
		"example.com":      "b",
		"badexample.com":   "b",
		"10.0.0.1":         "a",
		"::ffff:10.0.0.1":  "a",
		"::1":              "a",
		"0:0:0:0:0:0:0:1":  "a",
		"mixed.test":       "a",
		"other.test":       "b",
	} {
		if got := r.route(host); got != want {
			t.Errorf("route(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestNewRouterRejectsBadConfig(t *testing.T) {
	good := Proxy{Name: "a", Scheme: "http", Addr: "127.0.0.1:1"}
	for name, cfg := range map[string]RouterConfig{
		"unknown default":  {Proxies: []Proxy{good}, Default: "nope"},
		"empty default":    {Proxies: []Proxy{good}},
		"unknown upstream": {Proxies: []Proxy{good}, Rules: []Rule{{Host: "x", Upstream: "nope"}}, Default: "a"},
		"unknown scheme":   {Proxies: []Proxy{{Name: "a", Scheme: "ftp", Addr: "127.0.0.1:1"}}, Default: "a"},
	} {
		if r, err := NewRouter(cfg); err == nil {
			r.Close()
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNewRouterRejectsUpstreamPointingToSelf(t *testing.T) {
	self := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	for addr, loop := range map[string]bool{
		"127.0.0.1:8080":          true,
		"127.1.2.3:8080":          true,
		"[::1]:8080":              true,
		"[::ffff:127.0.0.1]:8080": true,
		"localhost:8080":          true,
		"LOCALHOST.:8080":         true,
		"127.0.0.1:1080":          false,
		"localhost:1080":          false,
		"proxy.example:8080":      false,
		"10.0.0.1:8080":           false,
	} {
		r, err := NewRouter(RouterConfig{
			Options: Options{Self: self},
			Proxies: []Proxy{{Name: "office", Scheme: "http", Addr: addr}},
			Default: DirectName, // từ chối kể cả khi không rule nào dùng tới
		})
		if err == nil {
			r.Close()
		}
		if loop && (!errors.Is(err, ErrLoop) || !strings.Contains(err.Error(), "upstreams.office.url")) {
			t.Errorf("%s: err = %v, want ErrLoop naming upstreams.office.url", addr, err)
		}
		if !loop && err != nil {
			t.Errorf("%s: err = %v, want nil", addr, err)
		}
	}
}

func TestSecretIsNeverPrinted(t *testing.T) {
	p := Proxy{Name: "a", Password: "hunter2"}
	js, _ := json.Marshal(p)
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "proxy", p, "pw", p.Password)
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "proxy", p, "pw", p.Password)
	for how, out := range map[string]string{
		"%v":   fmt.Sprintf("%v", p),
		"%+v":  fmt.Sprintf("%+v", &p),
		"%#v":  fmt.Sprintf("%#v", p),
		"%s":   fmt.Sprintf("%s", p.Password),
		"%q":   fmt.Sprintf("%q", p.Password),
		"%x":   fmt.Sprintf("%x %X", p.Password, p.Password),
		"json": string(js),
		"slog": log.String(),
	} {
		for _, s := range []string{"hunter2", "68756e74657232", "68756E74657232"} {
			if strings.Contains(out, s) {
				t.Errorf("%s prints the password: %s", how, out)
			}
		}
	}
}
