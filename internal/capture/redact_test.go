package capture

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestRedactHeaders(t *testing.T) {
	names, query := nameSet(defaultHeaders, []string{"X-Api-Key"}), nameSet(defaultQuery, nil)
	in := http.Header{
		"Authorization":       {"Bearer abc.def", "bAsIc dXNlcjpw", "Bearerabc", "mytoken xyz", "Bearer", ""},
		"cOOKIE":              {"sid=1; theme=dark"},
		"Set-Cookie":          {"a=1", "b=22; Path=/"},
		"proxy-authorization": {"Basic Zm9v"},
		"x-api-KEY":           {"k3y"},
		"Accept":              {"text/html"},
		"Location":            {"https://a.example/cb?code=c0de&x=1#access_token=t0k"},
		"Referer":             {"https://u:p@a.example/?Token=t0k"},
		"content-location":    {"/x?key=k3y"},
	}
	before := in.Clone()
	want := http.Header{
		"Authorization":       {"Bearer [redacted, 7 bytes]", "bAsIc [redacted, 8 bytes]", "[redacted, 9 bytes]", "[redacted, 11 bytes]", "[redacted, 6 bytes]", "[redacted, 0 bytes]"},
		"cOOKIE":              {"[redacted, 17 bytes]"},
		"Set-Cookie":          {"[redacted, 3 bytes]", "[redacted, 12 bytes]"},
		"proxy-authorization": {"Basic [redacted, 4 bytes]"},
		"x-api-KEY":           {"[redacted, 3 bytes]"},
		"Accept":              {"text/html"},
		"Location":            {"https://a.example/cb?code=[redacted]&x=1#access_token=[redacted]"},
		"Referer":             {"https://[redacted]@a.example/?Token=[redacted]"},
		"content-location":    {"/x?key=[redacted]"},
	}
	got := redactHeaders(in, names, query)
	for name := range want {
		if !reflect.DeepEqual(got[name], want[name]) {
			t.Errorf("%s = %q, want %q", name, got[name], want[name])
		}
	}
	if !reflect.DeepEqual(in, before) {
		t.Errorf("the original headers changed: %q", in)
	}
}

func TestRedactURL(t *testing.T) {
	query := nameSet(defaultQuery, []string{"Session"})
	const r = "[redacted]"
	for in, want := range map[string]string{
		"https://a.example/p?a=1&b=%20x&c":            "https://a.example/p?a=1&b=%20x&c",
		"https://a.example/?token=S&a=1&TOKEN=S":      "https://a.example/?token=" + r + "&a=1&TOKEN=" + r,
		"https://a.example/?%74oken=S&acce%73s_token": "https://a.example/?%74oken=" + r + "&acce%73s_token",
		"https://a.example/?session=S&sessions=ok":    "https://a.example/?session=" + r + "&sessions=ok",
		"https://a.example/?token=S;tail=S&a=1":       "https://a.example/?token=" + r + "&a=1",
		"https://a.example/?a=1;token=S&b=2":          "https://a.example/?a=1;token=" + r + "&b=2",
		"https://a.example/?token=S?S=S":              "https://a.example/?token=" + r,
		"https://a.example/?+token=S":                 "https://a.example/?+token=" + r,
		"https://a.example/?%zz&%zztoken=1&token=S%":  "https://a.example/?%zz&%zztoken=1&token=" + r,
		"https://a.example/?token=":                   "https://a.example/?token=" + r,
		"https://a.example/cb#id_token=S&state=1":     "https://a.example/cb#id_token=" + r + "&state=1",
		"https://a.example/#/route?token=S":           "https://a.example/#/route?token=" + r,
		"http://user:S@a.example/":                    "http://" + r + "@a.example/",
		"http://S@a.example?x=1":                      "http://" + r + "@a.example?x=1",
		"//user:S@a.example/x@y":                      "//" + r + "@a.example/x@y",
		"http://a.example/user@home?q=a@b":            "http://a.example/user@home?q=a@b",
		"*":                                           "*",
		"":                                            "",
	} {
		if got := redactURL(in, query); got != want {
			t.Errorf("redactURL(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	for _, name := range strings.Fields("token access_token refresh_token id_token api_key apikey key password passwd secret client_secret signature sig code X-Amz-Signature X-Amz-Credential X-Amz-Security-Token X-Goog-Signature") {
		for _, n := range []string{name, strings.ToUpper(name), strings.ToLower(name)} {
			if got := redactURL("/?"+n+"=S", query); got != "/?"+n+"="+r {
				t.Errorf("%s is not redacted by default: %q", n, got)
			}
		}
	}
}
