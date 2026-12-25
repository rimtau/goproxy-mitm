package capture

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Các tên luôn bị che. Cấu hình chỉ thêm được, không bớt được.
var (
	defaultHeaders = []string{"Authorization", "Cookie", "Set-Cookie", "Proxy-Authorization"}
	defaultQuery   = []string{
		"access_token", "refresh_token", "id_token", "token", "api_key", "apikey", "key", "secret", "client_secret",
		"password", "passwd", "code", "sig", "signature",
		"X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token", "X-Goog-Signature",
	}
)

// urlHeaders là các header chứa URL, được che query như URL của request.
var urlHeaders = []string{"location", "referer", "content-location"}

const redacted = "[redacted]"

type redactor struct{ headerNames, queryNames map[string]bool }

func newRedactor(headers, query []string) *redactor {
	return &redactor{nameSet(defaultHeaders, headers), nameSet(defaultQuery, query)}
}

func (r *redactor) headers(h http.Header) http.Header {
	return redactHeaders(h, r.headerNames, r.queryNames)
}
func (r *redactor) url(s string) string { return redactURL(s, r.queryNames) }

// nameSet cộng extra vào defaults, viết thường.
func nameSet(defaults, extra []string) map[string]bool {
	set := make(map[string]bool)
	for _, s := range slices.Concat(defaults, extra) {
		set[strings.ToLower(s)] = true
	}
	return set
}

// redactHeaders trả về bản sao đã che của h.
func redactHeaders(h http.Header, names, query map[string]bool) http.Header {
	out := h.Clone()
	for name, values := range out {
		name = strings.ToLower(name)
		for i, v := range values {
			if names[name] {
				values[i] = maskValue(v)
			} else if slices.Contains(urlHeaders, name) {
				values[i] = redactURL(v, query)
			}
		}
	}
	return out
}

// maskValue chỉ giữ loại xác thực và độ dài. Từ đầu tiên khác Bearer và Basic có thể
// chính là bí mật, nên không được giữ.
func maskValue(v string) string {
	if scheme, rest, ok := strings.Cut(v, " "); ok && (strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "Basic")) {
		return fmt.Sprintf("%s [redacted, %d bytes]", scheme, len(rest))
	}
	return fmt.Sprintf("[redacted, %d bytes]", len(v))
}

// redactURL che user:pass và các tham số có tên trong query. Hàm làm việc trên chuỗi gốc
// để phần còn lại của URL giữ nguyên, kể cả khi URL sai cú pháp.
func redactURL(s string, query map[string]bool) string {
	end := strings.IndexAny(s, "?#")
	if end < 0 {
		end = len(s)
	}
	base, rest := s[:end], s[end:]
	if i := strings.Index(base, "//"); i >= 0 {
		authority, path := base[i+2:], ""
		if j := strings.IndexByte(authority, '/'); j >= 0 {
			authority, path = authority[:j], authority[j:]
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			base = base[:i+2] + redacted + authority[at:] + path
		}
	}
	var b strings.Builder
	b.WriteString(base)
	for rest != "" {
		// Mỗi vòng xử lý một tham số cùng dấu phân cách đứng trước nó.
		b.WriteByte(rest[0])
		rest = rest[1:]
		n := strings.IndexAny(rest, "&#")
		if n < 0 {
			n = len(rest)
		}
		b.WriteString(redactParam(rest[:n], query))
		rest = rest[n:]
	}
	return b.String()
}

// redactParam che từ giá trị đầu tiên cần che tới hết p. Dấu ";" và "?" có thể mở đầu
// một tham số khác, hoặc chỉ là một phần của giá trị, nên phần đứng sau cũng bị che.
func redactParam(p string, query map[string]bool) string {
	for start := 0; ; {
		name := p[start:]
		stop := strings.IndexAny(name, "=;?")
		if stop < 0 {
			return p
		}
		if name[stop] == '=' {
			if query[strings.ToLower(strings.TrimSpace(unescape(name[:stop])))] {
				return p[:start+stop+1] + redacted
			}
			next := strings.IndexAny(name[stop:], ";?")
			if next < 0 {
				return p
			}
			stop += next
		}
		start += stop + 1
	}
}

// unescape giải mã phần trăm và dấu cộng, giữ nguyên những chỗ viết sai.
func unescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, lo := unhex(s[i+1]), unhex(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		}
		if s[i] == '+' {
			b.WriteByte(' ')
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unhex(c byte) int { return strings.IndexByte("0123456789abcdef", c|0x20) }
