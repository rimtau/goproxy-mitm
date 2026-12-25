package flowview

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// clean đổi mọi ký tự không in được trong s, kể cả xuống dòng, thành dạng nhìn thấy
// được. Dữ liệu từ client và server có thể chứa lệnh điều khiển terminal hoặc ký tự đảo
// chiều chữ để đánh lừa người xem.
func clean(s string) string {
	ok := true
	for _, c := range s {
		if c == utf8.RuneError || !strconv.IsPrint(c) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		writeRune(&b, c, s[i:i+n])
		i += n
	}
	return b.String()
}

func writeRune(w io.Writer, c rune, raw string) {
	switch {
	case c == utf8.RuneError && len(raw) == 1:
		fmt.Fprintf(w, `\x%02x`, raw[0])
	case strconv.IsPrint(c):
		io.WriteString(w, raw)
	default:
		io.WriteString(w, strings.Trim(strconv.QuoteRune(c), "'"))
	}
}

// writeText in body dạng văn bản: giữ xuống dòng và tab, đổi các ký tự điều khiển khác.
func writeText(w io.Writer, body []byte) error {
	out := bufio.NewWriter(w)
	for i := 0; i < len(body); {
		c, n := utf8.DecodeRune(body[i:])
		switch {
		case c == '\n' || c == '\t':
			out.WriteByte(body[i])
		case c == '\r' && i+1 < len(body) && body[i+1] == '\n':
		default:
			writeRune(out, c, string(body[i:i+n]))
		}
		i += n
	}
	if len(body) > 0 && body[len(body)-1] != '\n' {
		out.WriteByte('\n')
	}
	return out.Flush()
}

// isText cho biết nên in b ra terminal hay chỉ mô tả nó. Ký tự điều khiển lẻ tẻ vẫn được
// coi là văn bản và được đổi khi in; byte 0 và UTF-8 sai là dấu hiệu của dữ liệu nhị phân.
func isText(b []byte, cut bool) bool {
	for i := 0; i < len(b); {
		c, n := utf8.DecodeRune(b[i:])
		if c == 0 {
			return false
		}
		if c == utf8.RuneError && n == 1 {
			return cut && len(b)-i < utf8.UTFMax && !utf8.FullRune(b[i:])
		}
		i += n
	}
	return true
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n) / unit
	for _, name := range []string{"KB", "MB", "GB"} {
		if v < unit {
			return fmt.Sprintf("%.1f %s", v, name)
		}
		v /= unit
	}
	return fmt.Sprintf("%.1f TB", v)
}
