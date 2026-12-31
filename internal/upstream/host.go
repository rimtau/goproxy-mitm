package upstream

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// normalizeHost đưa host về một dạng để so sánh: chữ thường, không có dấu chấm
// cuối, IP viết theo dạng chuẩn và IPv4-mapped IPv6 thành IPv4.
func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return host
}

// SameHost cho biết a và b là cùng một host, không phân biệt hoa thường và dấu chấm cuối.
func SameHost(a, b string) bool { return normalizeHost(a) == normalizeHost(b) }

// hostPattern là một mẫu host trong rule.
type hostPattern struct {
	host     string // với wildcard, phần sau dấu *, bắt đầu bằng dấu chấm
	wildcard bool
}

// CheckHostPattern báo lỗi nếu mẫu host của rule không hợp lệ.
func CheckHostPattern(s string) error {
	_, err := parseHostPattern(s)
	return err
}

func parseHostPattern(s string) (hostPattern, error) {
	if _, err := netip.ParseAddr(s); err == nil {
		return hostPattern{host: normalizeHost(s)}, nil
	}
	rest, wildcard := strings.CutPrefix(s, "*.")
	rest = normalizeHost(rest)
	if rest == "" {
		return hostPattern{}, errors.New("must be a host name, an IP address or *.domain")
	}
	for label := range strings.SplitSeq(rest, ".") {
		if label == "" {
			return hostPattern{}, errors.New("has an empty label")
		}
		for _, c := range label {
			switch {
			case c == '*':
				return hostPattern{}, errors.New(`"*" is only allowed as a leading "*."`)
			case c == ':':
				return hostPattern{}, errors.New("must not contain a port")
			case c > 127:
				return hostPattern{}, errors.New("must be ASCII; write international names in xn-- form")
			case c != '-' && c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z'):
				return hostPattern{}, errors.New("contains an invalid character")
			}
		}
	}
	if wildcard {
		rest = "." + rest
	}
	return hostPattern{host: rest, wildcard: wildcard}, nil
}

// match so mẫu với host đã qua normalizeHost.
func (p hostPattern) match(host string) bool {
	if p.wildcard {
		return len(host) > len(p.host) && strings.HasSuffix(host, p.host)
	}
	return host == p.host
}

// isLoop cho biết addr là loopback với đúng cổng proxy đang nghe.
// Chỉ xét những gì ghi trong addr, không phân giải DNS.
func (d *dialer) isLoop(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !d.self.IsValid() || port != strconv.Itoa(int(d.self.Port())) {
		return false
	}
	host = normalizeHost(host)
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}
