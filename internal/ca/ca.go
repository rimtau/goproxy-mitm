// Package ca tạo, lưu CA riêng của máy và cấp chứng chỉ cho từng host.
package ca

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	day          = 24 * time.Hour
	backdate     = day // tránh lỗi khi đồng hồ của client chạy chậm
	caYears      = 10
	leafLifetime = 397 * day
	maxLeaves    = 1000
)

// Authority giữ CA và cấp chứng chỉ. An toàn khi dùng từ nhiều goroutine.
type Authority struct {
	cert      *x509.Certificate
	key       *ecdsa.PrivateKey
	now       func() time.Time
	maxLeaves int
	issued    atomic.Int64

	mu     sync.Mutex
	leaves map[string]*list.Element // giá trị là *leafEntry
	recent list.List                // mới dùng nhất ở đầu
}

// leafEntry là chứng chỉ của một host. once bảo đảm nhiều request cùng lúc chỉ tạo một lần.
type leafEntry struct {
	host     string
	once     sync.Once
	cert     *tls.Certificate
	notAfter time.Time
	err      error
}

func newAuthority(cert *x509.Certificate, key *ecdsa.PrivateKey) *Authority {
	return &Authority{
		cert: cert, key: key, now: time.Now,
		maxLeaves: maxLeaves, leaves: make(map[string]*list.Element),
	}
}

// Format không bao giờ in private key, với mọi verb của fmt.
func (a *Authority) Format(f fmt.State, _ rune) { io.WriteString(f, a.describe()) }

// LogValue không bao giờ ghi private key vào slog.
func (a *Authority) LogValue() slog.Value { return slog.StringValue(a.describe()) }

func (a *Authority) describe() string {
	if a == nil {
		return "CA(nil)"
	}
	return "CA(" + a.cert.Subject.CommonName + ")"
}

// Certificate trả về chứng chỉ của CA.
func (a *Authority) Certificate() *x509.Certificate { return a.cert }

// Fingerprint là SHA-256 của chứng chỉ CA.
func (a *Authority) Fingerprint() [sha256.Size]byte { return sha256.Sum256(a.cert.Raw) }

// Issued là số chứng chỉ đã tạo cho các host.
func (a *Authority) Issued() int64 { return a.issued.Load() }

// Leaf trả về chứng chỉ cho host, là tên miền hoặc địa chỉ IP, lấy từ cache nếu có.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip, err := netip.ParseAddr(host)
	if err == nil {
		ip = ip.Unmap().WithZone("")
		host = ip.String()
	}
	if host == "" {
		return nil, errors.New("ca: empty host name")
	}
	for {
		l := a.lookup(host)
		l.once.Do(func() { l.cert, l.notAfter, l.err = a.issue(host, ip) })
		if l.err != nil {
			a.forget(l)
			return nil, l.err
		}
		if !a.now().After(l.notAfter) {
			return l.cert, nil
		}
		a.forget(l)
	}
}

// lookup trả về mục của host trong cache, thêm mục rỗng nếu chưa có.
func (a *Authority) lookup(host string) *leafEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if el, ok := a.leaves[host]; ok {
		a.recent.MoveToFront(el)
		return el.Value.(*leafEntry)
	}
	l := &leafEntry{host: host}
	a.leaves[host] = a.recent.PushFront(l)
	for a.recent.Len() > a.maxLeaves {
		delete(a.leaves, a.recent.Remove(a.recent.Back()).(*leafEntry).host)
	}
	return l
}

func (a *Authority) forget(l *leafEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if el, ok := a.leaves[l.host]; ok && el.Value == l {
		a.recent.Remove(el)
		delete(a.leaves, l.host)
	}
}
