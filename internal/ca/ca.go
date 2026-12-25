// Package ca tạo, lưu CA riêng của máy và cấp chứng chỉ cho từng host.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

var errTODO = errors.New("not implemented")

// Authority giữ CA và cấp chứng chỉ.
type Authority struct {
	cert      *x509.Certificate
	now       func() time.Time
	maxLeaves int
	key       *ecdsa.PrivateKey
	issued    atomic.Int64
}

// DefaultDir là thư mục chứa CA của user hiện tại.
func DefaultDir() (string, error) { return "", errTODO }

// Open đọc CA trong dir, hoặc tạo mới nếu dir chưa tồn tại.
func Open(dir string) (a *Authority, created bool, err error) {
	// Khung tạm: chỉ đủ để test chạy tới phần cần kiểm tra.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	tmpl := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(filepath.Join(dir, "ca-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o644)
	return &Authority{cert: cert, key: key, now: time.Now}, false, nil
}

// Export trả về chứng chỉ CA dạng PEM.
func Export(dir string) ([]byte, error) { return nil, errTODO }

// Certificate trả về chứng chỉ của CA.
func (a *Authority) Certificate() *x509.Certificate { return a.cert }

// Issued là số chứng chỉ đã tạo cho các host.
func (a *Authority) Issued() int64 { return a.issued.Load() }

// Leaf trả về chứng chỉ cho host.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) { return nil, errTODO }
