package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/private"
)

const (
	certFile = "ca.pem"
	keyFile  = "ca-key.pem"

	certType = "CERTIFICATE"
	keyType  = "PRIVATE KEY"
)

var errExpired = errors.New("the CA certificate has expired")

// DefaultDir là thư mục chứa CA của user hiện tại.
func DefaultDir() (string, error) {
	base, err := userDir()
	if err != nil {
		return "", fmt.Errorf("ca: cannot find your settings directory: %w", err)
	}
	return filepath.Join(base, "goproxy-mitm", "ca"), nil
}

// CertPath là đường dẫn file chứng chỉ của CA trong dir.
func CertPath(dir string) string { return filepath.Join(dir, certFile) }

// Open đọc CA trong dir, hoặc tạo mới nếu dir chưa tồn tại. CA hỏng hay thiếu file
// là lỗi; Open không bao giờ ghi đè.
func Open(dir string) (a *Authority, created bool, err error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		err := create(dir)
		created = err == nil
		// Một tiến trình khác có thể vừa tạo xong; khi đó dùng CA của nó.
		if _, statErr := os.Stat(dir); err != nil && statErr != nil {
			return nil, false, fmt.Errorf("ca: cannot create %s: %w", dir, err)
		}
	}
	a, err = load(dir)
	if err != nil {
		return nil, false, err
	}
	return a, created, nil
}

// create ghi cả hai file vào một thư mục tạm rồi đổi tên, nên dir hoặc có đủ CA,
// hoặc không tồn tại.
func create(dir string) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, "ca-new-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // không còn gì để xóa nếu đổi tên thành công
	// Đặt quyền trước khi có key bên trong.
	if err := private.MakeDir(tmp); err != nil {
		return err
	}
	der, key, err := generate(time.Now())
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(tmp, certFile), certType, der); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(tmp, keyFile), keyType, pkcs8); err != nil {
		return err
	}
	return os.Rename(tmp, dir)
}

func writeFile(path, blockType string, der []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: blockType, Bytes: der})
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func load(dir string) (*Authority, error) {
	certPath, keyPath := filepath.Join(dir, certFile), filepath.Join(dir, keyFile)
	cert, err := loadCert(certPath)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{dir, keyPath} {
		if err := private.Check(path); err != nil {
			return nil, fmt.Errorf("ca: %w", err)
		}
	}
	der, err := readPEM(keyPath, keyType)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("ca: %s is damaged: not an ECDSA private key", keyPath)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, fmt.Errorf("ca: %s does not match %s", keyPath, certPath)
	}
	return newAuthority(cert, key), nil
}

// loadCert đọc chứng chỉ CA và kiểm tra nó còn dùng được.
func loadCert(path string) (*x509.Certificate, error) {
	der, err := readPEM(path, certType)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: %s is damaged: not a certificate", path)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("ca: %s is not a CA certificate", path)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, fmt.Errorf("ca: %s is damaged: bad signature", path)
	}
	switch now := time.Now(); {
	case now.After(cert.NotAfter):
		return nil, fmt.Errorf("ca: %s: %w", path, errExpired)
	case now.Before(cert.NotBefore):
		return nil, fmt.Errorf("ca: %s is not valid yet; check the system clock", path)
	}
	return cert, nil
}

// readPEM đọc file chứa đúng một khối PEM. Lỗi không chép lại nội dung file.
func readPEM(path, blockType string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ca: cannot read the existing CA: %w", err)
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != blockType || len(rest) != 0 || !bytes.HasPrefix(data, []byte("-----BEGIN "+blockType)) {
		return nil, fmt.Errorf("ca: %s is damaged: want exactly one PEM block of the right type", path)
	}
	return block.Bytes, nil
}

// Export trả về chứng chỉ CA dạng PEM. Hàm không mở file private key.
func Export(dir string) ([]byte, error) {
	cert, err := loadCert(filepath.Join(dir, certFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("ca: no CA in %s; start the proxy once to create it", dir)
	}
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: certType, Bytes: cert.Raw}), nil
}
