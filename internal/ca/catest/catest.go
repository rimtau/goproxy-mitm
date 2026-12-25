// Package catest giúp test tìm private key bị lộ trong output.
package catest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
)

// ReadKey đọc private key trong file PEM.
func ReadKey(t testing.TB, path string) *ecdsa.PrivateKey {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s is not PEM", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key.(*ecdsa.PrivateKey)
}

// Forms trả về các cách viết key có thể gặp trong log.
func Forms(t testing.TB, key crypto.PrivateKey) map[string]string {
	t.Helper()
	k := key.(*ecdsa.PrivateKey)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	d, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	forms := map[string]string{
		"raw":     string(d),
		"hex":     hex.EncodeToString(d),
		"decimal": new(big.Int).SetBytes(d).String(),
		"bytes":   strings.Trim(fmt.Sprint(d), "[]"),
		"base64":  base64.RawStdEncoding.EncodeToString(d[:30]), // 30 byte để không dính phần đuôi
		"url64":   base64.RawURLEncoding.EncodeToString(d[:30]),
	}
	// D nằm lệch 0, 1 hoặc 2 byte trong DER, nên so cả phần base64 của DER chứa D.
	for name, der := range map[string][]byte{"pkcs8": pkcs8, "sec1": sec1} {
		at := bytes.Index(der, d)
		from := (at + 2) / 3 * 3
		n := (at + len(d) - from) / 3 * 3
		forms[name] = base64.StdEncoding.EncodeToString(der[from : from+n])
	}
	return forms
}

// Find trả về dạng của key có trong s, hoặc rỗng nếu không thấy.
func Find(t testing.TB, s string, key crypto.PrivateKey) string {
	t.Helper()
	if strings.Contains(s, "PRIVATE KEY") {
		return "PEM header"
	}
	joined := strings.NewReplacer("\n", "", "\r", "", `\n`, "", `\r`, "").Replace(s)
	for name, form := range Forms(t, key) {
		if strings.Contains(s, form) || strings.Contains(joined, form) ||
			name == "hex" && strings.Contains(strings.ToLower(s), form) {
			return name
		}
	}
	return ""
}

// NewKey tạo một key P-256 mới.
func NewKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
