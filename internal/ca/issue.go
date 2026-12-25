package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// generate tạo CA mới. Trả về chứng chỉ dạng DER.
func generate(now time.Time) ([]byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// Tên khác nhau để phân biệt CA của các máy trong kho chứng chỉ.
	id := make([]byte, 4)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	name := pkix.Name{CommonName: "goproxy-mitm CA " + hex.EncodeToString(id)}
	tmpl := &x509.Certificate{
		Subject:               name,
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.AddDate(caYears, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return der, key, err
}

// issue tạo chứng chỉ mới cho host. ip chỉ hợp lệ khi host là địa chỉ IP.
func (a *Authority) issue(host string, ip netip.Addr) (*tls.Certificate, time.Time, error) {
	fail := func(err error) (*tls.Certificate, time.Time, error) {
		return nil, time.Time{}, fmt.Errorf("ca: cannot issue a certificate: %w", err)
	}
	now := a.now()
	if now.After(a.cert.NotAfter) {
		return fail(errExpired)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	tmpl := &x509.Certificate{
		NotBefore:             now.Add(-backdate),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	tmpl.NotAfter = tmpl.NotBefore.Add(leafLifetime)
	if tmpl.NotAfter.After(a.cert.NotAfter) {
		tmpl.NotAfter = a.cert.NotAfter
	}
	if tmpl.NotBefore.Before(a.cert.NotBefore) {
		tmpl.NotBefore = a.cert.NotBefore
	}
	if ip.IsValid() {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{host}
	}
	if len(host) <= 64 { // giới hạn của CommonName; client chỉ dùng SAN
		tmpl.Subject.CommonName = host
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return fail(err)
	}
	a.issued.Add(1)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, tmpl.NotAfter, nil
}
