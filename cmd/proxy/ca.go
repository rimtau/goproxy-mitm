package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/rimtau/goproxy-mitm/internal/ca"
)

const caUsage = "usage: proxy ca export [-out FILE]"

// caCommand chạy lệnh "proxy ca ...".
func caCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "export" {
		return errors.New(caUsage)
	}
	fs := flag.NewFlagSet("proxy ca export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "write the CA certificate to this new file instead of stdout")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New(caUsage)
	}
	dir, err := ca.DefaultDir()
	if err != nil {
		return err
	}
	cert, err := ca.Export(dir)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = stdout.Write(cert)
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("ca export: %w", err)
	}
	_, err = f.Write(cert)
	return errors.Join(err, f.Close())
}

// openCA đọc hoặc tạo CA. notes là các dòng cần in cho người dùng.
func openCA() (authority *ca.Authority, notes []string, err error) {
	dir, err := ca.DefaultDir()
	if err != nil {
		return nil, nil, err
	}
	authority, created, err := ca.Open(dir)
	if err != nil {
		return nil, nil, err
	}
	path := ca.CertPath(dir)
	name := authority.Certificate().Subject.CommonName
	if !created {
		return authority, []string{fmt.Sprintf("CA certificate: %s (%s)", path, name)}, nil
	}
	return authority, []string{
		"created a new CA for this machine: " + path,
		"  name: " + name,
		fmt.Sprintf("  SHA-256: %X", authority.Fingerprint()),
		"  install it on each client you want to debug, for example:",
		"    Windows: certutil -user -addstore Root ca.pem",
		"    Debian/Ubuntu: sudo cp ca.pem /usr/local/share/ca-certificates/goproxy-mitm.crt && sudo update-ca-certificates",
		"    macOS: security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ca.pem",
		"    curl only: curl --cacert ca.pem -x http://PROXY https://example.com",
		"  copy the certificate with: proxy ca export -out ca.pem",
		"  to remove it from a client later, see README.md",
	}, nil
}
