//go:build !windows

package private

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func permissions(t *testing.T, path string) string {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm().String()
}

func checkOwnerOnly(t *testing.T, path string) {
	t.Helper()
	if p := permissions(t, path); p != "-rw-------" {
		t.Errorf("%s has permissions %s", path, p)
	}
}

func widen(t *testing.T, path string) string {
	t.Helper()
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	return permissions(t, path)
}

func TestCreateIgnoresUmask(t *testing.T) {
	for _, mask := range []int{0, 0o777} {
		old := syscall.Umask(mask)
		path := filepath.Join(t.TempDir(), "f")
		os.Chmod(filepath.Dir(path), 0o700)
		f, err := Create(path)
		syscall.Umask(old)
		if err != nil {
			t.Errorf("umask %o: %v", mask, err)
			continue
		}
		f.Close()
		checkOwnerOnly(t, path)
	}
}

func TestOpenRejectsAnotherOwner(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("only root can give a file away")
	}
	path := filepath.Join(t.TempDir(), "f")
	create(t, path)
	if err := os.Chown(path, 12345, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("err = %v", err)
	}
}
