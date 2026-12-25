//go:build !windows

package ca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkOwnerOnly(t *testing.T, dir, key string) {
	t.Helper()
	for path, want := range map[string]os.FileMode{dir: 0o700, key: 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
}

func TestOpenRejectsWidePermissions(t *testing.T) {
	for name, mode := range map[string]os.FileMode{"ca-key.pem": 0o640, ".": 0o750} {
		dir := newDir(t)
		open(t, dir)
		path := filepath.Join(dir, name)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "chmod") {
			t.Errorf("%s with mode %o: err = %v, want a chmod hint", name, mode, err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != mode {
			t.Errorf("%s: Open changed the mode to %o", name, fi.Mode().Perm())
		}
	}
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/somewhere")
	t.Setenv("HOME", "/home/someone")
	dir, err := DefaultDir()
	if err != nil || filepath.Base(dir) != "ca" || filepath.Base(filepath.Dir(dir)) != "goproxy-mitm" {
		t.Errorf("DefaultDir = %q, %v", dir, err)
	}
}
