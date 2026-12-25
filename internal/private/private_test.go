package private

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func create(t *testing.T, path string) {
	t.Helper()
	f, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("old"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateIsOwnerOnlyAndNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	create(t, path)
	checkOwnerOnly(t, path)
	if _, err := Create(path); err == nil {
		t.Error("Create replaced an existing file")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Errorf("content = %q", b)
	}
}

func TestOpenReadsAndWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	create(t, path)
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("+new"), 3); err != nil {
		t.Error(err)
	}
	if err := f.Truncate(5); err != nil {
		t.Error(err)
	}
	f.Close()
	if b, _ := os.ReadFile(path); string(b) != "old+n" {
		t.Errorf("content = %q", b)
	}
}

func TestOpenRejectsWidePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	create(t, path)
	before := widen(t, path)
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "other users") || !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v, want a permission error naming the file", err)
	}
	if after := permissions(t, path); after != before {
		t.Errorf("Open changed the permissions from %s to %s", before, after)
	}
}

func TestOpenRejectsAnythingButAFile(t *testing.T) {
	dir := t.TempDir()
	target, link, sub := filepath.Join(dir, "target"), filepath.Join(dir, "link"), filepath.Join(dir, "sub")
	create(t, target)
	os.Mkdir(sub, 0o700)
	if _, err := Open(sub); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("directory: err = %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("cannot create symlinks here:", err)
	}
	if _, err := Open(link); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("symlink: err = %v", err)
	}
	os.Remove(target)
	if _, err := Create(link); err == nil {
		t.Error("Create followed a dangling symlink")
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.lock")
	first, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	checkOwnerOnly(t, path)
	if _, err := Lock(path); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("second lock: err = %v", err)
	}
	first.Close()
	again, err := Lock(path)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again.Close()
}
