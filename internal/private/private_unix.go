//go:build !windows

package private

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// MakeDir chỉ cho user hiện tại vào thư mục dir.
func MakeDir(dir string) error { return os.Chmod(dir, 0o700) }

// Check báo lỗi nếu user khác có quyền trên path.
func Check(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkMode(path, fi)
}

func checkMode(path string, fi fs.FileInfo) error {
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	mode := "600"
	if fi.IsDir() {
		mode = "700"
	}
	return fmt.Errorf("%s is open to other users; if you still trust its contents, run: chmod %s '%s'", path, mode, path)
}

func createFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil { // umask có thể đã bỏ bớt quyền của chính user
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}

func checkFile(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s belongs to another user", f.Name())
	}
	return checkMode(f.Name(), fi)
}

func lock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
