//go:build !windows

package ca

import (
	"fmt"
	"os"
)

func userDir() (string, error) { return os.UserConfigDir() }

// makePrivate chỉ cho user hiện tại vào thư mục dir.
func makePrivate(dir string) error { return os.Chmod(dir, 0o700) }

// checkPrivate báo lỗi nếu user khác có quyền trên path.
func checkPrivate(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		mode := "600"
		if fi.IsDir() {
			mode = "700"
		}
		return fmt.Errorf("%s is open to other users; if you still trust this CA, run: chmod %s '%s'", path, mode, path)
	}
	return nil
}
