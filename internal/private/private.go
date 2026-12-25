// Package private tạo, kiểm tra và khóa các file mà chỉ user hiện tại được dùng.
package private

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// Create tạo file mới chỉ user hiện tại đọc và ghi được. File đã có là lỗi. Quyền được
// đặt ngay lúc tạo, nên không có lúc nào người khác mở được file.
func Create(path string) (*os.File, error) {
	f, err := createFile(path)
	if err != nil {
		return nil, err
	}
	// Ổ đĩa không hỗ trợ quyền sẽ lặng lẽ bỏ qua quyền vừa đặt.
	if err := checkFile(f); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("this disk does not keep file permissions: %w", err)
	}
	return f, nil
}

// Open mở file có sẵn để đọc và ghi. Lỗi nếu đó không phải file thường, thuộc user
// khác, hoặc user khác có quyền trên nó.
func Open(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	notRegular := fmt.Errorf("%s is not a regular file", path)
	if !before.Mode().IsRegular() {
		return nil, notRegular
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err == nil && !os.SameFile(before, after) { // vừa bị thay bằng file khác
		err = notRegular
	}
	if err == nil {
		err = checkFile(f)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Lock giữ khóa trên file path, tạo file nếu chưa có, cho tới khi Close. File khóa
// không bị xóa, vì xóa nó sẽ làm hai tiến trình khóa hai file khác nhau.
func Lock(path string) (io.Closer, error) {
	f, err := Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		if f, err = Create(path); errors.Is(err, fs.ErrExist) {
			f, err = Open(path) // tiến trình khác vừa tạo
		}
	}
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s is in use by another process: %w", path, err)
	}
	return f, nil
}
