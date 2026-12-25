// Package private tạo, kiểm tra và khóa các file mà chỉ user hiện tại được dùng.
package private

import (
	"errors"
	"io"
	"os"
)

var errTODO = errors.New("private: not implemented")

// Create tạo file mới chỉ user hiện tại đọc và ghi được. File đã có là lỗi.
func Create(path string) (*os.File, error) { return nil, errTODO }

// Open mở file có sẵn để đọc và ghi.
func Open(path string) (*os.File, error) { return nil, errTODO }

// Lock giữ khóa trên file path cho tới khi Close.
func Lock(path string) (io.Closer, error) { return nil, errTODO }

// Check báo lỗi nếu user khác có quyền trên path.
func Check(path string) error { return errTODO }
