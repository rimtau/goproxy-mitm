// Package flowview đọc file flow và in ra cho người xem.
package flowview

import (
	"errors"
	"io"
)

var errTODO = errors.New("flows: not implemented")

// List in các flow mới nhất, tối đa n, có host khớp mẫu host (rỗng là mọi host).
// Cảnh báo được ghi ra warn.
func List(w, warn io.Writer, file, host string, n int) error { return errTODO }

// Show in chi tiết một flow với body đã giải nén.
func Show(w, warn io.Writer, file, id string) error { return errTODO }

// Body xuất body đã giải nén; which là "request" hoặc "response".
func Body(w, warn io.Writer, file, id, which string) error { return errTODO }

func openFiles(path string) ([]io.ReadCloser, error) { return nil, errTODO }
