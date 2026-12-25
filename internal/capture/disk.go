package capture

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rimtau/goproxy-mitm/internal/private"
)

// disk là các thao tác file mà việc ghi flow cần. Test thay bằng đĩa giả.
type disk interface {
	Open(path string) (diskFile, error) // file có sẵn
	Create(path string) (diskFile, error)
	Rename(from, to string) error
	Remove(path string) error
	Exists(path string) (bool, error)
}

type diskFile interface {
	WriteAt(b []byte, off int64) (int, error)
	ReadAt(b []byte, off int64) (int, error)
	Truncate(size int64) error
	Size() (int64, error)
	Close() error
}

type osDisk struct{}

type osFile struct{ *os.File }

func (f osFile) Size() (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func wrapFile(f *os.File, err error) (diskFile, error) {
	if err != nil {
		return nil, err
	}
	return osFile{f}, nil
}

func (osDisk) Open(path string) (diskFile, error)   { return wrapFile(private.Open(path)) }
func (osDisk) Create(path string) (diskFile, error) { return wrapFile(private.Create(path)) }
func (osDisk) Rename(from, to string) error         { return os.Rename(from, to) }
func (osDisk) Remove(path string) error             { return os.Remove(path) }

func (osDisk) Exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// RotatedName là tên file đã xoay thứ i; 0 là file đang ghi.
func RotatedName(path string, i int) string {
	if i == 0 {
		return path
	}
	return path + "." + strconv.Itoa(i)
}

// Rotated trả về số thứ tự của các file đã xoay của path.
func Rotated(path string) ([]int, error) {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	var found []int
	for _, e := range entries {
		suffix, ok := strings.CutPrefix(e.Name(), filepath.Base(path)+".")
		if n, err := strconv.Atoi(suffix); ok && err == nil && n > 0 && strconv.Itoa(n) == suffix {
			found = append(found, n)
		}
	}
	return found, nil
}

// prepare khóa file flow và kiểm tra các file đã xoay.
func prepare(path string, maxFiles int) (lock io.Closer, warnings []string, err error) {
	if lock, err = private.Lock(path + ".lock"); err != nil {
		return nil, nil, err
	}
	if warnings, err = checkRotated(path, maxFiles); err != nil {
		lock.Close()
		return nil, nil, err
	}
	return lock, warnings, nil
}

func checkRotated(path string, maxFiles int) (warnings []string, err error) {
	rotated, err := Rotated(path)
	if err != nil {
		return nil, err
	}
	for _, i := range rotated {
		name := RotatedName(path, i)
		f, err := private.Open(name)
		if err != nil {
			return nil, err
		}
		f.Close()
		if i >= maxFiles {
			warnings = append(warnings, fmt.Sprintf("capture.max_files is %d, so %s is no longer used; delete it if you do not need it", maxFiles, name))
		}
	}
	return warnings, nil
}

// rotator ghi từng dòng trọn vẹn và xoay file khi đầy.
type rotator struct {
	disk     disk
	path     string
	maxSize  int64
	maxFiles int

	file  diskFile // nil sau một lần xoay lỗi
	size  int64    // phần đã ghi trọn vẹn
	dirty bool     // sau size có thể còn dữ liệu ghi dở
}

// open mở file đang ghi, hoặc tạo mới.
func (r *rotator) open() error {
	f, err := r.disk.Open(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		f, err = r.disk.Create(r.path)
	}
	if err != nil {
		return err
	}
	size, err := f.Size()
	if err == nil && size > 0 {
		// Lần chạy trước có thể bị tắt khi đang ghi dở một dòng.
		last := make([]byte, 1)
		if _, err = f.ReadAt(last, size-1); err == nil && last[0] != '\n' {
			_, err = f.WriteAt([]byte("\n"), size)
			size++
		}
	}
	if err != nil {
		f.Close()
		return err
	}
	r.file, r.size, r.dirty = f, size, false
	return nil
}

func (r *rotator) write(line []byte) error {
	if r.file == nil {
		if err := r.open(); err != nil {
			return err
		}
	}
	if err := r.clean(); err != nil {
		return err
	}
	if r.size > 0 && r.size+int64(len(line)) > r.maxSize {
		if err := r.rotate(); err != nil {
			return err
		}
	}
	if _, err := r.file.WriteAt(line, r.size); err != nil {
		r.dirty = true
		r.clean() // nếu không được thì thử lại trước lần ghi sau
		return err
	}
	r.size += int64(len(line))
	return nil
}

// clean cắt bỏ phần ghi dở.
func (r *rotator) clean() error {
	if !r.dirty {
		return nil
	}
	if err := r.file.Truncate(r.size); err != nil {
		return err
	}
	r.dirty = false
	return nil
}

// rotate chỉ dời các file tới chỗ trống đầu tiên. Nhờ đó thử lại sau một lần lỗi giữa
// chừng không làm mất thêm file cũ.
func (r *rotator) rotate() error {
	if r.maxFiles == 1 {
		if err := r.file.Truncate(0); err != nil {
			return err
		}
		r.size = 0
		return nil
	}
	err := r.file.Close() // Windows không cho đổi tên file đang mở
	r.file = nil
	if err != nil {
		return err
	}
	free := 1
	for ; free < r.maxFiles; free++ {
		exists, err := r.disk.Exists(RotatedName(r.path, free))
		if err != nil {
			return err
		}
		if !exists {
			break
		}
	}
	if free == r.maxFiles {
		free--
		if err := r.disk.Remove(RotatedName(r.path, free)); err != nil {
			return err
		}
	}
	for i := free; i > 0; i-- {
		if err := r.disk.Rename(RotatedName(r.path, i-1), RotatedName(r.path, i)); err != nil {
			return err
		}
	}
	return r.open()
}

func (r *rotator) close() {
	if r.file != nil {
		r.file.Close()
	}
}
