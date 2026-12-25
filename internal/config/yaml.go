package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// File này đi trên cây yaml.Node thay vì giải mã thẳng vào struct, vì lỗi của thư
// viện YAML chép lại giá trị trong file, mà giá trị đó có thể là mật khẩu viết nhầm chỗ.
// Lỗi ở đây chỉ nêu dòng, tên trường và lý do.

// fieldError là lỗi của một trường trong file cấu hình.
type fieldError struct {
	line   int
	path   string
	reason string
}

func (e *fieldError) Error() string {
	msg := "config: "
	if e.line > 0 {
		msg += "line " + strconv.Itoa(e.line) + ": "
	}
	if e.path != "" {
		msg += e.path + ": "
	}
	return msg + e.reason
}

func errAt(n *yaml.Node, path, format string, args ...any) error {
	line := 0
	if n != nil {
		line = n.Line
	}
	return &fieldError{line, path, fmt.Sprintf(format, args...)}
}

var yamlLine = regexp.MustCompile(`line (\d+)`)

func syntaxError(err error) error {
	e := &fieldError{reason: "invalid YAML syntax"}
	if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
		e.line, _ = strconv.Atoi(m[1])
	}
	return e
}

// parse đọc đúng một tài liệu YAML. Trả về nil nếu file rỗng.
func parse(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, syntaxError(err)
	}
	var next yaml.Node
	if err := dec.Decode(&next); err == nil {
		return nil, errAt(&next, "", "only one YAML document is allowed")
	} else if !errors.Is(err, io.EOF) {
		return nil, syntaxError(err)
	}
	return doc.Content[0], nil
}

// safeName là tên trường in ra được. Khóa có dạng khác có thể là giá trị viết nhầm,
// ví dụ {password:abc} thiếu dấu cách.
var safeName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" }

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// eachField gọi f cho từng trường của mapping n, sau khi kiểm tra tên và trường trùng.
// Mapping để trống được coi là không có trường nào.
func eachField(n *yaml.Node, path string, f func(name, path string, key, value *yaml.Node) error) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return errAt(n, path, "must be a mapping")
	}
	seen := make(map[string]bool)
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if key.Kind != yaml.ScalarNode || !safeName.MatchString(key.Value) {
			return errAt(key, path, "invalid field name")
		}
		p := join(path, key.Value)
		if seen[key.Value] {
			return errAt(key, p, "duplicate field")
		}
		seen[key.Value] = true
		if err := f(key.Value, p, key, value); err != nil {
			return err
		}
	}
	return nil
}

// fields đọc mapping n vào các trường đã biết; trường lạ là lỗi.
func fields(n *yaml.Node, path string, known map[string]func(value *yaml.Node, path string) error) error {
	return eachField(n, path, func(name, p string, key, value *yaml.Node) error {
		read, ok := known[name]
		if !ok {
			return errAt(key, p, "unknown field")
		}
		return read(value, p)
	})
}

func eachItem(n *yaml.Node, path string, f func(value *yaml.Node, path string) error) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		return errAt(n, path, "must be a list")
	}
	for i, item := range n.Content {
		if err := f(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return err
		}
	}
	return nil
}

func readString(n *yaml.Node, path string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" || n.Value == "" {
		return "", errAt(n, path, "must be a non-empty string")
	}
	return n.Value, nil
}

// text là một giá trị chuỗi cùng vị trí của nó, để báo lỗi sau khi đọc xong file.
type text struct {
	node  *yaml.Node
	value string
}

func (t *text) read(n *yaml.Node, path string) (err error) {
	t.node = n
	t.value, err = readString(n, path)
	return err
}

// readStrings đọc danh sách chuỗi; check trả về lý do nếu một mục không hợp lệ.
func readStrings(to *[]string, check func(string) error) func(*yaml.Node, string) error {
	return func(n *yaml.Node, path string) error {
		return eachItem(n, path, func(n *yaml.Node, path string) error {
			s, err := readString(n, path)
			if err != nil {
				return err
			}
			if err := check(s); err != nil {
				return errAt(n, path, "%v", err)
			}
			*to = append(*to, s)
			return nil
		})
	}
}

func readBool(n *yaml.Node, path string) (bool, error) {
	var v bool
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!bool" || n.Decode(&v) != nil {
		return false, errAt(n, path, "must be true or false")
	}
	return v, nil
}

// size là một số nguyên không âm cùng vị trí của nó. value giữ giá trị mặc định nếu
// trường không được khai báo.
type size struct {
	node  *yaml.Node
	value int64
}

func (s *size) read(n *yaml.Node, path string) error {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!int" {
		if v, err := strconv.ParseInt(n.Value, 10, 64); err == nil && v >= 0 {
			s.node, s.value = n, v
			return nil
		}
	}
	return errAt(n, path, "must be a non-negative whole number")
}
