// Package flowview đọc file flow và in ra cho người xem.
package flowview

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rimtau/goproxy-mitm/internal/capture"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const (
	showLimit   = 10 << 20
	exportLimit = 100 << 20
	maxLine     = 128 << 20 // dài hơn dòng lớn nhất mà proxy có thể ghi
	timeLayout  = "2006-01-02 15:04:05"
)

// openFiles mở file flow và các file đã xoay, mới nhất trước. Mở file đang ghi trước
// tiên, để nếu proxy xoay file đúng lúc này thì một file bị đọc hai lần chứ không bị sót.
func openFiles(path string) ([]io.ReadCloser, error) {
	// Trên Windows, chỉ file mở qua os.Root mới không cản proxy đổi tên nó.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	base := filepath.Base(path)
	var files []io.ReadCloser
	add := func(i int) error {
		f, err := root.Open(capture.RotatedName(base, i))
		if err == nil {
			files = append(files, f)
		} else if !errors.Is(err, fs.ErrNotExist) {
			closeAll(files)
			return err
		}
		return nil
	}
	if err := add(0); err != nil {
		return nil, err
	}
	rotated, err := capture.Rotated(path)
	if err != nil {
		closeAll(files)
		return nil, err
	}
	slices.Sort(rotated)
	for _, i := range rotated {
		if err := add(i); err != nil {
			return nil, err
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s does not exist; use -file to name the flow file", path)
	}
	return files, nil
}

func closeAll(files []io.ReadCloser) {
	for _, f := range files {
		f.Close()
	}
}

// scan gọi f cho từng dòng, từ cũ tới mới. Mỗi dòng chỉ hợp lệ trong lúc f chạy.
func scan(path string, warn io.Writer, f func(line []byte) error) error {
	files, err := openFiles(path)
	if err != nil {
		return err
	}
	defer closeAll(files)
	damaged := 0
	for _, file := range slices.Backward(files) {
		br := bufio.NewReaderSize(file, 64<<10)
		for {
			line, err := readLine(br)
			if len(bytes.TrimSpace(line)) > 0 && f(line) != nil {
				damaged++
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
	}
	if damaged > 0 {
		lines := "lines"
		if damaged == 1 {
			lines = "line"
		}
		fmt.Fprintf(warn, "warning: skipped %d damaged %s\n", damaged, lines)
	}
	return nil
}

// readLine đọc một dòng. Dòng dài quá maxLine được trả về thiếu, nên không phải JSON đúng.
func readLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		if len(line)+len(part) <= maxLine {
			line = append(line, part...)
		}
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

// entry là phần của một flow mà list cần. Body không được giữ lại.
type entry struct {
	ID         string    `json:"id"`
	State      string    `json:"state"`
	Start      time.Time `json:"start"`
	DurationMS int64     `json:"duration_ms"`
	Method     string    `json:"method"`
	Host       string    `json:"host"`
	URL        string    `json:"url"`
	Response   *struct {
		Status int   `json:"status"`
		Size   int64 `json:"size"`
	} `json:"response"`
}

var errNoID = errors.New("no id")

// List in các flow mới nhất, tối đa n, có host khớp mẫu host (rỗng là mọi host).
// Cảnh báo được ghi ra warn.
func List(w, warn io.Writer, file, host string, n int) error {
	match := func(string) bool { return true }
	if host != "" {
		l, err := upstream.ParseHostList([]string{host})
		if err != nil {
			return fmt.Errorf("-host: %w", errors.Unwrap(err))
		}
		match = func(h string) bool { return l.Match(hostname(h)) }
	}
	opened := make(map[string]entry) // flow chưa thấy dòng cuối
	var finished []entry             // chỉ giữ n flow gần nhất
	kept := make(map[string]bool)    // id trong finished
	err := scan(file, warn, func(line []byte) error {
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			return err
		}
		if e.ID == "" {
			return errNoID
		}
		if !match(e.Host) {
			return nil
		}
		if e.State == capture.StateOpen {
			opened[e.ID] = e
			return nil
		}
		delete(opened, e.ID)
		if kept[e.ID] {
			return nil // file bị xoay trong lúc đọc
		}
		kept[e.ID] = true
		if finished = append(finished, e); len(finished) > n {
			delete(kept, finished[0].ID)
			finished = finished[1:]
		}
		return nil
	})
	if err != nil {
		return err
	}
	all := slices.AppendSeq(finished, maps.Values(opened))
	slices.SortStableFunc(all, func(a, b entry) int {
		return cmp.Or(a.Start.Compare(b.Start), cmp.Compare(a.ID, b.ID))
	})
	return printTable(w, all[max(0, len(all)-n):])
}

func printTable(w io.Writer, entries []entry) error {
	rows := [][]string{{"ID", "TIME", "METHOD", "HOST", "STATUS", "SIZE", "DURATION", "PATH"}}
	for _, e := range entries {
		status, size, duration := e.State, "-", "-"
		if e.Response != nil {
			size = humanSize(e.Response.Size)
			switch e.State {
			case capture.StateDone:
				status = strconv.Itoa(e.Response.Status)
			case capture.StateInterrupted:
				status = strconv.Itoa(e.Response.Status) + " cut"
			}
		} else if e.State == capture.StateInterrupted {
			status = "cut"
		}
		if e.State == capture.StateOpen {
			size = "-"
		} else {
			duration = (time.Duration(e.DurationMS) * time.Millisecond).String()
		}
		rows = append(rows, []string{e.ID, e.Start.Local().Format(timeLayout), e.Method, e.Host, status, size, duration, pathOf(e.URL)})
	}
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i := range row {
			row[i] = clean(row[i])
			widths[i] = max(widths[i], utf8.RuneCountInString(row[i]))
		}
	}
	out := bufio.NewWriter(w)
	for _, row := range rows {
		for i, cell := range row {
			out.WriteString(cell)
			if i < len(row)-1 {
				out.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell)+2))
			}
		}
		out.WriteByte('\n')
	}
	return out.Flush()
}

// pathOf là path của URL, không có query.
func pathOf(s string) string {
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "?")
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.EscapedPath()
	}
	if _, rest, ok := strings.Cut(s, "://"); ok {
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return rest[i:]
		}
		return ""
	}
	return s
}

func hostname(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// find đọc bản ghi mới nhất của flow id.
func find(warn io.Writer, file, id string) (*capture.Record, error) {
	var found *capture.Record
	err := scan(file, warn, func(line []byte) error {
		var e struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(line, &e); err != nil {
			return err
		}
		if e.ID != id {
			return nil
		}
		var r capture.Record
		if err := json.Unmarshal(line, &r); err != nil {
			return err
		}
		if found == nil || r.State != capture.StateOpen {
			found = &r
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("no flow %q in %s; list the flows with: proxy flows list", id, file)
	}
	return found, nil
}

// Show in chi tiết một flow với body đã giải nén.
func Show(w, warn io.Writer, file, id string) error {
	r, err := find(warn, file, id)
	if err != nil {
		return err
	}
	out := bufio.NewWriter(w)
	line := func(name, value string) { fmt.Fprintf(out, "%-10s%s\n", name, clean(value)) }
	line("ID", r.ID)
	line("Time", r.Start.Local().Format(timeLayout))
	switch r.State {
	case capture.StateOpen:
		line("State", "open: still running, or the proxy was killed or could not record the end")
	case capture.StateInterrupted:
		line("State", "interrupted by "+r.InterruptedBy)
	default:
		line("State", r.State)
	}
	line("Duration", (time.Duration(r.DurationMS) * time.Millisecond).String())
	line("Protocol", protocols(r))
	if r.Error != "" {
		line("Error", r.Error)
	}
	fmt.Fprintf(out, "\n=== Request ===\n%s %s\n", clean(r.Method), clean(r.URL))
	if err := printMessage(out, &r.Request, r.State); err != nil {
		return err
	}
	if r.Response != nil {
		fmt.Fprintf(out, "\n=== Response ===\n%d %s\n", r.Response.Status, http.StatusText(r.Response.Status))
		if err := printMessage(out, r.Response, r.State); err != nil {
			return err
		}
	}
	return out.Flush()
}

// protocols mô tả giao thức của hai phía. File ghi từ v0.1 không có thông tin này.
func protocols(r *capture.Record) string {
	const unknown = "not recorded"
	if r.ClientProto == "" && r.ServerProto == "" {
		return unknown
	}
	return "client " + cmp.Or(r.ClientProto, unknown) + ", server " + cmp.Or(r.ServerProto, unknown)
}

func printMessage(w *bufio.Writer, m *capture.Message, state string) error {
	for _, name := range slices.Sorted(maps.Keys(m.Headers)) {
		for _, v := range m.Headers[name] {
			fmt.Fprintf(w, "%s: %s\n", clean(name), clean(v))
		}
	}
	w.WriteByte('\n')
	switch {
	case state == capture.StateOpen:
		_, err := fmt.Fprintln(w, "[the body is recorded when the flow ends]")
		return err
	case m.Size == 0 && len(bodyOf(m)) == 0:
		_, err := fmt.Fprintln(w, "[no body]")
		return err
	case len(bodyOf(m)) == 0:
		_, err := fmt.Fprintf(w, "[body of %s was not recorded]\n", humanSize(m.Size))
		return err
	}
	var body bytes.Buffer
	n, problem, err := copyBody(&body, m, showLimit)
	if err != nil {
		return err
	}
	if n > 0 || problem == "" {
		if isText(body.Bytes(), problem != "") {
			if err := writeText(w, body.Bytes()); err != nil {
				return err
			}
		} else {
			kind := m.Headers.Get("Content-Type")
			if kind == "" {
				kind = "unknown type"
			}
			fmt.Fprintf(w, "[binary body: %s, %s; save it with: proxy flows show -body request|response -out FILE ID]\n", clean(kind), humanSize(m.Size))
		}
	}
	if problem != "" {
		fmt.Fprintf(w, "[%s]\n", problem)
	}
	return nil
}

// Body xuất body đã giải nén; which là "request" hoặc "response".
func Body(w, warn io.Writer, file, id, which string) error {
	r, err := find(warn, file, id)
	if err != nil {
		return err
	}
	m := &r.Request
	if which == "response" {
		if m = r.Response; m == nil {
			return fmt.Errorf("flow %q has no response", id)
		}
	}
	if r.State == capture.StateOpen {
		return fmt.Errorf("the body of flow %q is recorded when the flow ends", id)
	}
	_, problem, err := copyBody(w, m, exportLimit)
	if err != nil {
		return err
	}
	if problem != "" {
		fmt.Fprintln(warn, "warning:", problem)
	}
	return nil
}
