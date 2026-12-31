// Package config đọc và kiểm tra file cấu hình YAML.
package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// Config là cấu hình đã kiểm tra.
type Config struct {
	Listen    string // rỗng nếu file không khai báo; người gọi kiểm tra địa chỉ
	Upstreams []upstream.Proxy
	Rules     []upstream.Rule
	Default   string
	// Passthrough, InsecureHosts và HTTP1Only là các mẫu host trong mục tls.
	Passthrough, InsecureHosts, HTTP1Only []string
	// Capture là nil nếu không có capture.file.
	Capture *Capture
	// Warnings là các cảnh báo cần in khi khởi động.
	Warnings []string
}

// Capture cấu hình việc ghi flow ra file.
type Capture struct {
	File                              string
	Hosts, RedactHeaders, RedactQuery []string
	MaxBody, MaxFile                  int64
	MaxFiles                          int
}

// LookupEnv có cùng dạng với os.LookupEnv.
type LookupEnv func(name string) (string, bool)

// Load đọc file cấu hình path. Mật khẩu được lấy qua env.
// Lỗi trả về không bao giờ chứa giá trị ghi trong file.
func Load(path string, env LookupEnv) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	root, err := parse(data)
	if err != nil {
		return nil, err
	}
	l := &loader{env: env, dir: filepath.Dir(path), cfg: &Config{}}
	if root != nil {
		if err := l.root(root); err != nil {
			return nil, err
		}
	}
	return l.cfg, l.checkNames()
}

type loader struct {
	env LookupEnv
	dir string
	cfg *Config

	def   text
	rules []text // upstream của từng rule
}

func (l *loader) root(n *yaml.Node) error {
	return fields(n, "", map[string]func(*yaml.Node, string) error{
		"listen": func(n *yaml.Node, path string) (err error) {
			l.cfg.Listen, err = readString(n, path)
			return err
		},
		"upstreams": func(n *yaml.Node, path string) error { return eachField(n, path, l.upstream) },
		"rules":     func(n *yaml.Node, path string) error { return eachItem(n, path, l.rule) },
		"default":   l.def.read,
		"tls": func(n *yaml.Node, path string) error {
			return fields(n, path, map[string]func(*yaml.Node, string) error{
				"passthrough": func(n *yaml.Node, path string) error {
					return eachItem(n, path, hostsInto(&l.cfg.Passthrough))
				},
				"http1_only": func(n *yaml.Node, path string) error {
					return eachItem(n, path, hostsInto(&l.cfg.HTTP1Only))
				},
				"insecure_hosts": func(n *yaml.Node, path string) error { return eachItem(n, path, l.insecureHost) },
			})
		},
		"capture": l.capture,
	})
}

const (
	defaultMaxBody  = 1 << 20
	defaultMaxFile  = 100 << 20
	defaultMaxFiles = 5
	// maxMaxBody giữ cho hai body của một flow luôn vừa trong RAM dành cho việc ghi.
	maxMaxBody  = 16 << 20
	maxMaxFiles = 1000
)

func (l *loader) capture(n *yaml.Node, path string) error {
	var file text
	c := &Capture{}
	maxBody, maxFile, maxFiles := size{value: defaultMaxBody}, size{value: defaultMaxFile}, size{value: defaultMaxFiles}
	err := fields(n, path, map[string]func(*yaml.Node, string) error{
		"file":           file.read,
		"hosts":          readStrings(&c.Hosts, checkHost),
		"max_body_bytes": maxBody.read,
		"max_file_bytes": maxFile.read,
		"max_files":      maxFiles.read,
		"redact_headers": readStrings(&c.RedactHeaders, checkHeaderName),
		"redact_query":   readStrings(&c.RedactQuery, func(string) error { return nil }),
	})
	if err != nil {
		return err
	}
	if maxBody.value > maxMaxBody {
		return errAt(maxBody.node, path+".max_body_bytes", "must be at most %d", maxMaxBody)
	}
	// Một flow có hai body, và mỗi byte có thể thành hai byte trong JSON.
	if least := 4*maxBody.value + 1<<20; maxFile.value < least {
		return errAt(maxFile.node, path+".max_file_bytes", "must be at least %d, so that one flow always fits", least)
	}
	if maxFiles.value < 1 || maxFiles.value > maxMaxFiles {
		return errAt(maxFiles.node, path+".max_files", "must be between 1 and %d", maxMaxFiles)
	}
	if file.node == nil {
		if len(n.Content) > 0 {
			l.cfg.Warnings = append(l.cfg.Warnings, "capture settings have no effect without capture.file")
		}
		return nil
	}
	c.File = file.value
	if !filepath.IsAbs(c.File) {
		c.File = filepath.Join(l.dir, c.File)
	}
	// Đường dẫn tuyệt đối để dòng khởi động cho biết đúng file nằm ở đâu.
	if c.File, err = filepath.Abs(c.File); err != nil {
		return errAt(file.node, path+".file", "%v", err)
	}
	c.MaxBody, c.MaxFile, c.MaxFiles = maxBody.value, maxFile.value, int(maxFiles.value)
	l.cfg.Capture = c
	return nil
}

func checkHost(s string) error {
	if s == "*" {
		return nil
	}
	return upstream.CheckHostPattern(s)
}

func checkHeaderName(s string) error {
	for _, c := range s {
		if (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') && !strings.ContainsRune("!#$%&'*+-.^_`|~", c) {
			return errors.New("is not a valid header name")
		}
	}
	return nil
}

// hostsInto đọc một mẫu host, có thể là "*", rồi thêm vào list.
func hostsInto(list *[]string) func(n *yaml.Node, path string) error {
	return func(n *yaml.Node, path string) error {
		host, err := readString(n, path)
		if err != nil {
			return err
		}
		if err := checkHost(host); err != nil {
			return errAt(n, path, "%v", err)
		}
		*list = append(*list, host)
		return nil
	}
}

func (l *loader) insecureHost(n *yaml.Node, path string) error {
	host, err := readString(n, path)
	if err != nil {
		return err
	}
	if err := upstream.CheckHostPattern(host); err != nil {
		return errAt(n, path, "%v", err)
	}
	l.cfg.InsecureHosts = append(l.cfg.InsecureHosts, host)
	l.cfg.Warnings = append(l.cfg.Warnings, "tls.insecure_hosts: server certificates are NOT checked for "+host)
	return nil
}

// checkNames kiểm tra default và upstream của các rule, sau khi đã biết mọi tên.
func (l *loader) checkNames() error {
	if l.def.node == nil {
		return errAt(nil, "default", "is required; use %q to connect without a proxy", upstream.DirectName)
	}
	known := map[string]bool{upstream.DirectName: true}
	for _, u := range l.cfg.Upstreams {
		known[u.Name] = true
	}
	for i, t := range l.rules {
		if !known[t.value] {
			return errAt(t.node, fmt.Sprintf("rules[%d].upstream", i), "no such upstream")
		}
	}
	if !known[l.def.value] {
		return errAt(l.def.node, "default", "no such upstream")
	}
	l.cfg.Default = l.def.value
	return nil
}

func (l *loader) rule(n *yaml.Node, path string) error {
	var host, up text
	err := fields(n, path, map[string]func(*yaml.Node, string) error{"host": host.read, "upstream": up.read})
	if err != nil {
		return err
	}
	if host.node == nil {
		return errAt(n, path+".host", "is required")
	}
	if up.node == nil {
		return errAt(n, path+".upstream", "is required")
	}
	if err := upstream.CheckHostPattern(host.value); err != nil {
		return errAt(host.node, path+".host", "%v", err)
	}
	l.rules = append(l.rules, up)
	l.cfg.Rules = append(l.cfg.Rules, upstream.Rule{Host: host.value, Upstream: up.value})
	return nil
}

func (l *loader) upstream(name, path string, key, value *yaml.Node) error {
	if name == upstream.DirectName {
		return errAt(key, path, "this name is reserved")
	}
	var rawURL, userEnv, passEnv, caFile text
	reuse := true
	err := fields(value, path, map[string]func(*yaml.Node, string) error{
		"url": rawURL.read, "username_env": userEnv.read, "password_env": passEnv.read, "ca_file": caFile.read,
		"reuse_connections": func(n *yaml.Node, path string) (err error) {
			reuse, err = readBool(n, path)
			return err
		},
	})
	if err != nil {
		return err
	}
	if rawURL.node == nil {
		return errAt(key, path+".url", "is required")
	}
	p := upstream.Proxy{Name: name, NoReuse: !reuse}
	if p.Scheme, p.Addr, err = parseProxyURL(rawURL.value); err != nil {
		return errAt(rawURL.node, path+".url", "%v", err)
	}
	if err := l.credentials(&p, path, key, userEnv, passEnv); err != nil {
		return err
	}
	if caFile.node != nil {
		if p.Scheme != "https" {
			return errAt(caFile.node, path+".ca_file", "is only allowed for https:// upstreams")
		}
		if p.RootCAs, err = l.loadCA(caFile.value); err != nil {
			return errAt(caFile.node, path+".ca_file", "%v", err)
		}
	}
	l.cfg.Upstreams = append(l.cfg.Upstreams, p)
	return nil
}

// parseProxyURL tách scheme và host:port. Lỗi không chép lại URL, vì người dùng có thể
// đã viết mật khẩu trong đó; url.Parse thì có chép.
func parseProxyURL(s string) (scheme, addr string, err error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", "", errors.New("is not a valid URL")
	}
	if u.User != nil {
		return "", "", errors.New("must not contain a user name or password; use username_env and password_env")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", "", errors.New("must start with http://, https://, socks5:// or socks5h://")
	}
	if u.Hostname() == "" {
		return "", "", errors.New("missing host")
	}
	if u.Port() == "" {
		return "", "", errors.New("missing port")
	}
	if n, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || n == 0 {
		return "", "", errors.New("port must be between 1 and 65535")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", errors.New("must not contain a path, query or fragment")
	}
	return u.Scheme, net.JoinHostPort(u.Hostname(), u.Port()), nil
}

// credentials đọc user và mật khẩu từ biến môi trường. Lỗi không in tên biến, vì
// người dùng có thể đã ghi nhầm chính mật khẩu vào đó.
func (l *loader) credentials(p *upstream.Proxy, path string, key *yaml.Node, userEnv, passEnv text) error {
	userPath, passPath := path+".username_env", path+".password_env"
	switch {
	case userEnv.node == nil && passEnv.node == nil:
		return nil
	case userEnv.node == nil:
		return errAt(key, userPath, "is required when password_env is set")
	case passEnv.node == nil:
		return errAt(key, passPath, "is required when username_env is set")
	}
	const missing = "the environment variable named here is not set or empty"
	user, _ := l.env(userEnv.value)
	if user == "" {
		return errAt(userEnv.node, userPath, missing)
	}
	pass, _ := l.env(passEnv.value)
	if pass == "" {
		return errAt(passEnv.node, passPath, missing)
	}
	if strings.HasPrefix(p.Scheme, "socks") {
		const tooLong = "SOCKS5 allows at most 255 bytes"
		if len(user) > 255 {
			return errAt(userEnv.node, userPath, tooLong)
		}
		if len(pass) > 255 {
			return errAt(passEnv.node, passPath, tooLong)
		}
	} else if strings.Contains(user, ":") {
		return errAt(userEnv.node, userPath, "Basic authentication does not allow \":\" in the user name")
	}
	p.Username, p.Password = user, upstream.Secret(pass)
	return nil
}

// loadCA trả về CA của hệ thống cộng thêm các CA trong file.
func (l *loader) loadCA(file string) (*x509.CertPool, error) {
	if !filepath.IsAbs(file) {
		file = filepath.Join(l.dir, file)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			err = pe.Err
		}
		return nil, fmt.Errorf("cannot read file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("cannot load system CAs: %w", err)
	}
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("contains no PEM certificate")
	}
	return pool, nil
}
