// Package config đọc và kiểm tra file cấu hình YAML.
package config

import "github.com/rimtau/goproxy-mitm/internal/upstream"

// Config là cấu hình đã kiểm tra.
type Config struct {
	Listen    string // rỗng nếu file không khai báo
	Upstreams []upstream.Proxy
	Rules     []upstream.Rule
	Default   string
	// Warnings là các cảnh báo cần in khi khởi động.
	Warnings []string
}

// LookupEnv có cùng dạng với os.LookupEnv.
type LookupEnv func(name string) (string, bool)

// Load đọc file cấu hình path. KHUNG: chưa đọc và chưa kiểm tra gì.
func Load(path string, env LookupEnv) (*Config, error) {
	return &Config{Default: upstream.DirectName}, nil
}
