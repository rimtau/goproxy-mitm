package upstream

import (
	"fmt"
	"slices"
)

// HostList là một danh sách mẫu host. Giá trị rỗng không khớp host nào.
type HostList struct {
	all      bool
	patterns []hostPattern
	n        int
}

// ParseHostList đọc danh sách mẫu host, cùng cú pháp với rule. "*" khớp mọi host.
func ParseHostList(patterns []string) (HostList, error) {
	l := HostList{n: len(patterns)}
	for i, s := range patterns {
		if s == "*" {
			l.all = true
			continue
		}
		p, err := parseHostPattern(s)
		if err != nil {
			return HostList{}, fmt.Errorf("[%d]: %w", i, err)
		}
		l.patterns = append(l.patterns, p)
	}
	return l, nil
}

// Match cho biết host có khớp mẫu nào không.
func (l HostList) Match(host string) bool {
	host = normalizeHost(host)
	return l.all || slices.ContainsFunc(l.patterns, func(p hostPattern) bool { return p.match(host) })
}

// All cho biết danh sách có "*".
func (l HostList) All() bool { return l.all }

// Len là số mẫu trong danh sách.
func (l HostList) Len() int { return l.n }
