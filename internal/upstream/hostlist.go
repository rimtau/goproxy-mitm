package upstream

// HostList là một danh sách mẫu host. Giá trị rỗng không khớp host nào.
type HostList struct{}

// ParseHostList đọc danh sách mẫu host, cùng cú pháp với rule. "*" khớp mọi host.
func ParseHostList(patterns []string) (HostList, error) { return HostList{}, nil }

// Match cho biết host có khớp mẫu nào không.
func (l HostList) Match(host string) bool { return false }

// All cho biết danh sách có "*".
func (l HostList) All() bool { return false }

// Len là số mẫu trong danh sách.
func (l HostList) Len() int { return 0 }
