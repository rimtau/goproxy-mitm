package upstream

import (
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[redacted]"

// Secret là chuỗi luôn bị che khi in, ghi log hay chuyển thành JSON.
type Secret string

// Format che giá trị với mọi verb của fmt, kể cả %#v và %x.
func (Secret) Format(f fmt.State, _ rune) { io.WriteString(f, redacted) }

// MarshalText che giá trị trong JSON và các định dạng văn bản khác.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue che giá trị trong slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }
