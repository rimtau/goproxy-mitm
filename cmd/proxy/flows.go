package main

import (
	"errors"
	"io"
)

// flowsCommand chạy lệnh "proxy flows ...".
func flowsCommand(args []string, stdout, stderr io.Writer) error {
	return errors.New("flows: not implemented")
}
