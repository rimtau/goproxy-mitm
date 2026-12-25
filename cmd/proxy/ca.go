package main

import (
	"errors"
	"io"
)

// caCommand chạy lệnh "proxy ca ...".
func caCommand(args []string, stdout, stderr io.Writer) error { return errors.New("not implemented") }
