//go:build !windows

package ca

import "os"

func userDir() (string, error) { return os.UserConfigDir() }
