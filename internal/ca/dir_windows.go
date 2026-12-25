package ca

import "os"

// userDir là %LocalAppData%. %AppData% có thể được đồng bộ sang máy khác.
func userDir() (string, error) { return os.UserCacheDir() }
