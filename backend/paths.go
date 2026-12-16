package backend

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const AppVersion = "2.0.3"

// ConfigDir returns %APPDATA%\BetterPWDTT (or platform fallback in tests).
func ConfigDir() string {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		base = os.Getenv("AppData")
	}
	if strings.TrimSpace(base) == "" {
		base = os.Getenv("HOME")
	}
	return filepath.Join(base, "BetterPWDTT")
}

// EnsureAppDirs creates the configuration, log, and webview directories.
func EnsureAppDirs() (string, error) {
	root := ConfigDir()
	for _, sub := range []string{"", "logs", "webview2"} {
		p := filepath.Join(root, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return "", fmt.Errorf("create directory %s: %w", p, err)
		}
	}
	return root, nil
}

// AtomicWrite writes data safely using a temp file and rename.
func AtomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
