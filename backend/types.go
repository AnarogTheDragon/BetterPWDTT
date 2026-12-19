package backend

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

var (
	appMu         sync.RWMutex
	app           *application.App
	deviceIDMu    sync.Mutex
	deviceIDCache = make(map[string]string)
)

// AttachApp binds the Wails application instance so backend services can emit events and manage windows.
func AttachApp(a *application.App) {
	appMu.Lock()
	app = a
	appMu.Unlock()
}

func getApp() *application.App {
	appMu.RLock()
	defer appMu.RUnlock()
	return app
}

func emitEvent(name string, data ...any) {
	a := getApp()
	if a == nil || a.Event == nil {
		return
	}
	a.Event.Emit(name, data...)
}

func newID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "id-" + hex.EncodeToString([]byte{1, 2, 3, 4})
	}
	return hex.EncodeToString(b[:])
}

// GetOrCreateDeviceID returns a persistent device identifier stored in ConfigDir.
// Once created, an existing device_id file is never modified, overwritten, or removed
// (including across settings resets, settings corruption recovery, or transient read errors).
func GetOrCreateDeviceID() string {
	return getOrCreateDeviceIDAt(filepath.Join(ConfigDir(), "device_id"), os.ReadFile)
}

func readDeviceIDFile(path string, readFn func(string) ([]byte, error)) (string, error) {
	raw, err := readFn(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func getOrCreateDeviceIDAt(path string, readFn func(string) ([]byte, error)) string {
	deviceIDMu.Lock()
	defer deviceIDMu.Unlock()

	cleanPath := filepath.Clean(path)
	id, err := readDeviceIDFile(path, readFn)
	if err == nil && id != "" {
		if deviceIDCache[cleanPath] == "" {
			AppLog("INFO", appTrf("[APP] Loaded persistent device_id (%s)", "[APP] Загружен постоянный device_id (%s)", id))
		}
		deviceIDCache[cleanPath] = id
		return id
	}

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Retry briefly in case of a transient lock, and NEVER overwrite an existing file.
		for i := 0; i < 3; i++ {
			time.Sleep(15 * time.Millisecond)
			if retryID, retryErr := readDeviceIDFile(path, readFn); retryErr == nil && retryID != "" {
				deviceIDCache[cleanPath] = retryID
				return retryID
			}
		}
		if cached := deviceIDCache[cleanPath]; cached != "" {
			return cached
		}
		return "win-default-device"
	}

	var b [16]byte
	if _, randErr := rand.Read(b[:]); randErr != nil {
		if cached := deviceIDCache[cleanPath]; cached != "" {
			return cached
		}
		return "win-default-device"
	}
	newID := "win-" + hex.EncodeToString(b[:])

	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr == nil {
			f, openErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if openErr == nil {
				_, writeErr := f.Write([]byte(newID))
				_ = f.Sync()
				_ = f.Close()
				if writeErr == nil {
					deviceIDCache[cleanPath] = newID
					AppLog("INFO", appTrf("[APP] Generated and saved persistent device_id (%s)", "[APP] Создан и сохранён постоянный device_id (%s)", newID))
				}
				return newID
			}
			// Another process created device_id first; preserve its ID instead of overwriting.
			if errors.Is(openErr, os.ErrExist) {
				for i := 0; i < 3; i++ {
					if existing, rErr := readDeviceIDFile(path, os.ReadFile); rErr == nil && existing != "" {
						deviceIDCache[cleanPath] = existing
						return existing
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		}
		return newID
	}

	// File existed but was empty / whitespace-only.
	if writeErr := AtomicWrite(path, []byte(newID), 0o600); writeErr == nil {
		deviceIDCache[cleanPath] = newID
	}
	return newID
}

func serverHostFromAddr(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			return s[1:end]
		}
	}
	if idx := strings.LastIndexByte(s, ':'); idx > 0 {
		// Check if multiple colons without brackets -> bare IPv6
		if strings.Count(s, ":") == 1 {
			return s[:idx]
		}
	}
	return s
}

func stripANSICodes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';') {
				j++
			}
			if j < len(s) && s[j] == 'm' {
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
