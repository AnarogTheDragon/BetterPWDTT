package backend

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/wailsapp/wails/v3/pkg/application"
)

var (
	appMu sync.RWMutex
	app   *application.App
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
func GetOrCreateDeviceID() string {
	path := filepath.Join(ConfigDir(), "device_id")
	if raw, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(raw))
		if id != "" {
			return id
		}
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "win-default-device"
	}
	id := "win-" + hex.EncodeToString(b[:])
	_ = AtomicWrite(path, []byte(id), 0o600)
	return id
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
