package core

import (
	"fmt"
	"log"
	neturl "net/url"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	verboseLogging      atomic.Bool
	coreLogWriterActive atomic.Bool

	debugSinkMu sync.RWMutex
	debugSink   func(msg string)
)

// SetVerboseLogging toggles heavy debug diagnostics globally across core and backend.
// Off by default to avoid high-volume logging during normal operation.
func SetVerboseLogging(enabled bool) {
	verboseLogging.Store(enabled)
}

// IsVerboseLogging reports whether verbose debug logging is currently enabled.
func IsVerboseLogging() bool {
	return verboseLogging.Load()
}

// SetDebugLogSink registers an external sink (used when Core.Start is not active).
func SetDebugLogSink(fn func(msg string)) {
	debugSinkMu.Lock()
	debugSink = fn
	debugSinkMu.Unlock()
}

// DebugLogf emits a "[DEBUG] ..." log line only when verbose logging is active.
func DebugLogf(format string, args ...any) {
	if !verboseLogging.Load() {
		return
	}
	msg := "[DEBUG] " + fmt.Sprintf(format, args...)
	if coreLogWriterActive.Load() {
		log.Print(msg)
		return
	}
	debugSinkMu.RLock()
	sink := debugSink
	debugSinkMu.RUnlock()
	if sink != nil {
		sink(msg)
		return
	}
	log.Print(msg)
}

func safeURLForLog(rawURL string) string {
	u, err := neturl.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	host := u.Host
	if host == "" {
		host = u.Hostname()
	}
	path := u.EscapedPath()
	if strings.HasPrefix(path, "/") || path == "" {
		return u.Scheme + "://" + host + path
	}
	return u.Scheme + "://" + host + "/" + path
}
