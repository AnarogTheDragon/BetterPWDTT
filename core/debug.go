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

	verboseSinkMu sync.RWMutex
	verboseSink   func(level, msg string)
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

// SetVerboseLogSink registers an external sink (used when Core.Start is not active).
func SetVerboseLogSink(fn func(level, msg string)) {
	verboseSinkMu.Lock()
	verboseSink = fn
	verboseSinkMu.Unlock()
}

func emitVerbose(level, prefix, format string, args ...any) {
	if !verboseLogging.Load() {
		return
	}
	msg := prefix + fmt.Sprintf(format, args...)
	if coreLogWriterActive.Load() {
		log.Print(msg)
		return
	}
	verboseSinkMu.RLock()
	sink := verboseSink
	verboseSinkMu.RUnlock()
	if sink != nil {
		sink(level, msg)
		return
	}
	log.Print(msg)
}

// DebugLogf emits a "[DEBUG] ..." trace line only when verbose logging is active.
func DebugLogf(format string, args ...any) {
	emitVerbose("DEBUG", "[DEBUG] ", format, args...)
}

// VerboseWarnf emits a "[VERBOSE] [WARN] ..." warning line (shown under WARN filter) only when verbose logging is active.
func VerboseWarnf(format string, args ...any) {
	emitVerbose("WARN", "[VERBOSE] [WARN] ", format, args...)
}

// VerboseErrorf emits a "[VERBOSE] [ERROR] ..." error line (shown under ERROR filter) only when verbose logging is active.
func VerboseErrorf(format string, args ...any) {
	emitVerbose("ERROR", "[VERBOSE] [ERROR] ", format, args...)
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
