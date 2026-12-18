//go:build !windows

package backend

// AttachConsoleIfNeeded is a no-op outside Windows GUI subsystem builds.
func AttachConsoleIfNeeded() {}
