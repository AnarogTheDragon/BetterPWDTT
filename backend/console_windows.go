//go:build windows

package backend

import (
	"os"

	"golang.org/x/sys/windows"
)

const attachParentProcess = ^uint32(0)

var (
	procAttachConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")
	procAllocConsole  = windows.NewLazySystemDLL("kernel32.dll").NewProc("AllocConsole")
)

// AttachConsoleIfNeeded attaches to the launching shell console (or allocates one) when a
// Windows GUI binary runs headless CLI mode, preserving any redirected stdout/stderr pipes.
func AttachConsoleIfNeeded() {
	r, _, _ := procAttachConsole.Call(uintptr(attachParentProcess))
	if r == 0 {
		if !hasValidStdHandle(windows.STD_OUTPUT_HANDLE) && !hasValidStdHandle(windows.STD_ERROR_HANDLE) {
			_, _, _ = procAllocConsole.Call()
		}
	}

	if !hasValidStdHandle(windows.STD_OUTPUT_HANDLE) {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
			_ = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
		}
	}
	if !hasValidStdHandle(windows.STD_ERROR_HANDLE) {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = f
			_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
		}
	}
}

func hasValidStdHandle(stdHandle uint32) bool {
	h, err := windows.GetStdHandle(stdHandle)
	return err == nil && h != 0 && h != windows.InvalidHandle
}
