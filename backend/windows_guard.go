//go:build windows

package backend

import (
	"encoding/json"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const stillActiveExitCode = 259

type activeSessionState struct {
	PID             int      `json:"pid"`
	StartedAt       string   `json:"startedAt"`
	Mode            string   `json:"mode"`
	Gateway         string   `json:"gateway,omitempty"`
	Iface           string   `json:"iface,omitempty"`
	SocksProxy      string   `json:"socksProxy,omitempty"`
	ExcludeCIDRs    []string `json:"excludeCidrs,omitempty"`
	TunnelCIDRs     []string `json:"tunnelCidrs,omitempty"`
	RuGeoIPExcluded bool     `json:"ruGeoIpExcluded,omitempty"`
}

func activeSessionPath() string {
	return filepath.Join(ConfigDir(), "session_active.json")
}

func atomicWriteJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeActiveSessionGuard(st activeSessionState) error {
	if st.PID == 0 {
		st.PID = os.Getpid()
	}
	if st.StartedAt == "" {
		st.StartedAt = time.Now().UTC().Format(time.RFC3339)
	}
	return atomicWriteJSON(activeSessionPath(), st)
}

func readActiveSessionGuard() (*activeSessionState, bool) {
	b, err := os.ReadFile(activeSessionPath())
	if err != nil {
		return nil, false
	}
	var st activeSessionState
	if err := json.Unmarshal(b, &st); err != nil {
		// Corrupted guard file still signals an unclean prior termination.
		return &activeSessionState{}, true
	}
	return &st, true
}

func clearActiveSessionGuard() {
	_ = os.Remove(activeSessionPath())
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// isOtherBetterPWDTTProcessAlive checks whether a recorded PID from an earlier session
// is still an active BetterPWDTT executable (guarding against PID reuse after crashes).
func isOtherBetterPWDTTProcessAlive(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil || h == 0 {
		return false
	}
	defer windows.CloseHandle(h)

	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil || exitCode != stillActiveExitCode {
		return false
	}

	var buf [windows.MAX_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return false
	}
	otherExe := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:size])))
	selfPath, _ := os.Executable()
	selfExe := strings.ToLower(filepath.Base(selfPath))
	return strings.Contains(otherExe, "betterpwdtt") || (selfExe != "" && otherExe == selfExe)
}

var (
	modKernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procSetConsoleCtrlHandler = modKernel32.NewProc("SetConsoleCtrlHandler")
)

// InstallShutdownSignalHandler registers OS signal and Windows console control handlers
// (CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, SIGINT, SIGTERM) so abrupt OS
// close/shutdown signals trigger tunnel teardown before the process exits.
// Calling the returned cleanup function removes the handlers.
func InstallShutdownSignalHandler(onShutdown func()) func() {
	var once sync.Once
	trigger := func() {
		once.Do(func() {
			if onShutdown != nil {
				onShutdown()
			}
		})
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			trigger()
		case <-stopWatch:
		}
	}()

	var callbackPtr uintptr
	if procSetConsoleCtrlHandler.Find() == nil {
		callbackPtr = syscall.NewCallback(func(ctrlType uint32) uintptr {
			switch ctrlType {
			case windows.CTRL_C_EVENT,
				windows.CTRL_BREAK_EVENT,
				windows.CTRL_CLOSE_EVENT,
				windows.CTRL_LOGOFF_EVENT,
				windows.CTRL_SHUTDOWN_EVENT:
				trigger()
				return 1
			default:
				return 0
			}
		})
		_, _, _ = procSetConsoleCtrlHandler.Call(callbackPtr, 1)
	}

	return func() {
		signal.Stop(sigCh)
		close(stopWatch)
		if callbackPtr != 0 && procSetConsoleCtrlHandler.Find() == nil {
			_, _, _ = procSetConsoleCtrlHandler.Call(callbackPtr, 0)
		}
	}
}
