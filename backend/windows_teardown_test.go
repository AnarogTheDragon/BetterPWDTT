//go:build windows

package backend

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.zx2c4.com/wireguard/tun"
)

type mockBlockingTunDevice struct {
	closeOnce sync.Once
	closedCh  chan struct{}
	eventsCh  chan tun.Event
	closed    atomic.Bool
}

func newMockBlockingTunDevice() *mockBlockingTunDevice {
	return &mockBlockingTunDevice{
		closedCh: make(chan struct{}),
		eventsCh: make(chan tun.Event),
	}
}

func (m *mockBlockingTunDevice) File() *os.File { return nil }

func (m *mockBlockingTunDevice) Read(_ [][]byte, _ []int, _ int) (int, error) {
	<-m.closedCh
	return 0, os.ErrClosed
}

func (m *mockBlockingTunDevice) Write(bufs [][]byte, _ int) (int, error) {
	if m.closed.Load() {
		return 0, os.ErrClosed
	}
	return len(bufs), nil
}

func (m *mockBlockingTunDevice) MTU() (int, error)       { return 1400, nil }
func (m *mockBlockingTunDevice) Name() (string, error)   { return wintunAdapterName, nil }
func (m *mockBlockingTunDevice) Events() <-chan tun.Event { return m.eventsCh }
func (m *mockBlockingTunDevice) BatchSize() int          { return 16 }

func (m *mockBlockingTunDevice) Close() error {
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		close(m.closedCh)
		close(m.eventsCh)
	})
	return nil
}

func TestWintunRawBridgeCloseDoesNotDeadlockReadPacket(t *testing.T) {
	dev := newMockBlockingTunDevice()
	bridge := newWintunRawBridge(dev)

	readErrCh := make(chan error, 1)
	readStarted := make(chan struct{})
	go func() {
		close(readStarted)
		buf := make([]byte, 2048)
		_, err := bridge.ReadPacket(buf)
		readErrCh <- err
	}()

	<-readStarted
	time.Sleep(25 * time.Millisecond)

	// bridge.Close() must NOT deadlock waiting for readMu while ReadPacket blocks inside dev.Read.
	closeDone := make(chan struct{})
	go func() {
		bridge.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("WintunRawBridge.Close deadlocked while ReadPacket was blocked in dev.Read")
	}

	if err := dev.Close(); err != nil {
		t.Fatalf("mock dev.Close: %v", err)
	}

	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatal("expected ReadPacket error after bridge and device close")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("ReadPacket did not unblock after dev.Close()")
	}

	if err := bridge.WritePacket([]byte("pkt")); err != os.ErrClosed {
		t.Fatalf("expected WritePacket after Close to return os.ErrClosed, got %v", err)
	}
	if _, err := bridge.ReadPacket(make([]byte, 64)); err != os.ErrClosed {
		t.Fatalf("expected ReadPacket after Close to return os.ErrClosed, got %v", err)
	}
}

func TestWindowsTunManagerCloseDevicesUnblocksBridgeAndDisconnectsCleanly(t *testing.T) {
	setupTempAppData(t)

	dev := newMockBlockingTunDevice()
	bridge := newWintunRawBridge(dev)
	tunMgr := NewWindowsTunManager()
	tunMgr.activeTun = dev
	tunMgr.activeRaw = bridge

	readErrCh := make(chan error, 1)
	go func() {
		_, err := bridge.ReadPacket(make([]byte, 2048))
		readErrCh <- err
	}()
	time.Sleep(25 * time.Millisecond)

	if err := writeActiveSessionGuard(activeSessionState{
		Mode:    "rawtun",
		Gateway: "192.0.2.1",
		Iface:   wintunAdapterName,
	}); err != nil {
		t.Fatalf("writeActiveSessionGuard: %v", err)
	}

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	auth := NewAuthService(settings)
	svc := NewTunnelService(settings, profiles, auth)
	svc.tun = tunMgr

	ctx, cancel := context.WithCancel(context.Background())
	svc.mu.Lock()
	svc.sessionCancel = cancel
	svc.status.State = "connected"
	svc.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		done <- svc.Disconnect()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Disconnect returned error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Disconnect hung instead of closing blocking Wintun device cleanly")
	}

	select {
	case <-ctx.Done():
	default:
		t.Fatal("expected Disconnect to cancel session context")
	}

	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatal("expected blocked packet reader to receive close error")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("blocked packet reader did not exit during Disconnect")
	}

	if !dev.closed.Load() {
		t.Fatal("expected Wintun device to be closed by Disconnect")
	}
	if fileExists(activeSessionPath()) {
		t.Fatal("expected session_active.json guard to be removed after clean Disconnect")
	}
	if got := svc.GetStatus().State; got != "disconnected" {
		t.Fatalf("expected status 'disconnected' after Disconnect, got %q", got)
	}
}

func TestDirtySessionDetectedAndCleanedOnStartupAndPreConnect(t *testing.T) {
	setupTempAppData(t)

	writeDirtyState := func(corruptGuard bool) {
		if corruptGuard {
			if err := os.WriteFile(activeSessionPath(), []byte("{corrupt"), 0600); err != nil {
				t.Fatalf("write corrupt session_active.json: %v", err)
			}
		} else {
			if err := writeActiveSessionGuard(activeSessionState{
				PID:          99999999,
				StartedAt:    "2026-01-01T00:00:00Z",
				Mode:         "rawtun",
				Gateway:      "192.0.2.1",
				Iface:        wintunAdapterName,
				ExcludeCIDRs: []string{"198.51.100.10/32"},
				TunnelCIDRs:  []string{"0.0.0.0/1", "128.0.0.0/1"},
			}); err != nil {
				t.Fatalf("writeActiveSessionGuard: %v", err)
			}
		}
		if err := atomicWriteJSON(routesStatePath(), persistedRoutesState{
			Iface:        wintunAdapterName,
			Gateway:      "192.0.2.1",
			ExcludeCIDRs: []string{"198.51.100.10/32"},
			TunnelCIDRs:  []string{"0.0.0.0/1", "128.0.0.0/1"},
		}); err != nil {
			t.Fatalf("write routes_state.json: %v", err)
		}
	}

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	auth := NewAuthService(settings)
	svc := NewTunnelService(settings, profiles, auth)

	// 1. Clean startup leaves nothing to complain about.
	if cleaned := svc.CleanupDirtySession("startup"); cleaned {
		t.Fatal("expected clean startup environment not to report dirty recovery")
	}

	// 2. Dirty crash leftovers from a dead PID must be cleaned during ServiceStartup before anything starts.
	writeDirtyState(false)
	if err := svc.ServiceStartup(context.Background(), application.ServiceOptions{}); err != nil {
		t.Fatalf("ServiceStartup: %v", err)
	}
	if fileExists(activeSessionPath()) {
		t.Fatal("expected session_active.json to be removed during ServiceStartup dirty cleanup")
	}
	if fileExists(routesStatePath()) {
		t.Fatal("expected routes_state.json to be removed during ServiceStartup dirty cleanup")
	}

	logs := svc.GetLogs()
	foundStartupWarn := false
	for _, entry := range logs {
		if entry.Level == "WARNING" && strings.Contains(entry.Message, "Detected unclean previous shutdown (startup)") {
			foundStartupWarn = true
			break
		}
	}
	if !foundStartupWarn {
		t.Fatalf("expected WARN startup dirty recovery log entry, got %+v", logs)
	}

	// 3. Corrupted guard file + routes state before Connect must be detected and cleaned cleanly,
	// and a synchronous Start() failure must also clean up session_active.json without leaving a false guard.
	writeDirtyState(true)
	st := settings.GetSettings()
	st.Mode = "socks"
	st.VkAuthMode = "anonymous"
	if _, err := settings.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	prof, err := profiles.SaveProfile(Profile{
		Name:         "DirtyTest",
		ServerAddr:   "127.0.0.1:56000",
		Password:     "test-pass",
		Hashes:       nil,
		Workers:      4,
		ModeOverride: "socks",
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	err = svc.Connect(prof.ID)
	if err == nil || !strings.Contains(err.Error(), "no VK call hashes provided") {
		t.Fatalf("expected deterministic hash validation failure after pre-connect cleanup, got %v", err)
	}
	if fileExists(activeSessionPath()) || fileExists(routesStatePath()) {
		t.Fatal("expected pre-connect cleanup and failed Start() recovery to leave no stale guard or route files")
	}

	foundDisconnectOrPreConnectWarn := false
	for _, entry := range svc.GetLogs() {
		if entry.Level == "WARNING" && strings.Contains(entry.Message, "Detected unclean previous shutdown") &&
			(strings.Contains(entry.Message, "(disconnect)") || strings.Contains(entry.Message, "(pre-connect)")) {
			foundDisconnectOrPreConnectWarn = true
			break
		}
	}
	if !foundDisconnectOrPreConnectWarn {
		t.Fatalf("expected WARN unclean-shutdown log during Connect path, got %+v", svc.GetLogs())
	}
}

func TestShutdownSignalHandlerInstallsAndUninstallsCleanly(t *testing.T) {
	uninstall := InstallShutdownSignalHandler(func() {})
	if uninstall == nil {
		t.Fatal("expected non-nil uninstall cleanup func")
	}
	uninstall()
}
