//go:build windows

package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

func TestWindowClosingHookCancelsDestroyWhenMinimizeToTrayEnabled(t *testing.T) {
	win := application.NewWindow(application.WebviewWindowOptions{
		Name:   "main-test",
		Hidden: false,
	})

	minimizeToTray := true
	quitCalled := 0
	unhook := attachWindowClosingHook(win, func() bool {
		return minimizeToTray
	}, func() {
		quitCalled++
	})
	defer unhook()

	// Dispatch WindowClosing directly through Wails' real WebviewWindow event dispatcher.
	// If RegisterHook did not cancel before the built-in WindowClosing destructor listener,
	// Wails would attempt to destroy the window (panicking on nil globalApplication or closing it).
	win.HandleWindowEvent(uint(events.Common.WindowClosing))

	if quitCalled != 0 {
		t.Fatalf("expected onQuit not to be called when MinimizeToTray is enabled, got %d", quitCalled)
	}
	if win.IsVisible() {
		t.Fatal("expected window to be hidden after WindowClosing with MinimizeToTray enabled")
	}

	// Verify hook cancels immediate destroy, hides the window, and invokes onQuit when MinimizeToTray is false
	// so tunnel teardown completes safely before app.Quit exits the process.
	var cancelObserved bool
	var hidden bool
	stub := &stubCloseTarget{}
	attachWindowClosingHook(stub, func() bool { return false }, func() { quitCalled++ })
	ev := application.NewWindowEvent()
	stub.hook(ev)
	cancelObserved = ev.IsCancelled()
	hidden = stub.hid
	if !cancelObserved || !hidden || quitCalled != 1 {
		t.Fatalf("unexpected non-tray close behavior: cancelled=%v hidden=%v quitCalled=%d", cancelObserved, hidden, quitCalled)
	}
}

type stubCloseTarget struct {
	hook func(*application.WindowEvent)
	hid  bool
}

func (s *stubCloseTarget) RegisterHook(_ events.WindowEventType, cb func(*application.WindowEvent)) func() {
	s.hook = cb
	return func() {}
}

func (s *stubCloseTarget) Hide() application.Window {
	s.hid = true
	return nil
}

func TestTrayMenuOmitsConnectAndBuildsOpenAndExit(t *testing.T) {
	opened := 0
	exited := 0
	menu, openItem, exitItem := buildTrayMenu(application.NewMenu, "en", func() { opened++ }, func() { exited++ })

	if openItem.Label() != "Open BetterPWDTT" {
		t.Fatalf("unexpected open label: %q", openItem.Label())
	}
	if exitItem.Label() != "Exit" {
		t.Fatalf("unexpected exit label: %q", exitItem.Label())
	}
	if trayText("en", "connect") != "" || trayText("ru", "connect") != "" {
		t.Fatal("connect tray action must be removed")
	}
	if menu.ItemAt(0) != openItem || !menu.ItemAt(1).IsSeparator() || menu.ItemAt(2) != exitItem || menu.ItemAt(3) != nil {
		t.Fatalf("unexpected tray menu structure; expected only Open + Separator + Exit")
	}

	_, ruOpen, ruExit := buildTrayMenu(application.NewMenu, "ru", func() {}, func() {})
	if ruOpen.Label() != "Открыть BetterPWDTT" || ruExit.Label() != "Выход" {
		t.Fatalf("unexpected Russian tray labels: open=%q exit=%q", ruOpen.Label(), ruExit.Label())
	}
}

func TestShutdownCoordinatorTrayExitAndWindowCloseWaitCleanly(t *testing.T) {
	var cleanups atomic.Int32
	var hides atomic.Int32
	var quits atomic.Int32
	cleanupStarted := make(chan struct{})
	releaseCleanup := make(chan struct{})
	quitDone := make(chan struct{})

	sc := &shutdownCoordinator{
		onCleanup: func(reason string) {
			cleanups.Add(1)
			close(cleanupStarted)
			<-releaseCleanup
		},
		onHideWindow: func() {
			hides.Add(1)
		},
		onAppQuit: func() {
			quits.Add(1)
			close(quitDone)
		},
	}

	sc.requestQuit("tray_exit")
	<-cleanupStarted

	// Concurrent OnShutdown caller must block until cleanup completes, never self-deadlock.
	var wg sync.WaitGroup
	wg.Add(1)
	onShutdownDone := make(chan struct{})
	go func() {
		defer wg.Done()
		sc.performShutdown("app_shutdown")
		close(onShutdownDone)
	}()

	time.Sleep(30 * time.Millisecond)
	if quits.Load() != 0 {
		t.Fatal("app.Quit must wait until cleanup finishes")
	}

	close(releaseCleanup)

	select {
	case <-onShutdownDone:
	case <-time.After(1 * time.Second):
		t.Fatal("performShutdown deadlocked instead of returning after cleanup completed")
	}
	select {
	case <-quitDone:
	case <-time.After(1 * time.Second):
		t.Fatal("onAppQuit did not run after cleanup completed")
	}
	wg.Wait()

	if cleanups.Load() != 1 || hides.Load() != 1 || quits.Load() != 1 {
		t.Fatalf("unexpected shutdown counts: cleanups=%d hides=%d quits=%d", cleanups.Load(), hides.Load(), quits.Load())
	}
}
