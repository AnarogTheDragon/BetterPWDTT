//go:build windows

package main

import (
	"embed"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"betterpwdtt/backend"
	"betterpwdtt/core"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed assets/wintun.dll
var wintunDLL []byte

//go:embed assets/icon.ico
var trayIconICO []byte

//go:embed assets/icon.png
var appIconPNG []byte

func init() {
	application.RegisterEvent[string]("app:deeplink")
	application.RegisterEvent[backend.Settings]("settings:changed")
	application.RegisterEvent[[]backend.Profile]("profiles:changed")
	application.RegisterEvent[[]backend.ProfileGroup]("groups:changed")
	application.RegisterEvent[[]backend.ManagedServer]("servers:changed")
	application.RegisterEvent[backend.DeployProgressEvent]("deploy:progress")
	application.RegisterEvent[map[string]string]("deploy:log")
	application.RegisterEvent[backend.TunnelStatus]("tunnel:state")
	application.RegisterEvent[backend.TunnelStatus]("tunnel:stats")
	application.RegisterEvent[backend.LogEntry]("tunnel:log")
	application.RegisterEvent[bool]("tunnel:logs_cleared")
	application.RegisterEvent[core.DiagEvent]("diag:event")
	application.RegisterEvent[core.HashCheckResult]("hashcheck:progress")
	application.RegisterEvent[backend.PingResult]("ping:progress")
	application.RegisterEvent[backend.VKAuthState]("vk:auth_state")
	application.RegisterEvent[map[string]string]("vk:anon_disabled")
}

func extractDeepLinkArg(args []string) string {
	for _, a := range args {
		low := strings.ToLower(strings.TrimSpace(a))
		if strings.HasPrefix(low, "qwdtt://") || strings.HasPrefix(low, "wdtt://") {
			return strings.TrimSpace(a)
		}
	}
	return ""
}

func main() {
	backend.InitWintun(wintunDLL)
	_, _ = backend.EnsureAppDirs()

	settingsSvc := backend.NewSettingsService()
	profilesSvc := backend.NewProfilesService(settingsSvc)
	serversSvc := backend.NewServersService(settingsSvc, profilesSvc)
	diagSvc := backend.NewDiagnosticsService(settingsSvc, profilesSvc)
	authSvc := backend.NewAuthService(settingsSvc)
	tunnelSvc := backend.NewTunnelService(settingsSvc, profilesSvc, authSvc)

	if link := extractDeepLinkArg(os.Args[1:]); link != "" {
		profilesSvc.QueueDeepLink(link)
	}

	var quitting atomic.Bool
	var mainWin *application.WebviewWindow
	showMainWindow := func() {
		if mainWin == nil {
			return
		}
		if mainWin.IsMinimised() {
			mainWin.UnMinimise()
		}
		mainWin.Show()
		// Briefly raise topmost so Windows foreground-lock rules never bury a
		// window restored from the system tray behind other open windows.
		mainWin.SetAlwaysOnTop(true)
		mainWin.SetAlwaysOnTop(false)
		mainWin.Focus()
	}

	initialSettings := settingsSvc.GetSettings()

	app := application.New(application.Options{
		Name:        "BetterPWDTT",
		Description: "BetterPWDTT — Windows Desktop qWDTT VPN & Proxy Client",
		Icon:        appIconPNG,
		Services: []application.Service{
			application.NewService(settingsSvc),
			application.NewService(profilesSvc),
			application.NewService(serversSvc),
			application.NewService(diagSvc),
			application.NewService(authSvc),
			application.NewService(tunnelSvc),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
			WebviewUserDataPath:           filepath.Join(backend.ConfigDir(), "webview2"),
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "com.betterpwdtt.app.singleinstance",
			OnSecondInstanceLaunch: func(data application.SecondInstanceData) {
				if link := extractDeepLinkArg(data.Args); link != "" {
					profilesSvc.QueueDeepLink(link)
				}
				showMainWindow()
			},
		},
		RawMessageHandler: func(w application.Window, message string, originInfo *application.OriginInfo) {
			backend.HandleAuthRawMessage(authSvc, w, message, originInfo)
		},
		OnShutdown: func() {
			_ = tunnelSvc.Disconnect()
			authSvc.CancelPendingChallenges()
		},
	})

	backend.AttachApp(app)

	mainWin = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "BetterPWDTT",
		Width:            1120,
		Height:           740,
		MinWidth:         880,
		MinHeight:        600,
		Hidden:           initialSettings.StartMinimized,
		BackgroundColour: application.NewRGB(10, 12, 18),
		URL:              "/",
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
	})

	// Use RegisterHook on Common.WindowClosing so e.Cancel() runs synchronously
	// BEFORE Wails' built-in WindowClosing destructor listener runs and destroys mainWin.
	attachWindowClosingHook(mainWin, func() bool {
		return !quitting.Load() && settingsSvc.GetSettings().MinimizeToTray
	}, func() {
		if quitting.CompareAndSwap(false, true) {
			go func() {
				_ = tunnelSvc.Disconnect()
				app.Quit()
			}()
		}
	})

	tray := app.SystemTray.New()
	tray.SetIcon(trayIconICO)
	tray.SetLabel("BetterPWDTT")
	tray.SetTooltip(trayText(initialSettings.Language, "tt_off"))

	trayMenu, openItem, exitItem := buildTrayMenu(app.NewMenu, initialSettings.Language, showMainWindow, func() {
		quitting.Store(true)
		_ = tunnelSvc.Disconnect()
		app.Quit()
	})
	tray.SetMenu(trayMenu)
	tray.OnClick(showMainWindow)
	tray.OnDoubleClick(showMainWindow)

	syncTrayLabels := func(st backend.TunnelStatus, lang string) {
		openItem.SetLabel(trayText(lang, "open"))
		exitItem.SetLabel(trayText(lang, "exit"))
		switch st.State {
		case "connected":
			tray.SetTooltip(trayText(lang, "tt_on") + " (" + st.ProfileName + ")")
		case "connecting":
			tray.SetTooltip(trayText(lang, "tt_conn") + " (" + st.ProfileName + ")...")
		default:
			tray.SetTooltip(trayText(lang, "tt_off"))
		}
		trayMenu.Update()
	}

	app.Event.On("tunnel:state", func(ev *application.CustomEvent) {
		st, ok := ev.Data.(backend.TunnelStatus)
		if !ok {
			return
		}
		syncTrayLabels(st, settingsSvc.GetSettings().Language)
	})

	app.Event.On("settings:changed", func(ev *application.CustomEvent) {
		s, ok := ev.Data.(backend.Settings)
		if !ok {
			return
		}
		syncTrayLabels(tunnelSvc.GetStatus(), s.Language)
	})

	time.AfterFunc(3*time.Second, func() {
		settingsSvc.MarkStartupHealthy()
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}

type closeHookTarget interface {
	RegisterHook(events.WindowEventType, func(*application.WindowEvent)) func()
	Hide() application.Window
}

// attachWindowClosingHook cancels window destruction synchronously when MinimizeToTray is active.
func attachWindowClosingHook(win closeHookTarget, shouldMinimizeToTray func() bool, onQuit func()) func() {
	return win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if shouldMinimizeToTray() {
			e.Cancel()
			win.Hide()
			return
		}
		onQuit()
	})
}

func buildTrayMenu(newMenu func() *application.Menu, lang string, onOpen, onExit func()) (*application.Menu, *application.MenuItem, *application.MenuItem) {
	menu := newMenu()
	openItem := menu.Add(trayText(lang, "open"))
	openItem.OnClick(func(_ *application.Context) {
		onOpen()
	})
	menu.AddSeparator()
	exitItem := menu.Add(trayText(lang, "exit"))
	exitItem.OnClick(func(_ *application.Context) {
		onExit()
	})
	return menu, openItem, exitItem
}

func trayText(lang, key string) string {
	if lang == "ru" {
		switch key {
		case "open":
			return "Открыть BetterPWDTT"
		case "exit":
			return "Выход"
		case "tt_off":
			return "BetterPWDTT — Отключено"
		case "tt_on":
			return "BetterPWDTT — Подключено"
		case "tt_conn":
			return "BetterPWDTT — Подключение"
		}
	}
	switch key {
	case "open":
		return "Open BetterPWDTT"
	case "exit":
		return "Exit"
	case "tt_off":
		return "BetterPWDTT — Disconnected"
	case "tt_on":
		return "BetterPWDTT — Connected"
	case "tt_conn":
		return "BetterPWDTT — Connecting"
	}
	return ""
}
