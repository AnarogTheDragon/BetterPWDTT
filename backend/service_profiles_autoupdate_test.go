package backend

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubscriptionAutoUpdateDefaultsAndLegacyMigration(t *testing.T) {
	setupTempAppData(t)

	def := DefaultSettings()
	if def.SubAutoUpdateIntervalHours != 3 || !def.SubAutoUpdateOnStartup {
		t.Fatalf("expected defaults interval=3 and startup=true, got %+v", def)
	}

	for _, valid := range []int{0, 3, 6, 12} {
		cand := def
		cand.SubAutoUpdateIntervalHours = valid
		if err := ValidateSettings(cand); err != nil {
			t.Fatalf("expected valid interval %d, got error: %v", valid, err)
		}
	}
	for _, invalid := range []int{-1, 1, 2, 5, 24} {
		cand := def
		cand.SubAutoUpdateIntervalHours = invalid
		if err := ValidateSettings(cand); err == nil {
			t.Fatalf("expected invalid interval %d to be rejected", invalid)
		}
		fixed, fixes := sanitizeSettings(cand)
		if fixed.SubAutoUpdateIntervalHours != 3 || len(fixes) == 0 {
			t.Fatalf("expected sanitizeSettings to repair interval %d -> 3, got %d (fixes=%v)", invalid, fixed.SubAutoUpdateIntervalHours, fixes)
		}
	}

	// Legacy settings.json without auto-update keys must inherit 3h + startup=true defaults.
	legacyJSON := `{"theme":"dark","language":"en","mode":"vpn","obfsMode":"audio","turnTransport":"udp","vkAuthMode":"teams","vkAnonPath":"vkcalls","captchaMode":"auto","workers":18,"accountPerHash":8,"goDns":"yandex","socksAddr":"127.0.0.1:1080","defaultDirectPort":56002,"defaultRawPort":56003,"bypassMode":"all"}`
	if err := os.MkdirAll(ConfigDir(), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(settingsFilePath(), []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy settings: %v", err)
	}
	svc := NewSettingsService()
	loaded := svc.GetSettings()
	if loaded.SubAutoUpdateIntervalHours != 3 || !loaded.SubAutoUpdateOnStartup {
		t.Fatalf("legacy settings did not inherit auto-update defaults: interval=%d startup=%v", loaded.SubAutoUpdateIntervalHours, loaded.SubAutoUpdateOnStartup)
	}

	// Explicit user opt-out (0 + false) must persist cleanly across reload.
	loaded.SubAutoUpdateIntervalHours = 0
	loaded.SubAutoUpdateOnStartup = false
	if _, err := svc.SaveSettings(loaded); err != nil {
		t.Fatalf("SaveSettings opt-out: %v", err)
	}
	reloaded := NewSettingsService().GetSettings()
	if reloaded.SubAutoUpdateIntervalHours != 0 || reloaded.SubAutoUpdateOnStartup {
		t.Fatalf("explicit opt-out was overwritten on reload: interval=%d startup=%v", reloaded.SubAutoUpdateIntervalHours, reloaded.SubAutoUpdateOnStartup)
	}
}

func TestSubscriptionAutoUpdateStartupDeduplicatesWithElapsedInterval(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"subscriptionName":"SubA","version":1,"profiles":[{"name":"DE","peer":"de.example.com:56000","password":"pw1","hashes":["h1"],"workersPerHash":16}]}`))
	}))
	defer srv.Close()

	if _, err := profSvc.ImportSubscription(srv.URL+"/sub.json", ""); err != nil {
		t.Fatalf("initial import: %v", err)
	}
	hits.Store(0)

	// Backdate UpdatedAt by 4 hours so BOTH "on startup" AND "3 hours elapsed" are true at launch.
	profSvc.mu.Lock()
	profSvc.state.Subscriptions[0].UpdatedAt = time.Now().Add(-4 * time.Hour).Unix()
	_ = profSvc.persistLocked()
	profSvc.mu.Unlock()

	profSvc.autoMu.Lock()
	profSvc.autoTickEvery = 30 * time.Millisecond
	profSvc.autoMu.Unlock()

	done := make(chan struct{})
	profSvc.startAutoUpdateLifecycle(true, func() {
		close(done)
	})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("startup auto-update did not finish in time")
	}

	// Let several periodic ticks elapse to verify no duplicate refresh fires.
	time.Sleep(120 * time.Millisecond)
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 deduplicated refresh when both startup and 3h interval are true, got %d", got)
	}
}

func TestSubscriptionAutoUpdatePausesWhileConnectingAndRunsWhileConnected(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	st := settingsSvc.GetSettings()
	st.SubAutoUpdateOnStartup = false
	st.SubAutoUpdateIntervalHours = 3
	if _, err := settingsSvc.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()

	var isConnecting atomic.Bool
	var isConnected atomic.Bool
	isConnecting.Store(true)
	profSvc.setTunnelStateCheckers(isConnecting.Load, isConnected.Load)

	var hits atomic.Int32
	var bodyMu sync.Mutex
	feed := `{"subscriptionName":"SubB","version":1,"profiles":[{"name":"Old","peer":"old.example.com:56000","password":"pw1","hashes":["h1"],"workersPerHash":16}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		bodyMu.Lock()
		b := feed
		bodyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()

	if _, err := profSvc.ImportSubscription(srv.URL+"/sub.json", ""); err != nil {
		t.Fatalf("initial import: %v", err)
	}
	hits.Store(0)

	// Mark subscription overdue (4h old) and update server feed.
	profSvc.mu.Lock()
	profSvc.state.Subscriptions[0].UpdatedAt = time.Now().Add(-4 * time.Hour).Unix()
	_ = profSvc.persistLocked()
	profSvc.mu.Unlock()

	bodyMu.Lock()
	feed = `{"subscriptionName":"SubB","version":1,"profiles":[{"name":"New","peer":"new.example.com:56000","password":"pw2","hashes":["h1"],"workersPerHash":16}]}`
	bodyMu.Unlock()

	profSvc.autoMu.Lock()
	profSvc.autoTickEvery = 25 * time.Millisecond
	profSvc.autoDisconnectDelay = 25 * time.Millisecond
	profSvc.autoMu.Unlock()

	profSvc.startAutoUpdateLifecycle(true, nil)
	time.Sleep(140 * time.Millisecond)

	if got := hits.Load(); got != 0 {
		t.Fatalf("auto-update must pause while tunnel is connecting, got %d HTTP hit(s)", got)
	}

	// Tunnel finishes connecting -> auto-update runs seamlessly THROUGH the live connected VPN tunnel!
	isConnecting.Store(false)
	isConnected.Store(true)
	profSvc.onTunnelConnected()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hits.Load() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 auto-update once connected, got %d", got)
	}
	profs := profSvc.ListProfiles()
	if len(profs) != 1 || profs[0].ServerAddr != "new.example.com:56000" {
		t.Fatalf("expected connected refresh to sync new server, got %+v", profs)
	}
}

func TestSubscriptionAutoUpdateRetriesBlockedFeedAfterTunnelConnects(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()

	var isConnecting atomic.Bool
	var isConnected atomic.Bool
	profSvc.setTunnelStateCheckers(isConnecting.Load, isConnected.Load)

	var blockWithoutVPN atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if blockWithoutVPN.Load() && !isConnected.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"subscriptionName":"SubRU","version":1,"profiles":[{"name":"FreshViaVPN","peer":"fresh-vpn.example.com:56000","password":"pw2","hashes":["h1"],"workersPerHash":16}]}`))
	}))
	defer srv.Close()

	if _, err := profSvc.ImportSubscription(srv.URL+"/sub.json", ""); err != nil {
		t.Fatalf("initial import: %v", err)
	}
	hits.Store(0)

	// Simulate Russia: subscription host fails at startup when VPN is disconnected.
	blockWithoutVPN.Store(true)
	profSvc.autoMu.Lock()
	profSvc.autoTickEvery = 25 * time.Millisecond
	profSvc.autoDisconnectDelay = 25 * time.Millisecond
	profSvc.autoMu.Unlock()

	if n := profSvc.runStartupAutoUpdate(context.Background()); n != 0 {
		t.Fatalf("expected 0 updates when feed is blocked offline, got %d", n)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 failed startup attempt, got %d", hits.Load())
	}

	// Start periodic scheduler, then connect VPN -> previously-failed subscription must retry once over VPN!
	profSvc.startAutoUpdateLifecycle(true, nil)
	isConnected.Store(true)
	profSvc.onTunnelConnected()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		profs := profSvc.ListProfiles()
		if len(profs) == 1 && profs[0].ServerAddr == "fresh-vpn.example.com:56000" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	profs := profSvc.ListProfiles()
	if len(profs) != 1 || profs[0].ServerAddr != "fresh-vpn.example.com:56000" {
		t.Fatalf("expected offline-blocked subscription to auto-retry once VPN connected, got %+v", profs)
	}
}

func TestSubscriptionAutoUpdateAbortsCleanlyOnTunnelStartAndShutdown(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()

	var blockNext atomic.Bool
	inHandler := make(chan struct{}, 2)
	canceledByClient := make(chan struct{}, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if blockNext.Load() {
			select {
			case inHandler <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				select {
				case canceledByClient <- struct{}{}:
				default:
				}
				return
			case <-time.After(5 * time.Second):
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"subscriptionName":"SubC","version":1,"profiles":[{"name":"Keep","peer":"keep.example.com:56000","password":"pw1","hashes":["h1"],"workersPerHash":16}]}`))
	}))
	defer srv.Close()

	if _, err := profSvc.ImportSubscription(srv.URL+"/sub.json", ""); err != nil {
		t.Fatalf("initial import: %v", err)
	}

	// 1. Tunnel starts mid-fetch -> cancelInFlightAutoUpdate aborts HTTP immediately without writing state.
	blockNext.Store(true)
	runDone := make(chan int, 1)
	go func() {
		runDone <- profSvc.runStartupAutoUpdate(context.Background())
	}()
	select {
	case <-inHandler:
	case <-time.After(2 * time.Second):
		t.Fatal("mock subscription server never received startup request")
	}

	t0 := time.Now()
	profSvc.cancelInFlightAutoUpdate(1 * time.Second)
	if elapsed := time.Since(t0); elapsed > 700*time.Millisecond {
		t.Fatalf("cancelInFlightAutoUpdate took too long: %v", elapsed)
	}
	if updated := <-runDone; updated != 0 {
		t.Fatalf("expected 0 updated subscriptions after mid-fetch cancel, got %d", updated)
	}
	select {
	case <-canceledByClient:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected HTTP request context to be cancelled on tunnel start")
	}

	// 2. Shutdown mid-fetch -> StopAutoUpdate cancels root context and returns cleanly without hanging.
	profSvc.startAutoUpdateLifecycle(true, nil)
	select {
	case <-inHandler:
	case <-time.After(2 * time.Second):
		t.Fatal("lifecycle startup request did not reach server")
	}
	t1 := time.Now()
	profSvc.StopAutoUpdate()
	if elapsed := time.Since(t1); elapsed > 700*time.Millisecond {
		t.Fatalf("StopAutoUpdate hung during in-flight HTTP request: %v", elapsed)
	}
}

func TestSubscriptionAutoUpdateStartupRunsBeforeAutoConnect(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()

	var bodyMu sync.Mutex
	feed := `{"subscriptionName":"SubOrder","version":1,"profiles":[{"name":"OldSrv","peer":"old.example.com:56000","password":"pw1","hashes":["h1"],"workersPerHash":16}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		bodyMu.Lock()
		b := feed
		bodyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()

	if _, err := profSvc.ImportSubscription(srv.URL+"/sub.json", ""); err != nil {
		t.Fatalf("initial import: %v", err)
	}
	oldID := settingsSvc.GetSettings().ActiveProfileID
	if oldID == "" {
		t.Fatal("expected ActiveProfileID set after initial import")
	}

	bodyMu.Lock()
	feed = `{"subscriptionName":"SubOrder","version":1,"profiles":[{"name":"FreshSrv","peer":"fresh.example.com:56000","password":"pw2","hashes":["h1"],"workersPerHash":16}]}`
	bodyMu.Unlock()

	readyCh := make(chan string, 1)
	profSvc.startAutoUpdateLifecycle(true, func() {
		readyCh <- settingsSvc.GetSettings().ActiveProfileID
	})

	select {
	case newActiveID := <-readyCh:
		if newActiveID == "" || newActiveID == oldID {
			t.Fatalf("expected AutoConnect callback to see refreshed ActiveProfileID (not old %q), got %q", oldID, newActiveID)
		}
		p, ok := profSvc.GetProfile(newActiveID)
		if !ok || p.ServerAddr != "fresh.example.com:56000" {
			t.Fatalf("expected active profile before AutoConnect to be FreshSrv, got %+v (ok=%v)", p, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("AutoConnect callback never fired after startup sync")
	}
}
