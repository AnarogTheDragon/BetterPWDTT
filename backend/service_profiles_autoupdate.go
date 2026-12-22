package backend

import (
	"context"
	"errors"
	"time"
)

func (s *ProfilesService) setTunnelStateCheckers(isConnecting, isConnected func() bool) {
	s.autoMu.Lock()
	s.isTunnelTransitioning = isConnecting
	s.isTunnelConnected = isConnected
	s.autoMu.Unlock()
}

func (s *ProfilesService) setOnChanged(fn func()) {
	s.autoMu.Lock()
	s.onChanged = fn
	s.autoMu.Unlock()
}

func (s *ProfilesService) notifyChanged() {
	s.autoMu.Lock()
	fn := s.onChanged
	s.autoMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *ProfilesService) tunnelTransitioning() bool {
	s.autoMu.Lock()
	fn := s.isTunnelTransitioning
	s.autoMu.Unlock()
	return fn != nil && fn()
}

func (s *ProfilesService) tunnelConnected() bool {
	s.autoMu.Lock()
	fn := s.isTunnelConnected
	s.autoMu.Unlock()
	return fn != nil && fn()
}

// isShuttingDown reports whether ProfilesService shutdown has been initiated.
func (s *ProfilesService) isShuttingDown() bool {
	return s.shuttingDown.Load()
}

func (s *ProfilesService) checkAutoUpdateAllowed(ctx context.Context, autoMode bool) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if autoMode {
		// Pause auto-updates ONLY while shutting down or transitioning ("connecting").
		// Updating while "connected" is intentionally allowed so subscriptions blocked in Russia
		// can refresh seamlessly through the active VPN tunnel without disturbing the live session.
		if s.shuttingDown.Load() || s.tunnelTransitioning() {
			return context.Canceled
		}
	}
	return nil
}

func (s *ProfilesService) ensureAutoRootLocked() context.Context {
	if s.autoRootCtx == nil {
		s.autoRootCtx, s.autoRootCancel = context.WithCancel(context.Background())
	}
	if s.autoWakeCh == nil {
		s.autoWakeCh = make(chan struct{}, 1)
	}
	if s.lastAutoAttempt == nil {
		s.lastAutoAttempt = map[string]int64{}
	}
	if s.failedWhileDisconnected == nil {
		s.failedWhileDisconnected = map[string]bool{}
	}
	if s.autoTickEvery <= 0 {
		s.autoTickEvery = 1 * time.Minute
	}
	if s.autoDisconnectDelay <= 0 {
		s.autoDisconnectDelay = 2500 * time.Millisecond
	}
	return s.autoRootCtx
}

func (s *ProfilesService) effectiveSubLastTouch(sub Subscription) int64 {
	s.autoMu.Lock()
	lastAttempt := s.lastAutoAttempt[sub.ID]
	s.autoMu.Unlock()
	if lastAttempt > sub.UpdatedAt {
		return lastAttempt
	}
	return sub.UpdatedAt
}

// selectDueSubscriptions returns the deduplicated list of subscriptions that need an auto-update.
// When startupTrigger is true and SubAutoUpdateOnStartup is enabled, every subscription is returned
// once (even if its periodic interval has also elapsed, preventing double-updates at launch).
// When the VPN tunnel is connected, any subscription that previously failed while disconnected
// (for example, because its host is blocked in Russia without VPN) is also retried once through VPN.
func (s *ProfilesService) selectDueSubscriptions(nowUnix int64, startupTrigger bool) []Subscription {
	if s.settings == nil {
		return nil
	}
	st := s.settings.GetSettings()
	subs := s.ListSubscriptions()
	if len(subs) == 0 {
		return nil
	}
	intervalSec := int64(st.SubAutoUpdateIntervalHours) * 3600

	if startupTrigger && st.SubAutoUpdateOnStartup {
		return subs
	}

	connected := s.tunnelConnected()
	s.autoMu.Lock()
	retryOffline := make(map[string]bool, len(s.failedWhileDisconnected))
	for id, v := range s.failedWhileDisconnected {
		if v {
			retryOffline[id] = true
		}
	}
	s.autoMu.Unlock()

	var due []Subscription
	for _, sub := range subs {
		if connected && retryOffline[sub.ID] {
			due = append(due, sub)
			continue
		}
		if intervalSec <= 0 {
			continue
		}
		lastTouch := s.effectiveSubLastTouch(sub)
		if lastTouch <= 0 || nowUnix-lastTouch >= intervalSec {
			due = append(due, sub)
		}
	}
	return due
}

// runStartupAutoUpdate executes a single, deduplicated subscription refresh pass at app launch
// when startup auto-update is enabled or any subscription has exceeded the periodic interval.
// It skips cleanly if the app is shutting down, if the tunnel is connecting, or if a manual refresh is running.
func (s *ProfilesService) runStartupAutoUpdate(parentCtx context.Context) int {
	if s.shuttingDown.Load() || s.tunnelTransitioning() {
		return 0
	}
	due := s.selectDueSubscriptions(time.Now().Unix(), true)
	if len(due) == 0 {
		return 0
	}
	return s.runAutoUpdateBatch(parentCtx, due, "startup")
}

// startAutoUpdateLifecycle runs the optional startup sync (coordinated with AutoConnect when enabled)
// and then starts the single background periodic scheduler goroutine.
// Calling it multiple times is a safe no-op.
func (s *ProfilesService) startAutoUpdateLifecycle(autoConnect bool, onStartupComplete func()) {
	s.autoMu.Lock()
	if s.autoStarted || s.shuttingDown.Load() {
		s.autoMu.Unlock()
		return
	}
	rootCtx := s.ensureAutoRootLocked()
	s.autoStarted = true
	s.autoWg.Add(1)
	s.autoMu.Unlock()

	go func() {
		defer s.autoWg.Done()

		if autoConnect {
			// Finish startup subscription sync BEFORE AutoConnect starts (bounded at 12s)
			// so AutoConnect never races with subscription refresh and uses updated profiles.
			// If a subscription host is blocked in Russia without VPN, failedWhileDisconnected
			// ensures it is automatically retried once the VPN tunnel connects.
			sctx, scancel := context.WithTimeout(rootCtx, 12*time.Second)
			s.runStartupAutoUpdate(sctx)
			scancel()
			if !s.shuttingDown.Load() && rootCtx.Err() == nil && onStartupComplete != nil {
				onStartupComplete()
			}
		} else {
			// Brief settle delay so main window / UI initializes cleanly, cancellable immediately on quit.
			select {
			case <-time.After(1200 * time.Millisecond):
			case <-rootCtx.Done():
				return
			}
			if !s.shuttingDown.Load() && !s.tunnelTransitioning() {
				s.runStartupAutoUpdate(rootCtx)
			}
		}

		s.periodicAutoUpdateLoop(rootCtx)
	}()
}

func (s *ProfilesService) periodicAutoUpdateLoop(rootCtx context.Context) {
	s.autoMu.Lock()
	tickEvery := s.autoTickEvery
	settleDelay := s.autoDisconnectDelay
	wakeCh := s.autoWakeCh
	s.autoMu.Unlock()

	ticker := time.NewTicker(tickEvery)
	defer ticker.Stop()

	for {
		select {
		case <-rootCtx.Done():
			return
		case <-wakeCh:
			// Short settle window after tunnel state transition so routes stabilize cleanly.
			select {
			case <-time.After(settleDelay):
			case <-rootCtx.Done():
				return
			}
			trigger := "post-disconnect"
			if s.tunnelConnected() {
				trigger = "post-connect"
			}
			s.checkAndRunPeriodic(rootCtx, trigger)
		case <-ticker.C:
			s.checkAndRunPeriodic(rootCtx, "scheduled")
		}
	}
}

func (s *ProfilesService) checkAndRunPeriodic(rootCtx context.Context, trigger string) {
	if s.shuttingDown.Load() || rootCtx.Err() != nil {
		return
	}
	due := s.selectDueSubscriptions(time.Now().Unix(), false)
	if len(due) == 0 {
		s.autoMu.Lock()
		s.deferredWhileConnecting = false
		s.autoMu.Unlock()
		return
	}
	if s.tunnelTransitioning() {
		s.autoMu.Lock()
		s.deferredWhileConnecting = true
		shouldLog := !s.deferredLogged
		s.deferredLogged = true
		s.autoMu.Unlock()
		if shouldLog {
			AppLog("INFO", appTrf(
				"[SUBSCRIPTION] Auto-update paused while tunnel is connecting (%d subscription(s) waiting)",
				"[SUBSCRIPTION] Автообновление подписок приостановлено на время подключения туннеля (ожидает: %d)",
				len(due),
			))
		}
		return
	}

	s.autoMu.Lock()
	s.deferredWhileConnecting = false
	s.deferredLogged = false
	s.autoMu.Unlock()
	s.runAutoUpdateBatch(rootCtx, due, trigger)
}

func (s *ProfilesService) runAutoUpdateBatch(parentCtx context.Context, due []Subscription, reason string) int {
	if len(due) == 0 || s.shuttingDown.Load() || s.tunnelTransitioning() {
		return 0
	}
	if !s.refreshOpMu.TryLock() {
		AppLog("INFO", appTrf(
			"[SUBSCRIPTION] Skipping %s auto-update because another refresh is already in progress",
			"[SUBSCRIPTION] Пропуск автообновления (%s): другое обновление уже выполняется",
			reason,
		))
		return 0
	}
	defer s.refreshOpMu.Unlock()

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if s.shuttingDown.Load() || parentCtx.Err() != nil || s.tunnelTransitioning() {
		return 0
	}
	s.autoMu.Lock()
	rootCtx := s.ensureAutoRootLocked()
	if s.shuttingDown.Load() || rootCtx.Err() != nil || parentCtx.Err() != nil {
		s.autoMu.Unlock()
		return 0
	}
	runCtx, runCancel := context.WithCancel(parentCtx)
	doneCh := make(chan struct{})
	s.autoRunCancel = runCancel
	s.autoRunDone = doneCh
	s.autoMu.Unlock()

	// Link rootCtx cancellation to runCtx so StopAutoUpdate always aborts immediately.
	stopLink := context.AfterFunc(rootCtx, runCancel)
	defer func() {
		stopLink()
		runCancel()
		s.autoMu.Lock()
		if s.autoRunDone == doneCh {
			s.autoRunCancel = nil
			s.autoRunDone = nil
		}
		s.autoMu.Unlock()
		close(doneCh)
	}()

	AppLog("INFO", appTrf(
		"[SUBSCRIPTION] Starting %s auto-update for %d subscription(s)...",
		"[SUBSCRIPTION] Запуск автообновления (%s) для %d подписок...",
		reason, len(due),
	))

	updatedCount := 0
	for _, sub := range due {
		if runCtx.Err() != nil || s.shuttingDown.Load() || s.tunnelTransitioning() {
			AppLog("INFO", appTrf(
				"[SUBSCRIPTION] Cancelled %s auto-update before completing remaining subscription(s)",
				"[SUBSCRIPTION] Автообновление (%s) отменено до завершения оставшихся подписок",
				reason,
			))
			return updatedCount
		}
		attemptTs := time.Now().Unix()
		wasConnected := s.tunnelConnected()
		res, err := s.refreshSubscriptionLocked(runCtx, sub.ID, true)
		if err != nil {
			if errors.Is(err, context.Canceled) || runCtx.Err() != nil || s.shuttingDown.Load() || s.tunnelTransitioning() {
				AppLog("INFO", appTrf(
					"[SUBSCRIPTION] Aborted %s auto-update for %q safely (tunnel connecting or shutting down)",
					"[SUBSCRIPTION] Автообновление (%s) для %q безопасно прервано (подключение туннеля или завершение работы)",
					reason, sub.Name,
				))
				return updatedCount
			}
			// Record failed attempt timestamp so unreachable hosts wait the full interval instead of tight-looping.
			// If it failed while disconnected (e.g. blocked in Russia without VPN), mark it for one automatic retry once VPN connects.
			s.autoMu.Lock()
			s.lastAutoAttempt[sub.ID] = attemptTs
			if !wasConnected {
				if s.failedWhileDisconnected == nil {
					s.failedWhileDisconnected = map[string]bool{}
				}
				s.failedWhileDisconnected[sub.ID] = true
			} else {
				delete(s.failedWhileDisconnected, sub.ID)
			}
			s.autoMu.Unlock()
			AppLog("WARNING", appTrf(
				"[SUBSCRIPTION] Auto-update (%s) failed for %q: %v",
				"[SUBSCRIPTION] Ошибка автообновления (%s) для %q: %v",
				reason, sub.Name, err,
			))
			continue
		}
		s.autoMu.Lock()
		s.lastAutoAttempt[sub.ID] = time.Now().Unix()
		delete(s.failedWhileDisconnected, sub.ID)
		s.autoMu.Unlock()
		updatedCount++
		_ = res
	}
	return updatedCount
}

// cancelInFlightAutoUpdate immediately cancels any active background subscription HTTP fetch
// (without stopping the scheduler) and waits briefly for it to exit cleanly before Connect or manual actions.
func (s *ProfilesService) cancelInFlightAutoUpdate(waitTimeout time.Duration) {
	s.autoMu.Lock()
	cancel := s.autoRunCancel
	done := s.autoRunDone
	s.autoMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done == nil {
		return
	}
	if waitTimeout <= 0 {
		waitTimeout = 2 * time.Second
	}
	select {
	case <-done:
	case <-time.After(waitTimeout):
	}
}

func (s *ProfilesService) wakeSchedulerIfNeeded() {
	if s.shuttingDown.Load() {
		return
	}
	s.autoMu.Lock()
	s.deferredLogged = false
	shouldWake := s.deferredWhileConnecting
	wakeCh := s.autoWakeCh
	s.autoMu.Unlock()

	if !shouldWake && len(s.selectDueSubscriptions(time.Now().Unix(), false)) > 0 {
		shouldWake = true
	}
	if shouldWake && wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
}

// onTunnelConnected notifies the scheduler that the VPN tunnel is now up and routing traffic,
// allowing subscriptions paused during connect or blocked while disconnected to refresh over VPN.
func (s *ProfilesService) onTunnelConnected() {
	s.wakeSchedulerIfNeeded()
}

// onTunnelDisconnected notifies the scheduler that the tunnel is idle again so any
// auto-update paused during a failed connect attempt can run cleanly.
func (s *ProfilesService) onTunnelDisconnected() {
	s.wakeSchedulerIfNeeded()
}

// StopAutoUpdate permanently stops the background auto-update scheduler and aborts any
// in-flight HTTP request cleanly during application shutdown.
func (s *ProfilesService) StopAutoUpdate() {
	s.shuttingDown.Store(true)
	s.autoMu.Lock()
	runCancel := s.autoRunCancel
	rootCancel := s.autoRootCancel
	s.autoMu.Unlock()

	if runCancel != nil {
		runCancel()
	}
	if rootCancel != nil {
		rootCancel()
	}

	done := make(chan struct{})
	go func() {
		s.autoWg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

// ServiceShutdown integrates with Wails v3 service lifecycle to cleanly cancel background auto-updates on exit.
func (s *ProfilesService) ServiceShutdown() error {
	s.StopAutoUpdate()
	return nil
}
