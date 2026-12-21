package backend

import (
	"context"
	"strings"
	"time"
)

const (
	defaultDeadTunnelGrace        = 45 * time.Second
	defaultRecoveryHealthyReset   = 2 * time.Minute
	defaultMaxRecoveryAttempts    = 2
	defaultRecoverySettleDelay    = 800 * time.Millisecond
	defaultRecoveryConnectTimeout = 20 * time.Second
	sleepJumpDetectThreshold      = 15 * time.Second
)

func isRecoverableNetDiagVerdict(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "server_unreachable", "port_closed", "password_unknown", "password_expired", "password_deactivated", "no_reply":
		return true
	default:
		return false
	}
}

func profileEndpointChanged(before, after Profile) bool {
	if strings.TrimSpace(before.ServerAddr) != strings.TrimSpace(after.ServerAddr) {
		return true
	}
	if before.Password != after.Password {
		return true
	}
	if before.DirectPort != after.DirectPort || before.RawPort != after.RawPort {
		return true
	}
	if before.ModeOverride != after.ModeOverride || before.ObfsOverride != after.ObfsOverride || before.NoDTLSOverride != after.NoDTLSOverride {
		return true
	}
	if strings.Join(before.Hashes, ",") != strings.Join(after.Hashes, ",") {
		return true
	}
	return false
}

// selectRecoveryCandidate chooses the best server profile to reconnect to after a dead-tunnel recovery:
//  1. If the original server still exists in the subscription AND its settings changed (IP/port/password/overrides),
//     try the updated same server first.
//  2. If the profile belongs to a subscription and other untried sibling servers exist, fail over to the
//     next untried sibling in subscription order.
//  3. Otherwise, retry the original profile once if it still exists and has not been tried yet.
func selectRecoveryCandidate(orig Profile, allProfiles []Profile, tried map[string]bool) (Profile, string, bool) {
	if tried == nil {
		tried = map[string]bool{}
	}
	var updatedOrig *Profile
	for i := range allProfiles {
		if allProfiles[i].ID == orig.ID {
			p := allProfiles[i]
			updatedOrig = &p
			break
		}
	}

	if updatedOrig != nil && profileEndpointChanged(orig, *updatedOrig) && !tried["updated:"+updatedOrig.ID] {
		return *updatedOrig, "updated_same_server", true
	}

	if orig.SubscriptionID != "" {
		for _, p := range allProfiles {
			if p.SubscriptionID == orig.SubscriptionID && p.ID != orig.ID && !tried[p.ID] {
				return p, "subscription_failover", true
			}
		}
	}

	if updatedOrig != nil && !tried[updatedOrig.ID] {
		return *updatedOrig, "retry_same_server", true
	}
	return Profile{}, "", false
}

func (s *TunnelService) effectiveDeadTunnelGrace() time.Duration {
	s.recoveryMu.Lock()
	d := s.deadTunnelGrace
	s.recoveryMu.Unlock()
	if d <= 0 {
		return defaultDeadTunnelGrace
	}
	return d
}

func (s *TunnelService) effectiveRecoveryHealthyReset() time.Duration {
	s.recoveryMu.Lock()
	d := s.recoveryHealthyReset
	s.recoveryMu.Unlock()
	if d <= 0 {
		return defaultRecoveryHealthyReset
	}
	return d
}

func (s *TunnelService) effectiveRecoverySettleDelay() time.Duration {
	s.recoveryMu.Lock()
	d := s.recoverySettleDelay
	s.recoveryMu.Unlock()
	if d <= 0 {
		return defaultRecoverySettleDelay
	}
	return d
}

func (s *TunnelService) resetRecoveryBudget() {
	s.recoveryMu.Lock()
	s.recoveryAttempts = 0
	s.recoveryTriedIDs = nil
	s.recoveryInProgressConn = false
	s.recoveryMu.Unlock()
}

func (s *TunnelService) cancelRecovery() {
	s.recoveryMu.Lock()
	cancel := s.recoveryCancel
	s.recoveryCancel = nil
	s.recoveryActive = false
	s.recoveryInProgressConn = false
	s.recoveryMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *TunnelService) isRecoveryConn() bool {
	s.recoveryMu.Lock()
	v := s.recoveryInProgressConn
	s.recoveryMu.Unlock()
	return v
}

func emitTunnelNotice(level, msg string) {
	if strings.TrimSpace(msg) == "" {
		return
	}
	emitEvent("tunnel:notice", map[string]string{
		"level":   level,
		"message": msg,
	})
}

// triggerDeadTunnelRecovery safely tears down a dead tunnel to restore normal internet,
// refreshes the server's subscription (when present), and attempts automatic reconnection or
// failover within the strict maxRecoveryAttempts (2) budget.
func (s *TunnelService) triggerDeadTunnelRecovery(failedProfile Profile, trigger string) {
	if s.settings == nil || s.profiles == nil {
		return
	}
	if !s.settings.GetSettings().AutoRecoverDeadTunnel {
		return
	}
	if s.profiles.isShuttingDown() {
		return
	}

	s.recoveryMu.Lock()
	if s.recoveryActive {
		s.recoveryMu.Unlock()
		return
	}
	if s.recoveryAttempts >= defaultMaxRecoveryAttempts {
		s.recoveryInProgressConn = false
		s.recoveryMu.Unlock()
		s.finishRecoveryExhausted(failedProfile)
		return
	}
	s.recoveryActive = true
	s.recoveryAttempts++
	attemptNum := s.recoveryAttempts
	if s.recoveryTriedIDs == nil {
		s.recoveryTriedIDs = map[string]bool{}
	}
	// If this profile was already the target of an earlier failed recovery attempt, mark it tried now.
	if attemptNum > 1 && failedProfile.ID != "" {
		s.recoveryTriedIDs[failedProfile.ID] = true
		s.recoveryTriedIDs["updated:"+failedProfile.ID] = true
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.recoveryCancel = cancel
	s.recoveryMu.Unlock()

	defer func() {
		cancel()
		s.recoveryMu.Lock()
		s.recoveryActive = false
		if s.recoveryCancel != nil {
			s.recoveryCancel = nil
		}
		s.recoveryMu.Unlock()
	}()

	s.AppendLog("WARNING", appTrf(
		"[RECOVERY] Tunnel appears dead (%s) on %q (%s); starting automatic recovery attempt %d/%d",
		"[RECOVERY] Туннель перестал отвечать (%s) на %q (%s); запуск автовосстановления %d/%d",
		trigger, failedProfile.Name, failedProfile.ServerAddr, attemptNum, defaultMaxRecoveryAttempts,
	))
	emitTunnelNotice("warn", appTrf(
		"Server %q stopped responding. Closing dead tunnel and refreshing subscription (%d/%d)...",
		"Сервер %q перестал отвечать. Закрываем зависший туннель и обновляем подписку (%d/%d)...",
		failedProfile.Name, attemptNum, defaultMaxRecoveryAttempts,
	))

	// Step 1: Close dead tunnel FIRST so normal Windows internet is restored immediately.
	_ = s.disconnectInternal(true)

	settle := s.effectiveRecoverySettleDelay()
	select {
	case <-time.After(settle):
	case <-ctx.Done():
		return
	}
	if ctx.Err() != nil || s.profiles.isShuttingDown() {
		return
	}

	// Step 2: Refresh subscription (if the dead profile came from a subscription) now that internet is unlocked.
	if failedProfile.SubscriptionID != "" && attemptNum == 1 {
		s.AppendLog("INFO", appTrf(
			"[RECOVERY] Refreshing subscription id=%s after closing dead tunnel...",
			"[RECOVERY] Обновление подписки id=%s после закрытия зависшего туннеля...",
			failedProfile.SubscriptionID,
		))
		res, err := s.profiles.RefreshSubscription(failedProfile.SubscriptionID)
		if err != nil {
			s.AppendLog("WARNING", appTrf(
				"[RECOVERY] Subscription refresh failed: %v (continuing with saved profiles)",
				"[RECOVERY] Не удалось обновить подписку: %v (пробуем сохранённые профили)",
				err,
			))
		} else {
			s.AppendLog("INFO", appTrf(
				"[RECOVERY] Subscription refreshed: added=%d updated=%d removed=%d",
				"[RECOVERY] Подписка обновлена: добавлено=%d обновлено=%d удалено=%d",
				res.Added, res.Updated, res.Removed,
			))
		}
	}
	if ctx.Err() != nil || s.profiles.isShuttingDown() {
		return
	}

	// Step 3: Select the best candidate (updated same server first, else sibling failover, else single retry).
	allProfiles := s.profiles.ListProfiles()
	s.recoveryMu.Lock()
	triedCopy := make(map[string]bool, len(s.recoveryTriedIDs))
	for k, v := range s.recoveryTriedIDs {
		triedCopy[k] = v
	}
	s.recoveryMu.Unlock()

	candidate, reason, ok := selectRecoveryCandidate(failedProfile, allProfiles, triedCopy)
	if !ok {
		s.finishRecoveryExhausted(failedProfile)
		return
	}

	s.recoveryMu.Lock()
	if reason == "updated_same_server" {
		s.recoveryTriedIDs["updated:"+candidate.ID] = true
	}
	s.recoveryTriedIDs[candidate.ID] = true
	s.recoveryInProgressConn = true
	s.recoveryOrigProfile = candidate
	connectFn := s.recoveryConnectFn
	s.recoveryMu.Unlock()

	_ = s.settings.SetActiveSelection(candidate.ID, candidate.GroupID)
	s.AppendLog("INFO", appTrf(
		"[RECOVERY] Reconnecting via %q (%s, reason=%s, attempt=%d/%d)",
		"[RECOVERY] Переподключение к %q (%s, причина=%s, попытка=%d/%d)",
		candidate.Name, candidate.ServerAddr, reason, attemptNum, defaultMaxRecoveryAttempts,
	))
	emitTunnelNotice("info", appTrf(
		"Reconnecting automatically to %q (%d/%d)...",
		"Автоматическое переподключение к %q (%d/%d)...",
		candidate.Name, attemptNum, defaultMaxRecoveryAttempts,
	))

	var connErr error
	if connectFn != nil {
		connErr = connectFn(candidate.ID)
	} else {
		connErr = s.connectInternal(candidate.ID, true)
	}
	if connErr != nil {
		s.AppendLog("ERROR", appTrf(
			"[RECOVERY] Reconnect attempt %d/%d to %q failed: %v",
			"[RECOVERY] Попытка восстановления %d/%d (%q) не удалась: %v",
			attemptNum, defaultMaxRecoveryAttempts, candidate.Name, connErr,
		))
		// Release recoveryActive before checking whether another failover attempt remains.
		s.recoveryMu.Lock()
		s.recoveryActive = false
		s.recoveryCancel = nil
		canRetry := s.recoveryAttempts < defaultMaxRecoveryAttempts && !s.profiles.isShuttingDown()
		s.recoveryMu.Unlock()
		if canRetry && ctx.Err() == nil {
			go s.triggerDeadTunnelRecovery(candidate, "recovery_connect_error")
		} else if ctx.Err() == nil {
			s.finishRecoveryExhausted(candidate)
		}
	}
}

func (s *TunnelService) finishRecoveryExhausted(lastProfile Profile) {
	s.recoveryMu.Lock()
	attempts := s.recoveryAttempts
	s.recoveryInProgressConn = false
	s.recoveryMu.Unlock()

	_ = s.disconnectInternal(true)
	errMsg := appTrf(
		"Server %q stopped responding. Automatic recovery closed the dead tunnel and tried %d reconnect attempt(s); internet is now unlocked. Pick a working server and click Connect.",
		"Сервер %q перестал отвечать. Автовосстановление закрыло зависший туннель и выполнило %d попыт. переподключения; обычный интернет разблокирован. Выберите рабочий сервер и нажмите Подключить.",
		lastProfile.Name, attempts,
	)
	s.AppendLog("ERROR", "[RECOVERY] "+errMsg)
	s.mu.Lock()
	if s.status.State == "disconnected" || s.status.State == "error" {
		s.status.State = "error"
		s.status.Error = errMsg
	}
	snap := s.status
	s.mu.Unlock()
	emitEvent("tunnel:state", snap)
	emitTunnelNotice("err", errMsg)
}
