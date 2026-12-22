package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"betterpwdtt/core"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// TunnelStatus describes the live state and metrics of the VPN/Proxy session.
type TunnelStatus struct {
	State            string `json:"state"` // "disconnected" | "connecting" | "connected" | "error"
	ProfileID        string `json:"profileId"`
	ProfileName      string `json:"profileName"`
	ServerAddr       string `json:"serverAddr"`
	Mode             string `json:"mode"`
	VkAuthMode       string `json:"vkAuthMode"`
	ActiveWorkers    int32  `json:"activeWorkers"`
	BytesUp          int64  `json:"bytesUp"`
	BytesDown        int64  `json:"bytesDown"`
	UpBps            int64  `json:"upBps"`
	DownBps          int64  `json:"downBps"`
	ConnectedSince   int64  `json:"connectedSince"`
	SocksAddr        string `json:"socksAddr,omitempty"`
	Error            string `json:"error,omitempty"`
	PendingReconnect bool   `json:"pendingReconnect,omitempty"`
}

// LogEntry holds one structured log message emitted by core or backend.
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

const (
	maxRAMLogEntries      = 20000
	maxUILogEntries       = 2000
	defaultConnectTimeout = 15 * time.Second
)

// TunnelService manages core.Core, Windows Wintun/routes, system SOCKS proxy, logs, and stats.
type TunnelService struct {
	mu           sync.Mutex
	disconnectMu sync.Mutex
	settings     *SettingsService
	profiles     *ProfilesService
	auth         *AuthService
	tun          *WindowsTunManager

	activeCore       *core.Core
	status           TunnelStatus
	sessionCtx       context.Context
	sessionCancel    context.CancelFunc
	connectAttemptID uint64
	connectTimer     *time.Timer
	connectTimeout   time.Duration

	// Immutable snapshot of the active/connecting tunnel session so live settings edits
	// or subscription updates never disturb or crash a running tunnel.
	hasSessionSnapshot bool
	runningProfile     Profile
	runningSettings    Settings

	logsMu       sync.Mutex
	logs         []LogEntry
	logsFlushIdx int
	flushMu      sync.Mutex

	prevStatsAt time.Time
	prevUp      int64
	prevDown    int64

	// Dead-tunnel watchdog & automatic subscription recovery state.
	recoveryMu             sync.Mutex
	recoveryActive         bool
	recoveryCancel         context.CancelFunc
	recoveryAttempts       int
	recoveryTriedIDs       map[string]bool
	recoveryOrigProfile    Profile
	recoveryInProgressConn bool
	deadTunnelGrace        time.Duration
	recoveryHealthyReset   time.Duration
	recoverySettleDelay    time.Duration
	recoveryConnectFn      func(profileID string) error
}

func NewTunnelService(settings *SettingsService, profiles *ProfilesService, auth *AuthService) *TunnelService {
	svc := &TunnelService{
		settings: settings,
		profiles: profiles,
		auth:     auth,
		tun:      NewWindowsTunManager(),
		status:   TunnelStatus{State: "disconnected"},
	}
	sink := func(level, msg string) {
		svc.AppendLog(level, msg)
	}
	core.SetVerboseLogSink(sink)
	SetAppLogSink(sink)
	if settings != nil {
		settings.setTunnelActiveChecker(svc.IsActive)
		settings.setOnChanged(svc.refreshPendingReconnectStatus)
	}
	if profiles != nil {
		profiles.setTunnelStateCheckers(svc.IsConnecting, svc.IsConnected)
		profiles.setOnChanged(svc.refreshPendingReconnectStatus)
	}
	return svc
}

func (s *TunnelService) ServiceStartup(_ context.Context, _ application.ServiceOptions) error {
	_, _ = EnsureAppDirs()
	sink := func(level, msg string) {
		s.AppendLog(level, msg)
	}
	core.SetVerboseLogSink(sink)
	SetAppLogSink(sink)
	var debugOn, autoConnect bool
	var activeProfileID string
	if s.settings != nil {
		st := s.settings.GetSettings()
		debugOn = st.VerboseLogs
		autoConnect = st.AutoConnect
		activeProfileID = st.ActiveProfileID
		core.SetVerboseLogging(debugOn)
	}
	s.AppendLog("INFO", appTrf("[APP] ServiceStartup initialized (debug=%v, autoConnect=%v)", "[APP] Инициализация ServiceStartup (debug=%v, autoConnect=%v)", debugOn, autoConnect))
	s.CleanupDirtySession("startup")

	if s.profiles != nil {
		if autoConnect && activeProfileID != "" {
			s.AppendLog("INFO", appTrf("[TUNNEL] Auto-connect scheduled for active profile id=%s", "[TUNNEL] Запланировано автоподключение для активного профиля id=%s", activeProfileID))
		}
		s.profiles.startAutoUpdateLifecycle(autoConnect && activeProfileID != "", func() {
			pid := activeProfileID
			if s.settings != nil {
				if freshID := s.settings.GetSettings().ActiveProfileID; freshID != "" {
					pid = freshID
				}
			}
			if pid != "" {
				_ = s.Connect(pid)
			}
		})
	} else if autoConnect && activeProfileID != "" {
		s.AppendLog("INFO", appTrf("[TUNNEL] Auto-connect scheduled for active profile id=%s", "[TUNNEL] Запланировано автоподключение для активного профиля id=%s", activeProfileID))
		go func(pid string) {
			time.Sleep(1500 * time.Millisecond)
			_ = s.Connect(pid)
		}(activeProfileID)
	}
	return nil
}

func (s *TunnelService) ServiceShutdown() error {
	return s.Disconnect()
}

func (s *TunnelService) AppendLog(level, msg string) {
	normLevel, normMsg := normalizeLogLevelAndMsg(level, msg)
	if normMsg == "" {
		return
	}
	entry := LogEntry{
		Time:    time.Now().Format("15:04:05.000"),
		Level:   normLevel,
		Message: normMsg,
	}
	s.logsMu.Lock()
	s.logs = append(s.logs, entry)
	if len(s.logs) > maxRAMLogEntries {
		drop := len(s.logs) - maxRAMLogEntries
		s.logs = s.logs[drop:]
		if s.logsFlushIdx >= drop {
			s.logsFlushIdx -= drop
		} else {
			s.logsFlushIdx = 0
		}
	}
	s.logsMu.Unlock()

	emitEvent("tunnel:log", entry)
}

func (s *TunnelService) GetLogs() []LogEntry {
	s.logsMu.Lock()
	defer s.logsMu.Unlock()
	if len(s.logs) <= maxUILogEntries {
		return append([]LogEntry(nil), s.logs...)
	}
	return append([]LogEntry(nil), s.logs[len(s.logs)-maxUILogEntries:]...)
}

func (s *TunnelService) ClearLogs() {
	s.logsMu.Lock()
	s.logs = nil
	s.logsFlushIdx = 0
	s.logsMu.Unlock()
	emitEvent("tunnel:logs_cleared", true)
}

// FlushDebugLogsOnShutdown persists all RAM-buffered logs to disk ONLY when Debug mode is enabled.
// When Debug mode is disabled, nothing is written to disk (preserving SSD lifetime).
// The written filename uses the shutdown write timestamp (day, month, year, hour, and minutes).
func (s *TunnelService) FlushDebugLogsOnShutdown() (string, error) {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	debugOn := s.settings != nil && s.settings.GetSettings().VerboseLogs
	if !debugOn {
		return "", nil
	}

	s.logsMu.Lock()
	if s.logsFlushIdx >= len(s.logs) {
		s.logsMu.Unlock()
		return "", nil
	}
	pending := append([]LogEntry(nil), s.logs[s.logsFlushIdx:]...)
	startIdx := s.logsFlushIdx
	s.logsFlushIdx = len(s.logs)
	s.logsMu.Unlock()

	if len(pending) == 0 {
		return "", nil
	}

	logsDir, err := EnsureLogsDir()
	if err != nil {
		return "", err
	}

	now := time.Now()
	fileName := fmt.Sprintf("betterpwdtt-%s.log", now.Format("02-01-2006_15-04"))
	outPath := filepath.Join(logsDir, fileName)

	var buf strings.Builder
	if startIdx == 0 {
		buf.WriteString(fmt.Sprintf("=== BetterPWDTT v%s Debug Log (%s) ===\n", AppVersion, now.Format("02-01-2006 15:04:05")))
	}
	for _, entry := range pending {
		buf.WriteString(fmt.Sprintf("[%s] [%s] %s\n", entry.Time, entry.Level, redactSecrets(entry.Message)))
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("open debug log file %s: %w", outPath, err)
	}
	if _, err := f.WriteString(buf.String()); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write debug log file %s: %w", outPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("sync debug log file %s: %w", outPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close debug log file %s: %w", outPath, err)
	}
	return outPath, nil
}

func (s *TunnelService) GetStatus() TunnelStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// IsActive reports whether the tunnel is currently connecting or connected.
func (s *TunnelService) IsActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.State == "connected" || s.status.State == "connecting"
}

// IsConnecting reports whether the tunnel is currently in the transitional connecting phase.
func (s *TunnelService) IsConnecting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.State == "connecting"
}

// IsConnected reports whether the tunnel is fully established and carrying traffic.
func (s *TunnelService) IsConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.State == "connected"
}

func cloneSettings(st Settings) Settings {
	cp := st
	if len(st.DNSFallback) > 0 {
		cp.DNSFallback = append([]string(nil), st.DNSFallback...)
	}
	return cp
}

func cloneProfile(p Profile) Profile {
	cp := p
	if len(p.Hashes) > 0 {
		cp.Hashes = append([]string(nil), p.Hashes...)
	}
	return cp
}

// tunnelSettingsDiffer returns true only when settings that affect the live VPN/proxy tunnel,
// protocol, DNS, SOCKS, or split-routing differ between two snapshots. Non-tunnel settings
// (theme, language, tray, autostart, debug logs, auto-scroll, subscription auto-update,
// update checker, connect timeout, dead-tunnel auto-recovery) apply immediately without reconnect.
func tunnelSettingsDiffer(running, current Settings) bool {
	if running.Mode != current.Mode ||
		running.NoDTLS != current.NoDTLS ||
		running.ObfsMode != current.ObfsMode ||
		running.TurnTransport != current.TurnTransport ||
		strings.TrimSpace(running.TurnHosts) != strings.TrimSpace(current.TurnHosts) ||
		strings.TrimSpace(running.TurnPort) != strings.TrimSpace(current.TurnPort) ||
		running.VkAuthMode != current.VkAuthMode ||
		running.VkAnonPath != current.VkAnonPath ||
		running.CaptchaMode != current.CaptchaMode ||
		running.Workers != current.Workers ||
		running.AccountPerHash != current.AccountPerHash ||
		strings.TrimSpace(running.GoDNS) != strings.TrimSpace(current.GoDNS) ||
		strings.Join(running.DNSFallback, ",") != strings.Join(current.DNSFallback, ",") ||
		strings.TrimSpace(running.CustomDNS) != strings.TrimSpace(current.CustomDNS) ||
		running.BlockOutsideDNS != current.BlockOutsideDNS ||
		strings.TrimSpace(running.SocksAddr) != strings.TrimSpace(current.SocksAddr) ||
		running.SocksAuth != current.SocksAuth ||
		running.SocksUser != current.SocksUser ||
		running.SocksPass != current.SocksPass ||
		running.SetSystemProxy != current.SetSystemProxy ||
		running.DiagAuto != current.DiagAuto ||
		running.DefaultDirectPort != current.DefaultDirectPort ||
		running.DefaultRawPort != current.DefaultRawPort ||
		running.BypassMode != current.BypassMode ||
		running.BypassRules != current.BypassRules ||
		running.WhitelistRules != current.WhitelistRules ||
		running.BypassRuGeoIP != current.BypassRuGeoIP {
		return true
	}
	return false
}

func profileTunnelConfigDiffers(running, current Profile) bool {
	if profileEndpointChanged(running, current) {
		return true
	}
	if running.Workers != current.Workers || running.DiagKey != current.DiagKey {
		return true
	}
	return false
}

// refreshPendingReconnectStatus checks whether saved tunnel/routing/profile configuration has
// diverged from the running tunnel's immutable snapshot and emits tunnel:state if changed.
func (s *TunnelService) refreshPendingReconnectStatus() {
	s.mu.Lock()
	if !s.hasSessionSnapshot || (s.status.State != "connected" && s.status.State != "connecting") {
		s.mu.Unlock()
		return
	}
	runningSt := cloneSettings(s.runningSettings)
	runningProf := cloneProfile(s.runningProfile)
	prevPending := s.status.PendingReconnect
	s.mu.Unlock()

	pending := false
	if s.settings != nil {
		liveSt := s.settings.GetSettings()
		if tunnelSettingsDiffer(runningSt, liveSt) {
			pending = true
		} else if liveSt.ActiveProfileID != "" && liveSt.ActiveProfileID != runningProf.ID {
			pending = true
		}
	}
	if !pending && s.profiles != nil && runningProf.ID != "" {
		curProf, ok := s.profiles.GetProfile(runningProf.ID)
		if !ok || profileTunnelConfigDiffers(runningProf, curProf) {
			pending = true
		}
	}

	s.mu.Lock()
	if !s.hasSessionSnapshot || (s.status.State != "connected" && s.status.State != "connecting") {
		s.mu.Unlock()
		return
	}
	if s.status.PendingReconnect == pending && prevPending == pending {
		s.mu.Unlock()
		return
	}
	s.status.PendingReconnect = pending
	snap := s.status
	s.mu.Unlock()
	emitEvent("tunnel:state", snap)
}

func (s *TunnelService) Connect(profileID string) error {
	s.cancelRecovery()
	s.resetRecoveryBudget()
	return s.connectInternal(profileID, false)
}

func (s *TunnelService) connectInternal(profileID string, isRecovery bool) error {
	if s.profiles == nil || s.settings == nil {
		return errors.New("services not initialized")
	}
	// Abort any in-flight background subscription auto-update cleanly before reading profile state or touching Wintun.
	s.profiles.cancelInFlightAutoUpdate(2 * time.Second)
	st := s.settings.GetSettings()
	core.SetLogLanguage(st.Language)
	core.SetVerboseLogging(st.VerboseLogs)
	if strings.TrimSpace(profileID) == "" {
		profileID = st.ActiveProfileID
	}
	p, ok := s.profiles.GetProfile(profileID)
	if !ok {
		return errors.New("select or import a server profile first")
	}

	_ = s.disconnectInternal(isRecovery)
	_ = s.settings.SetActiveSelection(p.ID, p.GroupID)

	stSnap := cloneSettings(st)
	pSnap := cloneProfile(p)
	mode, obfs, noDTLS, workers := resolveEffectiveProfileConfig(stSnap, pSnap)
	ep := resolveTargetEndpoints(stSnap, pSnap, mode, noDTLS)
	peerAddr := ep.PeerAddr

	s.mu.Lock()
	s.hasSessionSnapshot = true
	s.runningProfile = pSnap
	s.runningSettings = stSnap
	s.prevStatsAt = time.Now()
	s.prevUp = 0
	s.prevDown = 0
	s.connectAttemptID++
	attemptID := s.connectAttemptID
	if s.connectTimer != nil {
		s.connectTimer.Stop()
		s.connectTimer = nil
	}
	if stSnap.ConnectTimeoutEnabled || isRecovery {
		timeout := s.connectTimeout
		if timeout <= 0 {
			if isRecovery && !stSnap.ConnectTimeoutEnabled {
				timeout = defaultRecoveryConnectTimeout
			} else {
				timeout = defaultConnectTimeout
			}
		}
		s.connectTimer = time.AfterFunc(timeout, func() {
			s.handleConnectTimeout(attemptID, timeout)
		})
	}
	s.status = TunnelStatus{
		State:            "connecting",
		ProfileID:        pSnap.ID,
		ProfileName:      pSnap.Name,
		ServerAddr:       peerAddr,
		Mode:             mode,
		VkAuthMode:       stSnap.VkAuthMode,
		SocksAddr:        stSnap.SocksAddr,
		PendingReconnect: false,
	}
	s.mu.Unlock()
	emitEvent("tunnel:state", s.GetStatus())
	ruGeoIPActive := stSnap.BypassMode == "exclude" && stSnap.BypassRuGeoIP
	s.AppendLog("INFO", appTrf("[TUNNEL] Connecting profile %q (%s) listener=%s portSrc=%s ports=[dtls=%d direct=%d raw=%d] mode=%s vkAuth=%s obfs=%s turn=%s noDTLS=%v goDns=%s workers=%d bypass=%s ruGeoIp=%v blockOutsideDns=%v connectTimeout=%v",
		"[TUNNEL] Подключение профиля %q (%s) listener=%s portSrc=%s ports=[dtls=%d direct=%d raw=%d] mode=%s vkAuth=%s obfs=%s turn=%s noDTLS=%v goDns=%s workers=%d bypass=%s ruGeoIp=%v blockOutsideDns=%v connectTimeout=%v",
		pSnap.Name, peerAddr, ep.Listener, ep.PortSource, ep.DTLSPort, ep.DirectPort, ep.RawPort, mode, stSnap.VkAuthMode, obfs, stSnap.TurnTransport, noDTLS, stSnap.GoDNS, workers, stSnap.BypassMode, ruGeoIPActive, stSnap.BlockOutsideDNS, stSnap.ConnectTimeoutEnabled))

	dnsFallback := effectiveDNSFallback(stSnap.DNSFallback)

	bypassCtx, bypassCancel := context.WithTimeout(context.Background(), 20*time.Second)
	var bypassCIDRs []string
	activeRules := stSnap.ActiveRoutingRules()
	if stSnap.BypassMode != "all" && strings.TrimSpace(activeRules) != "" {
		bRes := BuildBypassCIDRsWithOptions(bypassCtx, activeRules, stSnap.GoDNS, dnsFallback, stSnap.BypassMode == "whitelist")
		bypassCIDRs = bRes.CIDRs
		s.AppendLog("INFO", appTrf("[TUNNEL] Bypass (%s): %d CIDR(s) resolved", "[TUNNEL] Обход (%s): резолвлено %d CIDR", stSnap.BypassMode, len(bypassCIDRs)))
		if len(bRes.Unresolved) > 0 {
			s.AppendLog("WARNING", appTr("Failed to resolve bypass domains: ", "Не удалось резолвить bypass домены: ")+strings.Join(bRes.Unresolved, ", "))
		}
	} else {
		s.AppendLog("INFO", appTrf("[TUNNEL] Bypass (%s, ruGeoIp=%v): custom domain resolution skipped", "[TUNNEL] Обход (%s, ruGeoIp=%v): резолв пользовательских доменов не требуется", stSnap.BypassMode, ruGeoIPActive))
	}
	bypassCancel()

	diagPorts := ep.diagPortsMap()

	coreInst := core.New(core.Config{
		PeerAddr:       peerAddr,
		Password:       pSnap.Password,
		Hashes:         append([]string(nil), pSnap.Hashes...),
		DeviceID:       GetOrCreateDeviceID(),
		Workers:        workers,
		AccountPerHash: stSnap.AccountPerHash,
		Mode:           mode,
		NoDTLS:         noDTLS,
		ObfsMode:       obfs,
		TurnTransport:  stSnap.TurnTransport,
		TurnHosts:      core.ParseTurnHosts(stSnap.TurnHosts),
		TurnPort:       stSnap.TurnPort,
		VkAuthMode:     stSnap.VkAuthMode,
		VkAnonPath:     stSnap.VkAnonPath,
		CaptchaMode:    stSnap.CaptchaMode,
		GoDNS:          stSnap.GoDNS,
		DNSFallback:    dnsFallback,
		TunnelDNS:      stSnap.CustomDNS,
		TeamsCachePath: filepath.Join(ConfigDir(), "teams_creds.json"),
		ProfileDir:     ConfigDir(),
		DiagKey:        pSnap.DiagKey,
		DiagPorts:      diagPorts,
		DiagAuto:       stSnap.DiagAuto,
		SocksAddr:      stSnap.SocksAddr,
		SocksAuth:      stSnap.SocksAuth,
		SocksUser:      stSnap.SocksUser,
		SocksPass:      stSnap.SocksPass,
	})

	s.CleanupDirtySession("pre-connect")
	physGW, _ := DiscoverWindowsDNSAndGateway()
	var socksGuardAddr string
	if mode == "socks" {
		socksGuardAddr = stSnap.SocksAddr
	}
	_ = writeActiveSessionGuard(activeSessionState{
		Mode:            mode,
		Gateway:         physGW,
		Iface:           wintunAdapterName,
		SocksProxy:      socksGuardAddr,
		ExcludeCIDRs:    append([]string(nil), bypassCIDRs...),
		RuGeoIPExcluded: ruGeoIPActive,
	})

	eventsCh, err := coreInst.Start()
	if err != nil {
		clearActiveSessionGuard()
		s.AppendLog("ERROR", appTrf("[TUNNEL] Core start failed: %v", "[TUNNEL] Не удалось запустить ядро туннеля: %v", err))
		s.mu.Lock()
		s.hasSessionSnapshot = false
		s.runningProfile = Profile{}
		s.runningSettings = Settings{}
		s.status.State = "error"
		s.status.Error = err.Error()
		s.status.PendingReconnect = false
		s.mu.Unlock()
		emitEvent("tunnel:state", s.GetStatus())
		return err
	}

	sessCtx, sessCancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.activeCore = coreInst
	s.sessionCtx = sessCtx
	s.sessionCancel = sessCancel
	s.mu.Unlock()

	if stSnap.BypassMode == "exclude" && HasDomainBypassRules(stSnap.BypassRules) {
		go s.domainBypassRefreshLoop(sessCtx, stSnap)
	}

	go s.eventPumpLoop(coreInst, eventsCh, pSnap, stSnap, bypassCIDRs, stSnap.BypassMode == "whitelist")
	return nil
}

func (s *TunnelService) domainBypassRefreshLoop(ctx context.Context, st Settings) {
	t := time.NewTicker(20 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ClearBypassResolveCache()
			rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			bRes := BuildBypassCIDRsWithOptions(rctx, st.BypassRules, st.GoDNS, effectiveDNSFallback(st.DNSFallback), false)
			cancel()
			if len(bRes.CIDRs) > 0 {
				var ips []string
				for _, c := range bRes.CIDRs {
					if strings.HasSuffix(c, "/32") {
						ips = append(ips, strings.TrimSuffix(c, "/32"))
					}
				}
				if len(ips) > 0 {
					s.tun.AddDynamicExcludeIPs(ips)
				}
			}
		}
	}
}

func (s *TunnelService) eventPumpLoop(
	coreInst *core.Core,
	eventsCh <-chan core.Event,
	p Profile,
	st Settings,
	bypassCIDRs []string,
	whitelist bool,
) {
	serverHost := serverHostFromAddr(p.ServerAddr)
	var serverBypassIPs []string
	if ip := net.ParseIP(serverHost); ip != nil && ip.To4() != nil {
		serverBypassIPs = append(serverBypassIPs, ip.String())
	} else if addrs, err := net.LookupHost(serverHost); err == nil {
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
				serverBypassIPs = append(serverBypassIPs, ip.String())
			}
		}
	}

	var recoveryFired bool
	defer func() {
		s.tun.Teardown()
		if st.SetSystemProxy {
			_ = SetWindowsSystemProxy(false, "")
		}
		if s.auth != nil {
			s.auth.CancelPendingChallenges()
			s.auth.InstallDefaultHooks()
		}
		s.mu.Lock()
		isCurrent := s.activeCore == coreInst
		if isCurrent {
			s.activeCore = nil
			s.hasSessionSnapshot = false
			s.runningProfile = Profile{}
			s.runningSettings = Settings{}
			if s.sessionCancel != nil {
				s.sessionCancel()
				s.sessionCancel = nil
			}
			s.status.State = "disconnected"
			s.status.ActiveWorkers = 0
			s.status.UpBps = 0
			s.status.DownBps = 0
			s.status.PendingReconnect = false
		}
		s.mu.Unlock()
		if isCurrent {
			emitEvent("tunnel:state", s.GetStatus())
			if s.profiles != nil && !recoveryFired {
				s.profiles.onTunnelDisconnected()
			}
		}
	}()

	grace := s.effectiveDeadTunnelGrace()
	healthyReset := s.effectiveRecoveryHealthyReset()
	tickInterval := 2 * time.Second
	if grace/4 < tickInterval && grace >= 80*time.Millisecond {
		tickInterval = grace / 4
	}
	watchTicker := time.NewTicker(tickInterval)
	defer watchTicker.Stop()

	var (
		hadWorkersOnce   bool
		curActiveWorkers int32
		zeroWorkersSince time.Time
		healthySince     time.Time
		lastTickAt       = time.Now()
	)

	for {
		var ev core.Event
		var ok bool
		select {
		case ev, ok = <-eventsCh:
			if !ok {
				return
			}
		case now := <-watchTicker.C:
			// Detect OS sleep/hibernate clock jump so we grant a fresh grace period after resume.
			if now.Sub(lastTickAt) > sleepJumpDetectThreshold {
				zeroWorkersSince = time.Time{}
				healthySince = time.Time{}
			}
			lastTickAt = now
			if !recoveryFired && s.autoRecoverEnabled(st) && hadWorkersOnce && curActiveWorkers == 0 && !zeroWorkersSince.IsZero() && now.Sub(zeroWorkersSince) >= grace && s.GetStatus().State == "connected" {
				recoveryFired = true
				go s.triggerDeadTunnelRecovery(p, "dead_workers_timeout")
			}
			if hadWorkersOnce && curActiveWorkers > 0 && !healthySince.IsZero() && now.Sub(healthySince) >= healthyReset {
				s.resetRecoveryBudget()
				healthySince = time.Time{}
			}
			continue
		}

		switch ev.Type {
		case core.EventLog:
			s.AppendLog(ev.Level, ev.Message)

		case core.EventError:
			s.AppendLog("ERROR", ev.Message)
			s.mu.Lock()
			s.status.Error = ev.Message
			s.mu.Unlock()
			emitEvent("tunnel:state", s.GetStatus())

		case core.EventDiag:
			if ev.Diag != nil {
				emitEvent("diag:event", *ev.Diag)
				if !recoveryFired && s.autoRecoverEnabled(st) && ev.Diag.Ev == "verdict" && hadWorkersOnce && curActiveWorkers == 0 && isRecoverableNetDiagVerdict(ev.Diag.Code) && s.GetStatus().State == "connected" {
					recoveryFired = true
					go s.triggerDeadTunnelRecovery(p, "netdiag:"+ev.Diag.Code)
				}
			}

		case core.EventStats:
			now := time.Now()
			curActiveWorkers = ev.Active
			if ev.Active > 0 {
				hadWorkersOnce = true
				zeroWorkersSince = time.Time{}
				if healthySince.IsZero() {
					healthySince = now
				} else if now.Sub(healthySince) >= healthyReset {
					s.resetRecoveryBudget()
					healthySince = time.Time{}
				}
			} else if hadWorkersOnce {
				healthySince = time.Time{}
				if zeroWorkersSince.IsZero() {
					zeroWorkersSince = now
				}
			}
			s.mu.Lock()
			dt := now.Sub(s.prevStatsAt).Seconds()
			if dt >= 0.25 {
				s.status.UpBps = int64(float64(ev.BytesUp-s.prevUp) / dt)
				s.status.DownBps = int64(float64(ev.BytesDown-s.prevDown) / dt)
				if s.status.UpBps < 0 {
					s.status.UpBps = 0
				}
				if s.status.DownBps < 0 {
					s.status.DownBps = 0
				}
				s.prevUp = ev.BytesUp
				s.prevDown = ev.BytesDown
				s.prevStatsAt = now
			}
			s.status.ActiveWorkers = ev.Active
			s.status.BytesUp = ev.BytesUp
			s.status.BytesDown = ev.BytesDown
			snap := s.status
			s.mu.Unlock()
			emitEvent("tunnel:stats", snap)

		case core.EventEvent:
			switch ev.Name {
			case "wg_config":
				turnAndServer := append([]string{}, ev.TurnIPs...)
				turnAndServer = append(turnAndServer, serverBypassIPs...)
				tunOpts := TunApplyOptions{
					CustomDNS:       st.CustomDNS,
					Whitelist:       whitelist,
					ExcludeRuGeoIP:  !whitelist && st.BypassMode == "exclude" && st.BypassRuGeoIP,
					BlockOutsideDNS: st.BlockOutsideDNS,
				}
				if err := s.tun.ApplyWG(ev.Data, turnAndServer, bypassCIDRs, tunOpts, func(msg string) {
					s.AppendLog("INFO", msg)
				}); err != nil {
					s.AppendLog("ERROR", appTr("Wintun/WireGuard error: ", "Ошибка Wintun/WireGuard: ")+err.Error())
					s.mu.Lock()
					s.status.State = "error"
					s.status.Error = err.Error()
					s.mu.Unlock()
					emitEvent("tunnel:state", s.GetStatus())
					go coreInst.Stop()
					return
				}
				s.markConnected()

			case "raw_config":
				turnAndServer := append([]string{}, ev.TurnIPs...)
				turnAndServer = append(turnAndServer, serverBypassIPs...)
				tunOpts := TunApplyOptions{
					CustomDNS:       st.CustomDNS,
					Whitelist:       whitelist,
					ExcludeRuGeoIP:  !whitelist && st.BypassMode == "exclude" && st.BypassRuGeoIP,
					BlockOutsideDNS: st.BlockOutsideDNS,
				}
				rawIO, err := s.tun.ApplyRaw(ev.Data, turnAndServer, bypassCIDRs, tunOpts, func(msg string) {
					s.AppendLog("INFO", msg)
				})
				if err != nil {
					s.AppendLog("ERROR", appTr("Raw Wintun error: ", "Ошибка Raw Wintun: ")+err.Error())
					s.mu.Lock()
					s.status.State = "error"
					s.status.Error = err.Error()
					s.mu.Unlock()
					emitEvent("tunnel:state", s.GetStatus())
					go coreInst.Stop()
					return
				}
				coreInst.AttachRawIO(rawIO)
				s.markConnected()

			case "socks_ready":
				s.AppendLog("INFO", appTr("[TUNNEL] SOCKS5 listener active: ", "[TUNNEL] SOCKS5 прокси запущен: ")+ev.Data)
				if st.SetSystemProxy {
					if err := SetWindowsSystemProxy(true, ev.Data); err != nil {
						s.AppendLog("WARNING", appTr("Failed to enable Windows system proxy: ", "Не удалось включить системный прокси: ")+err.Error())
					} else {
						s.AppendLog("INFO", appTr("Windows system proxy enabled: ", "Системный прокси Windows включён: ")+ev.Data)
					}
				}
				s.markConnected()

			case "turn_ips":
				if len(ev.TurnIPs) > 0 {
					s.tun.AddDynamicExcludeIPs(ev.TurnIPs)
				}

			case "captcha_required":
				var pld struct {
					Mode         string `json:"mode"`
					RedirectURI  string `json:"redirect_uri"`
					SessionToken string `json:"session_token"`
				}
				if json.Unmarshal([]byte(ev.Data), &pld) == nil && s.auth != nil {
					s.auth.HandleCaptchaChallenge(pld.Mode, pld.RedirectURI, pld.SessionToken)
				}

			case "vk_auth_required":
				if s.auth != nil {
					s.auth.HandleAccountAuthRequired(ev.Data)
				}

			case "vk_anon_disabled":
				if s.auth != nil {
					s.auth.HandleVkAnonDisabled()
				}
			}
		}
	}
}

func (s *TunnelService) autoRecoverEnabled(snapshot Settings) bool {
	if s.settings != nil {
		return s.settings.GetSettings().AutoRecoverDeadTunnel
	}
	return snapshot.AutoRecoverDeadTunnel
}

func (s *TunnelService) markConnected() {
	s.mu.Lock()
	if s.connectTimer != nil {
		s.connectTimer.Stop()
		s.connectTimer = nil
	}
	s.status.State = "connected"
	s.status.Error = ""
	if s.status.ConnectedSince == 0 {
		s.status.ConnectedSince = time.Now().Unix()
	}
	snap := s.status
	s.mu.Unlock()
	s.AppendLog("INFO", appTrf("[TUNNEL] Connected (%s, mode=%s, server=%s)", "[TUNNEL] Подключено (%s, режим=%s, сервер=%s)", snap.ProfileName, snap.Mode, snap.ServerAddr))
	emitEvent("tunnel:state", snap)
	s.refreshPendingReconnectStatus()
	if s.profiles != nil {
		s.profiles.onTunnelConnected()
	}
}

func (s *TunnelService) handleConnectTimeout(attemptID uint64, timeout time.Duration) {
	if s.auth != nil && s.auth.HasActiveChallenge() {
		s.mu.Lock()
		if s.connectAttemptID == attemptID && s.status.State == "connecting" {
			s.connectTimer = time.AfterFunc(timeout, func() {
				s.handleConnectTimeout(attemptID, timeout)
			})
		}
		s.mu.Unlock()
		s.AppendLog("INFO", appTr(
			"[TUNNEL] Connect timeout paused while waiting for VK authentication / verification",
			"[TUNNEL] Таймаут подключения приостановлен на время авторизации / проверки VK",
		))
		return
	}

	s.mu.Lock()
	if s.connectAttemptID != attemptID || s.status.State != "connecting" {
		s.mu.Unlock()
		return
	}
	s.connectTimer = nil
	profileID := s.status.ProfileID
	profileName := s.status.ProfileName
	mode := s.status.Mode
	serverAddr := s.status.ServerAddr
	runningSnap := cloneProfile(s.runningProfile)
	hasRunningSnap := s.hasSessionSnapshot
	s.mu.Unlock()

	wasRecovery := s.isRecoveryConn()
	secs := int(timeout.Round(time.Second).Seconds())
	if secs < 1 {
		secs = 1
	}
	errMsg := appTrf(
		"Connection timed out after %ds (server did not finish handshake in %s mode on %s); disconnected automatically",
		"Превышено время подключения (%d с): сервер не установил туннель (режим %s, %s); выполнено автоотключение",
		secs, mode, serverAddr,
	)
	s.AppendLog("ERROR", appTrf(
		"[TUNNEL] Auto-disconnect: profile %q stuck in Connecting for >%ds (%s, %s)",
		"[TUNNEL] Автоотключение: профиль %q не подключился за %d с (%s, %s)",
		profileName, secs, mode, serverAddr,
	))
	_ = s.disconnectInternal(wasRecovery)

	if wasRecovery && s.profiles != nil {
		failedProf, ok := s.profiles.GetProfile(profileID)
		if !ok {
			if hasRunningSnap && runningSnap.ID != "" {
				failedProf = runningSnap
			} else {
				s.recoveryMu.Lock()
				failedProf = s.recoveryOrigProfile
				s.recoveryMu.Unlock()
			}
		}
		go s.triggerDeadTunnelRecovery(failedProf, "recovery_connect_timeout")
		return
	}

	s.mu.Lock()
	if s.status.State == "disconnected" {
		s.status.State = "error"
		s.status.Error = errMsg
	}
	snap := s.status
	s.mu.Unlock()
	emitEvent("tunnel:state", snap)
}

// CleanupDirtySession inspects persistent session, route, proxy, and adapter state from an
// unclean prior termination (e.g. crash, Task Manager kill, or abrupt OS close) and restores clean
// system networking before starting any tunnel. Returns true if dirty state was found and cleaned.
func (s *TunnelService) CleanupDirtySession(trigger string) bool {
	guard, hasGuard := readActiveSessionGuard()
	routesState, hasRoutesFile := readPersistedRoutesState()
	hasSysproxy := fileExists(filepath.Join(ConfigDir(), "sysproxy_state.json"))
	hasLiveAdapterRoutes := hasBetterPWDTTRoutes(wintunAdapterName)

	if !hasGuard && !hasRoutesFile && !hasSysproxy && !hasLiveAdapterRoutes {
		return false
	}

	if hasGuard && guard != nil && guard.PID != 0 && guard.PID != os.Getpid() && isOtherBetterPWDTTProcessAlive(guard.PID) {
		s.AppendLog("WARNING", appTrf("Detected another active BetterPWDTT instance (PID %d) during %s check; skipping forced cleanup", "Обнаружен другой активный экземпляр BetterPWDTT (PID %d) при проверке %s; принудительная очистка пропущена", guard.PID, trigger))
		return false
	}

	var gateway string
	var excludeCIDRs []string
	var tunnelCIDRs []string
	var includeRuGeoIP bool
	if routesState != nil {
		gateway = routesState.Gateway
		excludeCIDRs = append(excludeCIDRs, routesState.ExcludeCIDRs...)
		tunnelCIDRs = append(tunnelCIDRs, routesState.TunnelCIDRs...)
		if routesState.RuGeoIPExcluded {
			includeRuGeoIP = true
		}
	}
	if guard != nil {
		if gateway == "" {
			gateway = guard.Gateway
		}
		excludeCIDRs = append(excludeCIDRs, guard.ExcludeCIDRs...)
		tunnelCIDRs = append(tunnelCIDRs, guard.TunnelCIDRs...)
		if guard.RuGeoIPExcluded {
			includeRuGeoIP = true
		}
	}

	s.AppendLog("WARNING", appTrf("Detected unclean previous shutdown (%s); cleaning up leftover tunnel adapter, routes, and system proxy", "Обнаружено некорректное предыдущее завершение работы (%s); очистка оставшегося адаптера, маршрутов и системного прокси", trigger))

	if s.tun != nil {
		s.tun.CloseDevices()
	}
	CleanupStaleRoutes(func(msg string) {
		s.AppendLog("INFO", msg)
	})
	resetBetterPWDTTAdapterConfig(wintunAdapterName, gateway, excludeCIDRs, tunnelCIDRs, includeRuGeoIP, func(msg string) {
		s.AppendLog("INFO", msg)
	})
	CleanupStaleSystemProxy()
	clearActiveSessionGuard()
	return true
}

func (s *TunnelService) Disconnect() error {
	s.cancelRecovery()
	s.resetRecoveryBudget()
	return s.disconnectInternal(false)
}

func (s *TunnelService) disconnectInternal(preserveRecovery bool) error {
	if !preserveRecovery {
		s.cancelRecovery()
		s.resetRecoveryBudget()
	}
	s.disconnectMu.Lock()
	defer s.disconnectMu.Unlock()

	s.mu.Lock()
	c := s.activeCore
	cancel := s.sessionCancel
	profileName := s.status.ProfileName
	wasActive := c != nil || cancel != nil || (s.status.State != "" && s.status.State != "disconnected" && s.status.State != "error")
	s.connectAttemptID++
	if s.connectTimer != nil {
		s.connectTimer.Stop()
		s.connectTimer = nil
	}
	s.activeCore = nil
	s.sessionCancel = nil
	s.sessionCtx = nil
	s.hasSessionSnapshot = false
	s.runningProfile = Profile{}
	s.runningSettings = Settings{}
	s.mu.Unlock()

	if wasActive {
		s.AppendLog("INFO", appTrf("[TUNNEL] Disconnecting (%s)...", "[TUNNEL] Отключение (%s)...", profileName))
	}
	if s.auth != nil {
		s.auth.CancelPendingChallenges()
	}
	if cancel != nil {
		cancel()
	}
	if s.tun != nil {
		// Close Wintun/WireGuard handles before stopping core so dispatcher packet readers wake immediately.
		s.tun.CloseDevices()
	}
	if c != nil {
		if !c.StopTimeout(4 * time.Second) {
			s.AppendLog("WARNING", appTr("Core workers did not exit cleanly within 4s; forcing route and adapter cleanup", "Воркеры ядра не завершились штатно за 4 с; принудительная очистка маршрутов и адаптера"))
		}
	}
	if s.tun != nil {
		s.tun.Teardown()
	}
	if guard, ok := readActiveSessionGuard(); ok && guard != nil && guard.PID != os.Getpid() {
		s.CleanupDirtySession("disconnect")
	} else if routesState, hasRoutes := readPersistedRoutesState(); hasRoutes || hasBetterPWDTTRoutes(wintunAdapterName) {
		var gw string
		var ex, tunCIDRs []string
		var includeRuGeoIP bool
		if routesState != nil {
			gw = routesState.Gateway
			ex = routesState.ExcludeCIDRs
			tunCIDRs = routesState.TunnelCIDRs
			includeRuGeoIP = routesState.RuGeoIPExcluded
		}
		CleanupStaleRoutes(func(msg string) {
			s.AppendLog("INFO", msg)
		})
		resetBetterPWDTTAdapterConfig(wintunAdapterName, gw, ex, tunCIDRs, includeRuGeoIP, func(msg string) {
			s.AppendLog("INFO", msg)
		})
	}
	CleanupStaleSystemProxy()
	clearActiveSessionGuard()

	if wasActive {
		s.mu.Lock()
		s.status.State = "disconnected"
		s.status.Error = ""
		s.status.ActiveWorkers = 0
		s.status.UpBps = 0
		s.status.DownBps = 0
		s.status.ConnectedSince = 0
		s.status.PendingReconnect = false
		s.mu.Unlock()
		s.AppendLog("INFO", appTr("[TUNNEL] Disconnected cleanly", "[TUNNEL] Туннель корректно отключён"))
		emitEvent("tunnel:state", s.GetStatus())
		if s.profiles != nil && !preserveRecovery {
			s.profiles.onTunnelDisconnected()
		}
	}
	return nil
}

func (s *TunnelService) Reconnect() error {
	var pid string
	if s.settings != nil {
		if activeID := strings.TrimSpace(s.settings.GetSettings().ActiveProfileID); activeID != "" {
			if s.profiles == nil {
				pid = activeID
			} else if _, ok := s.profiles.GetProfile(activeID); ok {
				pid = activeID
			}
		}
	}
	if pid == "" {
		pid = s.GetStatus().ProfileID
	}
	s.AppendLog("INFO", appTrf("[TUNNEL] Reconnect requested (profileId=%s)", "[TUNNEL] Запрошено переподключение (profileId=%s)", pid))
	_ = s.Disconnect()
	return s.Connect(pid)
}

const (
	defaultServerDTLSPort   = 56000
	defaultServerDirectPort = 56002
	defaultServerRawPort    = 56003
)

type resolvedTargetEndpoints struct {
	PeerAddr   string
	DTLSAddr   string
	DTLSPort   int
	DirectPort int
	RawPort    int
	ActivePort int
	Listener   string // "dtls" | "direct" | "raw"
	PortSource string // "profile" | "settings" | "default"
}

func (e resolvedTargetEndpoints) diagPortsMap() map[string]int {
	return map[string]int{
		"dtls":   e.DTLSPort,
		"direct": e.DirectPort,
		"raw":    e.RawPort,
	}
}

func splitServerHostAndPort(addr string, fallbackPort int) (host string, port int) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", fallbackPort
	}
	if h, pStr, err := net.SplitHostPort(trimmed); err == nil {
		if p, pErr := strconv.Atoi(strings.TrimSpace(pStr)); pErr == nil && p >= 1 && p <= 65535 {
			return strings.Trim(strings.TrimSpace(h), "[]"), p
		}
		return strings.Trim(strings.TrimSpace(h), "[]"), fallbackPort
	}
	if strings.Contains(trimmed, ":") && strings.Count(trimmed, ":") == 1 {
		if idx := strings.LastIndexByte(trimmed, ':'); idx > 0 {
			h := strings.TrimSpace(trimmed[:idx])
			if p, err := strconv.Atoi(strings.TrimSpace(trimmed[idx+1:])); err == nil && p >= 1 && p <= 65535 {
				return h, p
			}
			if h != "" && trimmed[idx+1:] == "" {
				return h, fallbackPort
			}
		}
	}
	return strings.Trim(trimmed, "[]"), fallbackPort
}

// resolveTargetEndpoints determines the server peer address and Direct/Raw ports from profile overrides, Settings defaults, and qWDTT standards.
func resolveTargetEndpoints(st Settings, p Profile, mode string, noDTLS bool) resolvedTargetEndpoints {
	host, dtlsPort := splitServerHostAndPort(p.ServerAddr, defaultServerDTLSPort)
	dtlsAddr := strings.TrimSpace(p.ServerAddr)
	if host != "" {
		dtlsAddr = net.JoinHostPort(host, strconv.Itoa(dtlsPort))
	}

	directPort := defaultServerDirectPort
	directSource := "default"
	if p.DirectPort >= 1 && p.DirectPort <= 65535 {
		directPort = p.DirectPort
		directSource = "profile"
	} else if st.DefaultDirectPort >= 1 && st.DefaultDirectPort <= 65535 {
		directPort = st.DefaultDirectPort
		directSource = "settings"
	}

	rawPort := defaultServerRawPort
	rawSource := "default"
	if p.RawPort >= 1 && p.RawPort <= 65535 {
		rawPort = p.RawPort
		rawSource = "profile"
	} else if st.DefaultRawPort >= 1 && st.DefaultRawPort <= 65535 {
		rawPort = st.DefaultRawPort
		rawSource = "settings"
	}

	out := resolvedTargetEndpoints{
		PeerAddr:   dtlsAddr,
		DTLSAddr:   dtlsAddr,
		DTLSPort:   dtlsPort,
		DirectPort: directPort,
		RawPort:    rawPort,
		ActivePort: dtlsPort,
		Listener:   "dtls",
		PortSource: "profile",
	}

	switch {
	case strings.EqualFold(strings.TrimSpace(mode), "rawtun"):
		out.Listener = "raw"
		out.ActivePort = rawPort
		out.PortSource = rawSource
		if host != "" {
			out.PeerAddr = net.JoinHostPort(host, strconv.Itoa(rawPort))
		}
	case noDTLS:
		out.Listener = "direct"
		out.ActivePort = directPort
		out.PortSource = directSource
		if host != "" {
			out.PeerAddr = net.JoinHostPort(host, strconv.Itoa(directPort))
		}
	}
	return out
}

func resolveEffectiveProfileConfig(st Settings, p Profile) (mode, obfs string, noDTLS bool, workers int) {
	mode = st.Mode
	if p.ModeOverride != "" {
		mode = p.ModeOverride
	}
	obfs = st.ObfsMode
	if p.ObfsOverride != "" {
		obfs = p.ObfsOverride
	}
	noDTLS = st.NoDTLS
	switch p.NoDTLSOverride {
	case "true":
		noDTLS = true
	case "false":
		noDTLS = false
	}
	if strings.EqualFold(strings.TrimSpace(st.VkAuthMode), "account") {
		perCall := st.AccountPerHash
		if perCall <= 0 {
			perCall = 8
		}
		if perCall > 9 {
			perCall = 9
		}
		hashCount := len(p.Hashes)
		if hashCount < 1 {
			hashCount = 1
		}
		workers = perCall * hashCount
	} else {
		workers = st.Workers
		if workers <= 0 {
			workers = p.Workers
		}
		if workers <= 0 {
			workers = 18
		}
	}
	return mode, obfs, noDTLS, workers
}
