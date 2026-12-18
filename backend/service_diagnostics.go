package backend

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"betterpwdtt/core"
)

var errDiagLockedWhileActive = errors.New("disconnect the tunnel before running diagnostics or network checks")

// PingResult reports latency for a single profile.
type PingResult struct {
	ProfileID string `json:"profileId"`
	Name      string `json:"name"`
	LatencyMs int64  `json:"latencyMs"`
	Error     string `json:"error,omitempty"`
}

// DNSProbeResult summarizes Go DoH/DNS resolution checks.
type DNSProbeResult struct {
	Target     string   `json:"target"`
	GoDNS      string   `json:"goDns"`
	Label      string   `json:"label,omitempty"`
	Upstreams  []string `json:"upstreams,omitempty"`
	Addrs      []string `json:"addrs"`
	DurationMs int64    `json:"durationMs"`
	Error      string   `json:"error,omitempty"`
}

// DiagnosticsService executes pings, VK hash checks, DNS/DoH probes, bypass previews, and deep netdiag runs.
type DiagnosticsService struct {
	settings *SettingsService
	profiles *ProfilesService

	diagMu     sync.Mutex
	diagCancel context.CancelFunc
	diagActive bool
}

func NewDiagnosticsService(settings *SettingsService, profiles *ProfilesService) *DiagnosticsService {
	return &DiagnosticsService{
		settings: settings,
		profiles: profiles,
	}
}

func (s *DiagnosticsService) tunnelActive() bool {
	return s != nil && s.settings != nil && s.settings.tunnelActive()
}

func (s *DiagnosticsService) PingProfile(profileID string) (PingResult, error) {
	if s.tunnelActive() {
		AppLog("WARNING", "[DIAG] Blocked PingProfile while tunnel is active")
		return PingResult{ProfileID: profileID, LatencyMs: -1, Error: errDiagLockedWhileActive.Error()}, errDiagLockedWhileActive
	}
	if s.profiles == nil {
		return PingResult{}, errors.New("profiles service unavailable")
	}
	p, ok := s.profiles.GetProfile(profileID)
	if !ok {
		return PingResult{}, errors.New("profile not found")
	}
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mode, obfs, noDTLS, _ := resolveEffectiveProfileConfig(st, p)
	ep := resolveTargetEndpoints(st, p, mode, noDTLS)

	// core.RunPing always executes a DTLS handshake, so latency pings target the DTLS listener.
	rtt, err := core.Ping(ctx, core.PingConfig{
		PeerAddr:       ep.DTLSAddr,
		Password:       p.Password,
		Hashes:         p.Hashes,
		TurnTransport:  st.TurnTransport,
		TurnHosts:      core.ParseTurnHosts(st.TurnHosts),
		TurnPort:       st.TurnPort,
		ObfsMode:       obfs,
		NoDTLS:         false,
		VkAuthMode:     st.VkAuthMode,
		VkAnonPath:     st.VkAnonPath,
		GoDNS:          st.GoDNS,
		DNSFallback:    effectiveDNSFallback(st.DNSFallback),
		TeamsCachePath: filepath.Join(ConfigDir(), "teams_creds.json"),
		ProfileDir:     ConfigDir(),
	})
	res := PingResult{ProfileID: p.ID, Name: p.Name}
	if err != nil {
		res.LatencyMs = -1
		res.Error = err.Error()
		s.profiles.UpdateLatency(p.ID, -1)
		AppLogf("WARNING", "[DIAG] Ping %q (%s) failed: %v", p.Name, p.ServerAddr, err)
		return res, err
	}
	res.LatencyMs = rtt
	s.profiles.UpdateLatency(p.ID, rtt)
	AppLogf("INFO", "[DIAG] Ping %q (%s): %dms", p.Name, p.ServerAddr, rtt)
	return res, nil
}

func (s *DiagnosticsService) PingAllProfiles() ([]PingResult, error) {
	if s.tunnelActive() {
		AppLog("WARNING", "[DIAG] Blocked PingAllProfiles while tunnel is active")
		return nil, errDiagLockedWhileActive
	}
	if s.profiles == nil {
		return nil, errors.New("profiles service unavailable")
	}
	list := s.profiles.ListProfiles()
	AppLogf("INFO", "[DIAG] Pinging all profiles (%d)...", len(list))
	results := make([]PingResult, len(list))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, p := range list {
		wg.Add(1)
		go func(idx int, prof Profile) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, _ := s.PingProfile(prof.ID)
			results[idx] = r
			emitEvent("ping:progress", r)
		}(i, p)
	}
	wg.Wait()
	return results, nil
}

func localizeHashCheckResult(r core.HashCheckResult, authMode, lang string) core.HashCheckResult {
	ru := strings.EqualFold(strings.TrimSpace(lang), "ru")
	switch r.Status {
	case "ok":
		if strings.EqualFold(authMode, "account") {
			if ru {
				r.Message = fmt.Sprintf("Звонок доступен через аккаунт VK (%s)", r.Message)
			} else {
				r.Message = fmt.Sprintf("Call link works via VK Account (%s)", r.Message)
			}
		} else if !ru {
			r.Message = strings.Replace(r.Message, "TURN доступен", "TURN reachable", 1)
			r.Message = strings.Replace(r.Message, "адресов", "relays", 1)
		}
	case "auth":
		if ru {
			r.Message = "VK отключил анонимный вход — чтобы проверить/использовать этот хеш, войдите в аккаунт VK (или используйте VK Teams без хешей)"
		} else {
			r.Message = "Anonymous calls are disabled by VK — sign in via VK Account to check/use this hash (or use VK Teams without hashes)"
		}
	case "dead":
		if ru {
			r.Message = "Звонок не найден или завершён (хеш недействителен)"
		} else {
			r.Message = "Call closed or link not found (invalid/expired hash)"
		}
	case "captcha":
		if ru {
			r.Message = "Требуется проверка капчи VK"
		} else {
			r.Message = "VK security captcha required"
		}
	case "limited":
		if ru {
			r.Message = "VK временно ограничил частоту запросов"
		} else {
			r.Message = "VK temporarily rate-limited requests"
		}
	case "network":
		if ru {
			r.Message = "Сетевая ошибка или таймаут DNS"
		} else {
			r.Message = "Network error or DNS timeout"
		}
	}
	return r
}

func (s *DiagnosticsService) CheckHashes(hashesRaw, vkAuthMode, vkAnonPath, captchaMode string) ([]core.HashCheckResult, error) {
	if s.tunnelActive() {
		AppLog("WARNING", "[DIAG] Blocked CheckHashes while tunnel is active")
		return nil, errDiagLockedWhileActive
	}
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}
	mode := strings.ToLower(strings.TrimSpace(vkAuthMode))
	if mode == "" || mode == "teams" {
		if isVKAccountLoggedInOnDisk() {
			mode = "account"
		} else {
			mode = "anonymous"
		}
	} else if mode != "account" {
		mode = "anonymous"
	}
	if strings.TrimSpace(vkAnonPath) == "" {
		vkAnonPath = st.VkAnonPath
	}
	if strings.TrimSpace(captchaMode) == "" {
		captchaMode = st.CaptchaMode
	}
	AppLogf("INFO", "[DIAG] Checking VK hashes (mode=%s, count=%d)", mode, len(core.ParseHashes(hashesRaw)))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	res, err := core.CheckHashes(ctx, core.HashCheckConfig{
		Hashes:      core.ParseHashes(hashesRaw),
		CaptchaMode: captchaMode,
		VkAuthMode:  mode,
		VkAnonPath:  vkAnonPath,
		GoDNS:       st.GoDNS,
		DNSFallback: effectiveDNSFallback(st.DNSFallback),
		ProfileDir:  ConfigDir(),
	}, func(item core.HashCheckResult) {
		emitEvent("hashcheck:progress", localizeHashCheckResult(item, mode, st.Language))
	})
	for i := range res {
		res[i] = localizeHashCheckResult(res[i], mode, st.Language)
	}
	return res, err
}

func (s *DiagnosticsService) ProbeDNS(presetOrURL string, fallback []string) DNSProbeResult {
	if s.tunnelActive() {
		AppLog("WARNING", "[DIAG] Blocked ProbeDNS while tunnel is active")
		return DNSProbeResult{
			Target: "login.vk.ru",
			GoDNS:  presetOrURL,
			Error:  errDiagLockedWhileActive.Error(),
		}
	}
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}
	if strings.TrimSpace(presetOrURL) == "" {
		presetOrURL = st.GoDNS
	}
	if len(fallback) == 0 {
		fallback = st.DNSFallback
	}
	fallback = effectiveDNSFallback(fallback)
	label, upstreams := core.DescribeGoDNS(presetOrURL, fallback)
	if !isValidGoDNSValue(presetOrURL) {
		return DNSProbeResult{
			Target:    "login.vk.ru",
			GoDNS:     presetOrURL,
			Label:     label,
			Upstreams: upstreams,
			Error:     "invalid DNS / DoH provider or address",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	addrs, ms, err := core.ProbeGoDNS(ctx, presetOrURL, fallback)
	out := DNSProbeResult{
		Target:     "login.vk.ru",
		GoDNS:      presetOrURL,
		Label:      label,
		Upstreams:  upstreams,
		Addrs:      addrs,
		DurationMs: ms,
	}
	if err != nil {
		out.Error = err.Error()
		AppLogf("WARNING", "[DIAG] ProbeDNS (%s) failed: %v", presetOrURL, err)
	} else {
		AppLogf("INFO", "[DIAG] ProbeDNS (%s): %v in %dms", presetOrURL, addrs, ms)
	}
	return out
}

func (s *DiagnosticsService) StartDiagnostics(profileID string) error {
	if s.tunnelActive() {
		AppLog("WARNING", "[DIAG] Blocked StartDiagnostics while tunnel is active")
		return errDiagLockedWhileActive
	}
	if s.profiles == nil {
		return errors.New("profiles service unavailable")
	}
	p, ok := s.profiles.GetProfile(profileID)
	if !ok {
		return errors.New("profile not found")
	}
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}
	mode, obfs, noDTLS, _ := resolveEffectiveProfileConfig(st, p)
	ep := resolveTargetEndpoints(st, p, mode, noDTLS)
	AppLogf("INFO", "[DIAG] Starting deep diagnostics for %q (%s, listener=%s, source=%s)", p.Name, ep.PeerAddr, ep.Listener, ep.PortSource)

	s.diagMu.Lock()
	if s.diagActive && s.diagCancel != nil {
		s.diagCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	s.diagCancel = cancel
	s.diagActive = true
	s.diagMu.Unlock()

	diagPorts := ep.diagPortsMap()

	go func() {
		defer func() {
			cancel()
			s.diagMu.Lock()
			s.diagActive = false
			s.diagCancel = nil
			s.diagMu.Unlock()
		}()
		core.RunDiagnostics(ctx, core.DiagRunConfig{
			PeerAddr:       ep.PeerAddr,
			Password:       p.Password,
			DeviceID:       GetOrCreateDeviceID(),
			Hashes:         p.Hashes,
			Mode:           mode,
			NoDTLS:         noDTLS,
			ObfsMode:       obfs,
			TurnTransport:  st.TurnTransport,
			TurnHosts:      core.ParseTurnHosts(st.TurnHosts),
			TurnPort:       st.TurnPort,
			VkAuthMode:     st.VkAuthMode,
			VkAnonPath:     st.VkAnonPath,
			GoDNS:          st.GoDNS,
			DNSFallback:    effectiveDNSFallback(st.DNSFallback),
			TeamsCachePath: ConfigDir() + `\teams_creds.json`,
			ProfileDir:     ConfigDir(),
			DiagKey:        p.DiagKey,
			DiagPorts:      diagPorts,
		}, func(ev core.DiagEvent) {
			emitEvent("diag:event", ev)
		})
	}()
	return nil
}

func (s *DiagnosticsService) StopDiagnostics() error {
	s.diagMu.Lock()
	cancel := s.diagCancel
	s.diagMu.Unlock()
	if cancel != nil {
		AppLog("INFO", "[DIAG] Stopping active diagnostics run")
		cancel()
	}
	return nil
}

func (s *DiagnosticsService) TestBypassRules(rawRules string) BypassBuildResult {
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ClearBypassResolveCache()
	res := BuildBypassCIDRs(ctx, rawRules, effectiveDNSFallback(st.DNSFallback))
	AppLogf("INFO", "[DIAG] Tested split routing rules: resolved=%d, unresolved=%d", len(res.CIDRs), len(res.Unresolved))
	return res
}
