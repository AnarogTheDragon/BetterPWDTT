package backend

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"betterpwdtt/core"
)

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

func (s *DiagnosticsService) PingProfile(profileID string) (PingResult, error) {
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

	noDTLS := st.NoDTLS
	if p.NoDTLSOverride == "true" {
		noDTLS = true
	} else if p.NoDTLSOverride == "false" {
		noDTLS = false
	}
	obfs := st.ObfsMode
	if p.ObfsOverride != "" {
		obfs = p.ObfsOverride
	}

	peerAddr := p.ServerAddr
	if noDTLS && p.DirectPort > 0 {
		host := serverHostFromAddr(p.ServerAddr)
		if host != "" {
			peerAddr = host + ":" + itoaSafe(p.DirectPort)
		}
	}

	rtt, err := core.Ping(ctx, core.PingConfig{
		PeerAddr:       peerAddr,
		Password:       p.Password,
		Hashes:         p.Hashes,
		TurnTransport:  st.TurnTransport,
		TurnHosts:      core.ParseTurnHosts(st.TurnHosts),
		TurnPort:       st.TurnPort,
		ObfsMode:       obfs,
		NoDTLS:         noDTLS,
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

func (s *DiagnosticsService) CheckHashes(hashesRaw, vkAuthMode, vkAnonPath, captchaMode string) ([]core.HashCheckResult, error) {
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}
	if strings.TrimSpace(vkAuthMode) == "" {
		vkAuthMode = st.VkAuthMode
	}
	if strings.TrimSpace(vkAnonPath) == "" {
		vkAnonPath = st.VkAnonPath
	}
	if strings.TrimSpace(captchaMode) == "" {
		captchaMode = st.CaptchaMode
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	return core.CheckHashes(ctx, core.HashCheckConfig{
		Hashes:      core.ParseHashes(hashesRaw),
		CaptchaMode: captchaMode,
		VkAuthMode:  vkAuthMode,
		VkAnonPath:  vkAnonPath,
		GoDNS:       st.GoDNS,
		DNSFallback: effectiveDNSFallback(st.DNSFallback),
		ProfileDir:  ConfigDir(),
	}, func(res core.HashCheckResult) {
		emitEvent("hashcheck:progress", res)
	})
}

func (s *DiagnosticsService) ProbeDNS(presetOrURL string, fallback []string) DNSProbeResult {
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
	if s.profiles == nil {
		return errors.New("profiles service unavailable")
	}
	p, ok := s.profiles.GetProfile(profileID)
	if !ok {
		return errors.New("profile not found")
	}
	AppLogf("INFO", "[DIAG] Starting deep diagnostics for %q (%s)", p.Name, p.ServerAddr)
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}

	s.diagMu.Lock()
	if s.diagActive && s.diagCancel != nil {
		s.diagCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	s.diagCancel = cancel
	s.diagActive = true
	s.diagMu.Unlock()

	mode := st.Mode
	if p.ModeOverride != "" {
		mode = p.ModeOverride
	}
	obfs := st.ObfsMode
	if p.ObfsOverride != "" {
		obfs = p.ObfsOverride
	}
	noDTLS := st.NoDTLS
	if p.NoDTLSOverride == "true" {
		noDTLS = true
	} else if p.NoDTLSOverride == "false" {
		noDTLS = false
	}

	diagPorts := map[string]int{}
	if p.DirectPort > 0 {
		diagPorts["direct"] = p.DirectPort
	}
	if p.RawPort > 0 {
		diagPorts["raw"] = p.RawPort
	}

	go func() {
		defer func() {
			cancel()
			s.diagMu.Lock()
			s.diagActive = false
			s.diagCancel = nil
			s.diagMu.Unlock()
		}()
		core.RunDiagnostics(ctx, core.DiagRunConfig{
			PeerAddr:       p.ServerAddr,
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

func itoaSafe(v int) string {
	if v <= 0 {
		return ""
	}
	return string([]byte{}) + fmtInt(v)
}

func fmtInt(v int) string {
	// lightweight helper without adding extra imports
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	pos := len(buf)
	for v > 0 {
		pos--
		buf[pos] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[pos:])
}
