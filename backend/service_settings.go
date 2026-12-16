package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Settings holds persistent user preferences and global tunnel defaults.
type Settings struct {
	Theme          string `json:"theme"`          // "dark" | "light" | "system"
	Language       string `json:"language"`       // "ru" | "en"
	MinimizeToTray bool   `json:"minimizeToTray"` // hide to tray on close
	StartMinimized bool   `json:"startMinimized"` // launch hidden to tray
	AutoStart      bool   `json:"autoStart"`      // Windows Task Scheduler logon trigger
	AutoConnect    bool   `json:"autoConnect"`    // connect last active profile on startup

	ActiveProfileID string `json:"activeProfileId"`
	ActiveGroupID   string `json:"activeGroupId"`

	Mode          string   `json:"mode"`          // "vpn" | "rawtun" | "socks"
	NoDTLS        bool     `json:"noDtls"`        // direct encrypted AEAD without DTLS
	ObfsMode      string   `json:"obfsMode"`      // "audio" | "video" | "unified"
	TurnTransport string   `json:"turnTransport"` // "udp" | "tcp"
	TurnHosts     string   `json:"turnHosts"`     // comma/space separated custom TURN hosts
	TurnPort      string   `json:"turnPort"`      // empty = 3478/default
	VkAuthMode    string   `json:"vkAuthMode"`    // "teams" | "anonymous" | "account"
	VkAnonPath    string   `json:"vkAnonPath"`    // "vkcalls" | "legacy"
	CaptchaMode   string   `json:"captchaMode"`   // "auto" | "rjs" | "wv"
	Workers       int      `json:"workers"`       // default workers per hash (0 = profile/auto)
	AccountPerHash int     `json:"accountPerHash"`

	GoDNS       string   `json:"goDns"`       // "yandex" | "cloudflare" | "google" | "adguard" | "quad9" | "system" | custom URL
	DNSFallback []string `json:"dnsFallback"` // fallback DoH/DNS entries
	CustomDNS   string   `json:"customDns"`   // optional comma-separated DNS for Wintun adapter

	SocksAddr      string `json:"socksAddr"`
	SocksAuth      bool   `json:"socksAuth"`
	SocksUser      string `json:"socksUser"`
	SocksPass      string `json:"socksPass"`
	SetSystemProxy bool   `json:"setSystemProxy"`

	DiagAuto          bool `json:"diagAuto"`
	DefaultDirectPort int  `json:"defaultDirectPort"`
	DefaultRawPort    int  `json:"defaultRawPort"`

	// Split tunneling: IP / CIDR / wildcard / domain-resolved routing ONLY (no .exe filter).
	BypassMode  string `json:"bypassMode"`  // "all" | "exclude" | "whitelist"
	BypassRules string `json:"bypassRules"` // newline-separated rules

	// Update checker: disabled by default per user instruction; returns "no connection to GitHub" when unconfigured/disabled.
	UpdateCheckEnabled bool   `json:"updateCheckEnabled"`
	UpdateRepo         string `json:"updateRepo"`
	LastUpdateCheckAt  int64  `json:"lastUpdateCheckAt"`
}

// AppInfo describes static runtime metadata shown in UI/Settings.
type AppInfo struct {
	Version       string `json:"version"`
	ConfigDir     string `json:"configDir"`
	IsAdmin       bool   `json:"isAdmin"`
	DeviceID      string `json:"deviceId"`
	URIRegistered bool   `json:"uriRegistered"`
	AutoStart     bool   `json:"autoStart"`
}

// UpdateCheckResult represents the result of checking GitHub releases.
type UpdateCheckResult struct {
	Available      bool   `json:"available"`
	Configured     bool   `json:"configured"`
	Enabled        bool   `json:"enabled"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	ReleaseURL     string `json:"releaseUrl"`
	Notes          string `json:"notes"`
	Error          string `json:"error"`
	CheckedAt      int64  `json:"checkedAt"`
}

// SettingsService manages BetterPWDTT settings, autostart, URI scheme, bug reports, and update checks.
type SettingsService struct {
	mu       sync.Mutex
	settings Settings
	loaded   bool
}

func NewSettingsService() *SettingsService {
	return &SettingsService{}
}

func DefaultSettings() Settings {
	return Settings{
		Theme:              "dark",
		Language:           "ru",
		MinimizeToTray:     true,
		StartMinimized:     false,
		AutoStart:          false,
		AutoConnect:        false,
		Mode:               "vpn",
		NoDTLS:             false,
		ObfsMode:           "audio",
		TurnTransport:      "udp",
		VkAuthMode:         "teams",
		VkAnonPath:         "vkcalls",
		CaptchaMode:        "auto",
		Workers:            1,
		AccountPerHash:     2,
		GoDNS:              "yandex",
		DNSFallback:        []string{"77.88.8.8", "1.1.1.1"},
		SocksAddr:          "127.0.0.1:1080",
		SetSystemProxy:     false,
		DiagAuto:           true,
		DefaultDirectPort:  56003,
		DefaultRawPort:     56004,
		BypassMode:         "all",
		BypassRules:        "",
		UpdateCheckEnabled: false,
		UpdateRepo:         "",
	}
}

func settingsFilePath() string {
	return filepath.Join(ConfigDir(), "settings.json")
}

func normalizeSettings(s Settings) Settings {
	def := DefaultSettings()
	if s.Theme != "light" && s.Theme != "system" {
		s.Theme = "dark"
	}
	if s.Language != "en" {
		s.Language = "ru"
	}
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "rawtun", "socks":
		s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	default:
		s.Mode = "vpn"
	}
	switch strings.ToLower(strings.TrimSpace(s.ObfsMode)) {
	case "video", "unified":
		s.ObfsMode = strings.ToLower(strings.TrimSpace(s.ObfsMode))
	default:
		s.ObfsMode = "audio"
	}
	if strings.EqualFold(strings.TrimSpace(s.TurnTransport), "tcp") {
		s.TurnTransport = "tcp"
	} else {
		s.TurnTransport = "udp"
	}
	switch strings.ToLower(strings.TrimSpace(s.VkAuthMode)) {
	case "anonymous", "account":
		s.VkAuthMode = strings.ToLower(strings.TrimSpace(s.VkAuthMode))
	default:
		s.VkAuthMode = "teams"
	}
	if strings.EqualFold(strings.TrimSpace(s.VkAnonPath), "legacy") {
		s.VkAnonPath = "legacy"
	} else {
		s.VkAnonPath = "vkcalls"
	}
	switch strings.ToLower(strings.TrimSpace(s.CaptchaMode)) {
	case "rjs", "wv":
		s.CaptchaMode = strings.ToLower(strings.TrimSpace(s.CaptchaMode))
	default:
		s.CaptchaMode = "auto"
	}
	if s.Workers <= 0 {
		s.Workers = def.Workers
	}
	if s.AccountPerHash <= 0 {
		s.AccountPerHash = def.AccountPerHash
	}
	if strings.TrimSpace(s.GoDNS) == "" {
		s.GoDNS = def.GoDNS
	}
	if len(s.DNSFallback) == 0 {
		s.DNSFallback = def.DNSFallback
	}
	if strings.TrimSpace(s.SocksAddr) == "" {
		s.SocksAddr = def.SocksAddr
	}
	if s.DefaultDirectPort < 1 || s.DefaultDirectPort > 65535 {
		s.DefaultDirectPort = def.DefaultDirectPort
	}
	if s.DefaultRawPort < 1 || s.DefaultRawPort > 65535 {
		s.DefaultRawPort = def.DefaultRawPort
	}
	switch strings.ToLower(strings.TrimSpace(s.BypassMode)) {
	case "exclude", "whitelist":
		s.BypassMode = strings.ToLower(strings.TrimSpace(s.BypassMode))
	default:
		s.BypassMode = "all"
	}
	return s
}

func (s *SettingsService) ensureLoadedLocked() {
	if s.loaded {
		return
	}
	s.settings = DefaultSettings()
	raw, err := os.ReadFile(settingsFilePath())
	if err == nil {
		var disk Settings
		if json.Unmarshal(raw, &disk) == nil {
			if encPass := disk.SocksPass; encPass != "" {
				if plain, err := UnprotectString(encPass); err == nil {
					disk.SocksPass = plain
				}
			}
			s.settings = normalizeSettings(disk)
		}
	}
	s.settings.AutoStart = IsAutoStartEnabled()
	s.loaded = true
}

func (s *SettingsService) persistLocked() error {
	toDisk := s.settings
	if toDisk.SocksPass != "" {
		enc, err := ProtectString(toDisk.SocksPass)
		if err != nil {
			return err
		}
		toDisk.SocksPass = enc
	}
	data, err := json.MarshalIndent(toDisk, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(settingsFilePath(), data, 0o600)
}

func (s *SettingsService) GetSettings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	return s.settings
}

func (s *SettingsService) SaveSettings(next Settings) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()

	prevBypass := s.settings.BypassRules
	next = normalizeSettings(next)

	if next.AutoStart != s.settings.AutoStart {
		if err := SetAutoStart(next.AutoStart); err != nil {
			return s.settings, err
		}
	}
	s.settings = next
	if prevBypass != next.BypassRules {
		ClearBypassResolveCache()
	}
	if err := s.persistLocked(); err != nil {
		return s.settings, err
	}
	emitEvent("settings:changed", s.settings)
	return s.settings, nil
}

// SetActiveProfile updates activeProfileId / activeGroupId directly without disturbing other settings.
func (s *SettingsService) SetActiveSelection(profileID, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	s.settings.ActiveProfileID = profileID
	if groupID != "" {
		s.settings.ActiveGroupID = groupID
	}
	return s.persistLocked()
}

func (s *SettingsService) GetAppInfo() AppInfo {
	s.mu.Lock()
	s.ensureLoadedLocked()
	s.mu.Unlock()
	return AppInfo{
		Version:       AppVersion,
		ConfigDir:     ConfigDir(),
		IsAdmin:       IsProcessElevated(),
		DeviceID:      GetOrCreateDeviceID(),
		URIRegistered: AreURIHandlersRegistered(),
		AutoStart:     IsAutoStartEnabled(),
	}
}

func (s *SettingsService) RegisterURIHandlers() error {
	return RegisterURIHandlers()
}

func (s *SettingsService) SetAutoStart(enabled bool) error {
	if err := SetAutoStart(enabled); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	s.settings.AutoStart = enabled
	return s.persistLocked()
}

// CheckForUpdates checks GitHub Releases only if explicitly enabled and a repo slug is configured.
// By default (disabled / empty repo), it makes no remote call and reports "no connection to GitHub".
func (s *SettingsService) CheckForUpdates() UpdateCheckResult {
	s.mu.Lock()
	s.ensureLoadedLocked()
	enabled := s.settings.UpdateCheckEnabled
	repo := strings.TrimSpace(strings.Trim(s.settings.UpdateRepo, "/"))
	s.mu.Unlock()

	now := time.Now().Unix()
	res := UpdateCheckResult{
		Enabled:        enabled,
		Configured:     enabled && isValidGitHubRepoSlug(repo),
		CurrentVersion: AppVersion,
		CheckedAt:      now,
	}
	if !enabled || !isValidGitHubRepoSlug(repo) {
		res.Error = "no connection to GitHub"
		return res
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		res.Error = "no connection to GitHub"
		return res
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "BetterPWDTT/"+AppVersion)

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = "no connection to GitHub"
		return res
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		res.Error = "no connection to GitHub"
		return res
	}

	var release struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
		Body    string `json:"body"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil || strings.TrimSpace(release.TagName) == "" {
		res.Error = "no connection to GitHub"
		return res
	}

	res.LatestVersion = strings.TrimPrefix(strings.TrimSpace(release.TagName), "v")
	res.ReleaseURL = release.HTMLURL
	res.Notes = release.Body
	res.Available = isNewerSemver(res.LatestVersion, AppVersion)

	s.mu.Lock()
	s.settings.LastUpdateCheckAt = now
	_ = s.persistLocked()
	s.mu.Unlock()

	return res
}

var githubSlugRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func isValidGitHubRepoSlug(slug string) bool {
	return githubSlugRe.MatchString(slug)
}

func isNewerSemver(latest, current string) bool {
	lParts := strings.Split(strings.TrimPrefix(latest, "v"), ".")
	cParts := strings.Split(strings.TrimPrefix(current, "v"), ".")
	for i := 0; i < 3; i++ {
		var l, c int
		if i < len(lParts) {
			fmt.Sscanf(lParts[i], "%d", &l)
		}
		if i < len(cParts) {
			fmt.Sscanf(cParts[i], "%d", &c)
		}
		if l > c {
			return true
		}
		if l < c {
			return false
		}
	}
	return false
}

// GenerateBugReport builds a sanitized diagnostic report suitable for sharing.
func (s *SettingsService) GenerateBugReport(recentLogs []string) string {
	st := s.GetSettings()
	info := s.GetAppInfo()
	var b strings.Builder
	b.WriteString("=== BetterPWDTT Diagnostic Report ===\n")
	b.WriteString(fmt.Sprintf("Version: %s\n", info.Version))
	b.WriteString(fmt.Sprintf("Timestamp: %s\n", time.Now().Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("Elevated: %v\n", info.IsAdmin))
	b.WriteString(fmt.Sprintf("Mode: %s | Obfs: %s | NoDTLS: %v | Transport: %s\n", st.Mode, st.ObfsMode, st.NoDTLS, st.TurnTransport))
	b.WriteString(fmt.Sprintf("VK Auth: %s | AnonPath: %s | Captcha: %s\n", st.VkAuthMode, st.VkAnonPath, st.CaptchaMode))
	b.WriteString(fmt.Sprintf("GoDNS: %s | BypassMode: %s (%d rules)\n", st.GoDNS, st.BypassMode, len(ParseBypassRules(st.BypassRules))))
	b.WriteString(fmt.Sprintf("ConfigDir: %s\n\n", info.ConfigDir))
	b.WriteString("=== Recent Logs ===\n")
	for _, line := range recentLogs {
		b.WriteString(redactSecrets(line) + "\n")
	}
	return b.String()
}

func (s *SettingsService) SaveBugReport(recentLogs []string) (string, error) {
	if _, err := EnsureAppDirs(); err != nil {
		return "", err
	}
	report := s.GenerateBugReport(recentLogs)
	out := filepath.Join(ConfigDir(), "logs", fmt.Sprintf("bugreport-%s.txt", time.Now().Format("20060102-150405")))
	if err := AtomicWrite(out, []byte(report), 0o600); err != nil {
		return "", err
	}
	return out, nil
}

func (s *SettingsService) OpenConfigFolder() error {
	dir, err := EnsureAppDirs()
	if err != nil {
		dir = ConfigDir()
	}
	return exec.Command("explorer.exe", dir).Start()
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(password|pass|token|secret|credential|bearer|privatekey|passphrase)\s*[:=]\s*[^\s,;"]+`),
	regexp.MustCompile(`(?i)(pass|dk)=[^&\s]+`),
}

func redactSecrets(in string) string {
	out := in
	for _, re := range secretPatterns {
		out = re.ReplaceAllString(out, "$1=[REDACTED]")
	}
	return out
}
