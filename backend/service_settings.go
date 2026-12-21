package backend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"betterpwdtt/core"
)

const (
	settingsSchemaVersion   = 3
	maxSettingsFileBytes    = 2 << 20   // 2 MB safety limit against corrupted/bloated files
	maxBypassRuleBytes      = 512 << 10 // 512 KB per routing list (supports 10,000+ rules)
	UpdateGitHubRepo        = "AnarogTheDragon/BetterPWDTT"
	UpdateGitHubURL         = "https://github.com/" + UpdateGitHubRepo
	UpdateGitHubReleasesURL = UpdateGitHubURL + "/releases"
)

// Settings holds persistent user preferences and global tunnel defaults.
type Settings struct {
	SchemaVersion  int    `json:"schemaVersion,omitempty"`
	Theme          string `json:"theme"`          // "dark" | "light" | "system"
	Language       string `json:"language"`       // "en" | "ru"
	MinimizeToTray bool   `json:"minimizeToTray"` // hide to tray on close
	StartMinimized bool   `json:"startMinimized"` // launch hidden to tray
	AutoStart      bool   `json:"autoStart"`      // Windows Task Scheduler logon trigger
	AutoConnect    bool   `json:"autoConnect"`    // connect last active profile on startup
	VerboseLogs    bool   `json:"verboseLogs"`    // opt-in heavy debug logs (DNS, HTTP, ports, workers, OS)
	LogsAutoScroll bool   `json:"logsAutoScroll"` // remember Logs viewer auto-scroll toggle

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
	Workers       int      `json:"workers"`       // default workers per hash (1..64)
	AccountPerHash int     `json:"accountPerHash"`

	GoDNS           string   `json:"goDns"`           // "yandex" | "cloudflare" | "google" | "adguard" | "quad9" | "system" | custom URL
	DNSFallback     []string `json:"dnsFallback"`     // fallback DoH/DNS entries
	CustomDNS       string   `json:"customDns"`       // optional comma-separated IPv4 DNS for Wintun adapter
	BlockOutsideDNS bool     `json:"blockOutsideDns"` // dynamic WFP guard blocking plaintext port 53 outside Wintun (IPv4/IPv6)

	SocksAddr      string `json:"socksAddr"`
	SocksAuth      bool   `json:"socksAuth"`
	SocksUser      string `json:"socksUser"`
	SocksPass      string `json:"socksPass"`
	SetSystemProxy bool   `json:"setSystemProxy"`

	DiagAuto              bool `json:"diagAuto"`
	ConnectTimeoutEnabled bool `json:"connectTimeoutEnabled"`
	AutoRecoverDeadTunnel bool `json:"autoRecoverDeadTunnel"`
	DefaultDirectPort     int  `json:"defaultDirectPort"`
	DefaultRawPort        int  `json:"defaultRawPort"`

	// Split tunneling: IP / CIDR / wildcard / domain-resolved routing ONLY (no .exe filter).
	BypassMode     string `json:"bypassMode"`     // "all" | "exclude" | "whitelist"
	BypassRules    string `json:"bypassRules"`    // newline-separated direct-bypass rules (exclude mode only)
	WhitelistRules string `json:"whitelistRules"` // newline-separated VPN-only rules (whitelist mode only)
	BypassRuGeoIP  bool   `json:"bypassRuGeoIp"`  // offline Russia GeoIP direct bypass (active in exclude mode)

	// Subscription auto-update settings (safe against startup races, active tunnel, and shutdown).
	SubAutoUpdateIntervalHours int  `json:"subAutoUpdateIntervalHours"` // 0 (off) | 3 (default) | 6 | 12
	SubAutoUpdateOnStartup     bool `json:"subAutoUpdateOnStartup"`     // true by default

	// Update checker: target repository is hardcoded to UpdateGitHubRepo and cannot be altered via config/UI.
	// Auto-checks at startup are disabled by default; manual "Check Now" always queries UpdateGitHubRepo.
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
	GitHubRepo    string `json:"githubRepo"`
	GitHubURL     string `json:"githubUrl"`
}

// UpdateCheckResult represents the result of checking GitHub releases.
type UpdateCheckResult struct {
	Available      bool   `json:"available"`
	Configured     bool   `json:"configured"`
	Enabled        bool   `json:"enabled"`
	Repo           string `json:"repo"`
	RepoURL        string `json:"repoUrl"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	ReleaseURL     string `json:"releaseUrl"`
	Notes          string `json:"notes"`
	Error          string `json:"error"`
	CheckedAt      int64  `json:"checkedAt"`
}

var errSettingsLockedWhileActive = errors.New("disconnect the tunnel before changing settings")

// SettingsService manages BetterPWDTT settings, integrity verification, crash protection, autostart, URI scheme, bug reports, and update checks.
type SettingsService struct {
	mu              sync.Mutex
	settings        Settings
	loaded          bool
	recoveryWarning string
	githubAPIBase   string
	isTunnelActive  func() bool
}

// setTunnelActiveChecker registers a callback used to block settings mutations while the tunnel is connecting or connected.
func (s *SettingsService) setTunnelActiveChecker(fn func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.isTunnelActive = fn
}

func (s *SettingsService) tunnelActive() bool {
	s.mu.Lock()
	fn := s.isTunnelActive
	s.mu.Unlock()
	return fn != nil && fn()
}

func NewSettingsService() *SettingsService {
	return &SettingsService{}
}

// ActiveRoutingRules returns the rule list that applies to the current BypassMode.
// Returns empty string in "all" mode because custom rules are ignored when routing all traffic via VPN.
func (s Settings) ActiveRoutingRules() string {
	switch strings.ToLower(strings.TrimSpace(s.BypassMode)) {
	case "exclude":
		return s.BypassRules
	case "whitelist":
		return s.WhitelistRules
	default:
		return ""
	}
}

// DefaultSettings returns safe English-default settings.
func DefaultSettings() Settings {
	return Settings{
		SchemaVersion:      settingsSchemaVersion,
		Theme:              "dark",
		Language:           "en",
		MinimizeToTray:     true,
		StartMinimized:     false,
		AutoStart:             false,
		AutoConnect:           false,
		ConnectTimeoutEnabled: true,
		AutoRecoverDeadTunnel: true,
		VerboseLogs:           false,
		LogsAutoScroll:        true,
		Mode:               "vpn",
		NoDTLS:             false,
		ObfsMode:           "audio",
		TurnTransport:      "tcp",
		VkAuthMode:         "teams",
		VkAnonPath:         "vkcalls",
		CaptchaMode:        "auto",
		Workers:            18,
		AccountPerHash:     8,
		GoDNS:              "yandex",
		DNSFallback:        []string{"77.88.8.8", "1.1.1.1"},
		SocksAddr:          "127.0.0.1:1080",
		SetSystemProxy:     false,
		DiagAuto:           true,
		DefaultDirectPort:  56002,
		DefaultRawPort:     56003,
		BypassMode:                 "all",
		BypassRules:                "",
		WhitelistRules:             "",
		SubAutoUpdateIntervalHours: 3,
		SubAutoUpdateOnStartup:     true,
		UpdateCheckEnabled:         false,
		UpdateRepo:         UpdateGitHubRepo,
	}
}

func settingsFilePath() string {
	return filepath.Join(ConfigDir(), "settings.json")
}

func settingsBackupPath() string {
	return filepath.Join(ConfigDir(), "settings.json.bak")
}

func settingsChecksumPath() string {
	return filepath.Join(ConfigDir(), "settings.json.sha256")
}

func bootGuardPath() string {
	return filepath.Join(ConfigDir(), "startup_guard.json")
}

var allowedGoDNSPresets = map[string]bool{
	"operator":       true,
	"system":         true,
	"yandex":         true,
	"cloudflare":     true,
	"google":         true,
	"adguard":        true,
	"quad9":          true,
	"doh-yandex":     true,
	"doh-cloudflare": true,
	"doh-google":     true,
	"doh-adguard":    true,
	"doh-quad9":      true,
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

func isValidHostPort(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" || containsControlChars(addr) {
		return false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

func isValidHTTPSDoHURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "https://") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != ""
}

func isValidGoDNSValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" || containsControlChars(v) {
		return false
	}
	low := strings.ToLower(v)
	if allowedGoDNSPresets[low] {
		return true
	}
	if strings.HasPrefix(low, "custom:") {
		rest := strings.TrimSpace(v[7:])
		if rest == "" {
			return false
		}
		count := 0
		for _, tok := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
			if !isValidDNSEntry(tok) {
				return false
			}
			count++
		}
		return count > 0
	}
	if strings.HasPrefix(low, "doh:") {
		rest := strings.TrimSpace(v[4:])
		if rest == "" {
			return false
		}
		count := 0
		for _, tok := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if !isValidHTTPSDoHURL(tok) {
				return false
			}
			count++
		}
		return count > 0
	}
	if strings.HasPrefix(low, "https://") {
		return isValidHTTPSDoHURL(v)
	}
	if ip := net.ParseIP(v); ip != nil {
		return true
	}
	return isValidHostPort(v)
}

func isValidDNSEntry(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" || containsControlChars(v) {
		return false
	}
	if ip := net.ParseIP(v); ip != nil {
		return true
	}
	return isValidHostPort(v)
}

func isValidIPv4CSV(csv string) bool {
	if strings.TrimSpace(csv) == "" {
		return true
	}
	if containsControlChars(csv) {
		return false
	}
	for _, tok := range strings.FieldsFunc(csv, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		ip := net.ParseIP(tok)
		if ip == nil || ip.To4() == nil {
			return false
		}
	}
	return true
}

func isValidTurnHostsString(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	if containsControlChars(raw) {
		return false
	}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.ContainsAny(tok, "/\\?#@") {
			return false
		}
		if strings.Contains(tok, ":") {
			if !isValidHostPort(tok) {
				if ip := net.ParseIP(tok); ip == nil {
					return false
				}
			}
		}
	}
	return true
}

// ValidateSettings strictly validates user-supplied or persisted settings before applying or saving.
func ValidateSettings(s Settings) error {
	switch strings.ToLower(strings.TrimSpace(s.Theme)) {
	case "dark", "light", "system":
	default:
		return fmt.Errorf("invalid theme %q (must be dark, light, or system)", s.Theme)
	}
	switch strings.ToLower(strings.TrimSpace(s.Language)) {
	case "en", "ru":
	default:
		return fmt.Errorf("invalid language %q (must be en or ru)", s.Language)
	}
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "vpn", "rawtun", "socks":
	default:
		return fmt.Errorf("invalid tunnel mode %q (must be vpn, rawtun, or socks)", s.Mode)
	}
	switch strings.ToLower(strings.TrimSpace(s.ObfsMode)) {
	case "audio", "video", "unified":
	default:
		return fmt.Errorf("invalid RTP obfuscation mode %q (must be audio, video, or unified)", s.ObfsMode)
	}
	switch strings.ToLower(strings.TrimSpace(s.TurnTransport)) {
	case "udp", "tcp":
	default:
		return fmt.Errorf("invalid TURN transport %q (must be udp or tcp)", s.TurnTransport)
	}
	switch strings.ToLower(strings.TrimSpace(s.VkAuthMode)) {
	case "teams", "anonymous", "account":
	default:
		return fmt.Errorf("invalid VK auth mode %q", s.VkAuthMode)
	}
	switch strings.ToLower(strings.TrimSpace(s.VkAnonPath)) {
	case "vkcalls", "legacy":
	default:
		return fmt.Errorf("invalid VK anonymous path %q", s.VkAnonPath)
	}
	switch strings.ToLower(strings.TrimSpace(s.CaptchaMode)) {
	case "auto", "rjs", "wv":
	default:
		return fmt.Errorf("invalid captcha mode %q", s.CaptchaMode)
	}
	if s.Workers < 1 || s.Workers > 64 {
		return fmt.Errorf("workers must be between 1 and 64 (got %d)", s.Workers)
	}
	if s.AccountPerHash < 1 || s.AccountPerHash > 16 {
		return fmt.Errorf("account connections per hash must be between 1 and 16 (got %d)", s.AccountPerHash)
	}
	if s.DefaultDirectPort < 1 || s.DefaultDirectPort > 65535 {
		return fmt.Errorf("default direct port must be between 1 and 65535 (got %d)", s.DefaultDirectPort)
	}
	if s.DefaultRawPort < 1 || s.DefaultRawPort > 65535 {
		return fmt.Errorf("default raw port must be between 1 and 65535 (got %d)", s.DefaultRawPort)
	}
	if s.DefaultDirectPort == s.DefaultRawPort {
		return fmt.Errorf("default direct port and raw port cannot be the same (%d)", s.DefaultDirectPort)
	}
	if !isValidHostPort(s.SocksAddr) {
		return fmt.Errorf("invalid SOCKS5 listen address %q (expected host:port, e.g. 127.0.0.1:1080)", s.SocksAddr)
	}
	if s.SocksAuth {
		if strings.TrimSpace(s.SocksUser) == "" || strings.TrimSpace(s.SocksPass) == "" {
			return errors.New("SOCKS5 authentication requires both username and password")
		}
		if len(s.SocksUser) > 256 || len(s.SocksPass) > 256 {
			return errors.New("SOCKS5 username/password must not exceed 256 characters")
		}
	}
	if !isValidGoDNSValue(s.GoDNS) {
		return fmt.Errorf("invalid Go DNS / DoH resolver %q (use a preset, IP, or https:// DoH URL)", s.GoDNS)
	}
	for _, entry := range s.DNSFallback {
		if strings.TrimSpace(entry) != "" && !isValidDNSEntry(entry) {
			return fmt.Errorf("invalid fallback DNS server %q", entry)
		}
	}
	if !isValidIPv4CSV(s.CustomDNS) {
		return fmt.Errorf("invalid Wintun custom DNS %q (must be comma-separated IPv4 addresses)", s.CustomDNS)
	}
	if !isValidTurnHostsString(s.TurnHosts) {
		return fmt.Errorf("invalid custom TURN hosts list %q", s.TurnHosts)
	}
	if strings.TrimSpace(s.TurnPort) != "" {
		tp, err := strconv.Atoi(strings.TrimSpace(s.TurnPort))
		if err != nil || tp < 1 || tp > 65535 {
			return fmt.Errorf("TURN port must be empty or 1..65535 (got %q)", s.TurnPort)
		}
	}
	switch strings.ToLower(strings.TrimSpace(s.BypassMode)) {
	case "all", "exclude", "whitelist":
	default:
		return fmt.Errorf("invalid bypass mode %q", s.BypassMode)
	}
	if len(s.BypassRules) > maxBypassRuleBytes || containsControlChars(s.BypassRules) {
		return errors.New("bypass rules contain invalid control characters or exceed 512 KB")
	}
	if len(s.WhitelistRules) > maxBypassRuleBytes || containsControlChars(s.WhitelistRules) {
		return errors.New("whitelist rules contain invalid control characters or exceed 512 KB")
	}
	switch s.SubAutoUpdateIntervalHours {
	case 0, 3, 6, 12:
	default:
		return fmt.Errorf("invalid subscription auto-update interval %d (must be 0, 3, 6, or 12 hours)", s.SubAutoUpdateIntervalHours)
	}
	if s.LastUpdateCheckAt < 0 {
		return errors.New("invalid negative update timestamp")
	}
	return nil
}

// sanitizeSettings coerces any corrupted/out-of-bounds field into safe operating bounds and returns repair notes.
func sanitizeSettings(s Settings) (Settings, []string) {
	def := DefaultSettings()
	var fixes []string

	switch strings.ToLower(strings.TrimSpace(s.Theme)) {
	case "dark", "light", "system":
		s.Theme = strings.ToLower(strings.TrimSpace(s.Theme))
	default:
		s.Theme = def.Theme
		fixes = append(fixes, "theme")
	}
	switch strings.ToLower(strings.TrimSpace(s.Language)) {
	case "en", "ru":
		s.Language = strings.ToLower(strings.TrimSpace(s.Language))
	default:
		s.Language = def.Language
		fixes = append(fixes, "language")
	}
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "vpn", "rawtun", "socks":
		s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	default:
		s.Mode = def.Mode
		fixes = append(fixes, "mode")
	}
	switch strings.ToLower(strings.TrimSpace(s.ObfsMode)) {
	case "audio", "video", "unified":
		s.ObfsMode = strings.ToLower(strings.TrimSpace(s.ObfsMode))
	default:
		s.ObfsMode = def.ObfsMode
		fixes = append(fixes, "obfsMode")
	}
	if strings.EqualFold(strings.TrimSpace(s.TurnTransport), "udp") {
		s.TurnTransport = "udp"
	} else {
		if s.TurnTransport != "" && !strings.EqualFold(strings.TrimSpace(s.TurnTransport), "tcp") {
			fixes = append(fixes, "turnTransport")
		}
		s.TurnTransport = "tcp"
	}
	switch strings.ToLower(strings.TrimSpace(s.VkAuthMode)) {
	case "teams", "anonymous", "account":
		s.VkAuthMode = strings.ToLower(strings.TrimSpace(s.VkAuthMode))
	default:
		s.VkAuthMode = def.VkAuthMode
		fixes = append(fixes, "vkAuthMode")
	}
	if strings.EqualFold(strings.TrimSpace(s.VkAnonPath), "legacy") {
		s.VkAnonPath = "legacy"
	} else {
		if s.VkAnonPath != "" && !strings.EqualFold(strings.TrimSpace(s.VkAnonPath), "vkcalls") {
			fixes = append(fixes, "vkAnonPath")
		}
		s.VkAnonPath = "vkcalls"
	}
	switch strings.ToLower(strings.TrimSpace(s.CaptchaMode)) {
	case "auto", "rjs", "wv":
		s.CaptchaMode = strings.ToLower(strings.TrimSpace(s.CaptchaMode))
	default:
		s.CaptchaMode = def.CaptchaMode
		fixes = append(fixes, "captchaMode")
	}
	if s.Workers < 1 || s.Workers > 64 {
		if s.Workers != 0 {
			fixes = append(fixes, "workers")
		}
		s.Workers = clampInt(s.Workers, 1, 64, def.Workers)
	}
	if s.AccountPerHash < 1 || s.AccountPerHash > 16 {
		if s.AccountPerHash != 0 {
			fixes = append(fixes, "accountPerHash")
		}
		s.AccountPerHash = clampInt(s.AccountPerHash, 1, 16, def.AccountPerHash)
	}
	if !isValidGoDNSValue(s.GoDNS) {
		if s.GoDNS != "" {
			fixes = append(fixes, "goDns")
		}
		s.GoDNS = def.GoDNS
	} else {
		s.GoDNS = strings.TrimSpace(s.GoDNS)
	}

	cleanFallback := make([]string, 0, len(s.DNSFallback))
	for _, item := range s.DNSFallback {
		trimmed := strings.TrimSpace(item)
		if isValidDNSEntry(trimmed) {
			cleanFallback = append(cleanFallback, trimmed)
		} else if trimmed != "" {
			fixes = append(fixes, "dnsFallback")
		}
	}
	if len(cleanFallback) == 0 {
		cleanFallback = append([]string(nil), def.DNSFallback...)
	}
	s.DNSFallback = cleanFallback

	if !isValidIPv4CSV(s.CustomDNS) {
		s.CustomDNS = ""
		fixes = append(fixes, "customDns")
	} else {
		s.CustomDNS = strings.TrimSpace(s.CustomDNS)
	}

	if !isValidTurnHostsString(s.TurnHosts) {
		s.TurnHosts = ""
		fixes = append(fixes, "turnHosts")
	} else {
		s.TurnHosts = strings.TrimSpace(s.TurnHosts)
	}

	if tpStr := strings.TrimSpace(s.TurnPort); tpStr != "" {
		if tp, err := strconv.Atoi(tpStr); err != nil || tp < 1 || tp > 65535 {
			s.TurnPort = ""
			fixes = append(fixes, "turnPort")
		} else {
			s.TurnPort = strconv.Itoa(tp)
		}
	}

	if !isValidHostPort(s.SocksAddr) {
		if s.SocksAddr != "" {
			fixes = append(fixes, "socksAddr")
		}
		s.SocksAddr = def.SocksAddr
	} else {
		s.SocksAddr = strings.TrimSpace(s.SocksAddr)
	}
	if s.SocksAuth && (strings.TrimSpace(s.SocksUser) == "" || strings.TrimSpace(s.SocksPass) == "") {
		s.SocksAuth = false
		fixes = append(fixes, "socksAuth")
	}

	if s.SchemaVersion < settingsSchemaVersion {
		// Migrate legacy pre-v2.0.11 default port pair (56003/56004) to qWDTT server defaults (56002 Direct UDP / 56003 Raw UDP).
		if s.DefaultDirectPort == 56003 && s.DefaultRawPort == 56004 {
			s.DefaultDirectPort = def.DefaultDirectPort
			s.DefaultRawPort = def.DefaultRawPort
		}
		s.SchemaVersion = settingsSchemaVersion
		fixes = append(fixes, "schema_migrated")
	}

	if s.DefaultDirectPort < 1 || s.DefaultDirectPort > 65535 {
		if s.DefaultDirectPort != 0 {
			fixes = append(fixes, "defaultDirectPort")
		}
		s.DefaultDirectPort = def.DefaultDirectPort
	}
	if s.DefaultRawPort < 1 || s.DefaultRawPort > 65535 || s.DefaultRawPort == s.DefaultDirectPort {
		if s.DefaultRawPort != 0 {
			fixes = append(fixes, "defaultRawPort")
		}
		s.DefaultRawPort = def.DefaultRawPort
		if s.DefaultRawPort == s.DefaultDirectPort {
			s.DefaultRawPort = 56003
			if s.DefaultDirectPort == 56003 {
				s.DefaultRawPort = 56004
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(s.BypassMode)) {
	case "all", "exclude", "whitelist":
		s.BypassMode = strings.ToLower(strings.TrimSpace(s.BypassMode))
	default:
		if s.BypassMode != "" {
			fixes = append(fixes, "bypassMode")
		}
		s.BypassMode = def.BypassMode
	}
	if len(s.BypassRules) > maxBypassRuleBytes || containsControlChars(s.BypassRules) {
		s.BypassRules = ""
		fixes = append(fixes, "bypassRules")
	}
	if len(s.WhitelistRules) > maxBypassRuleBytes || containsControlChars(s.WhitelistRules) {
		s.WhitelistRules = ""
		fixes = append(fixes, "whitelistRules")
	}
	if s.BypassMode != "exclude" && s.BypassRuGeoIP {
		s.BypassRuGeoIP = false
	}
	switch s.SubAutoUpdateIntervalHours {
	case 0, 3, 6, 12:
	default:
		s.SubAutoUpdateIntervalHours = def.SubAutoUpdateIntervalHours
		fixes = append(fixes, "subAutoUpdateIntervalHours")
	}

	trimmedRepo := strings.TrimSpace(strings.Trim(s.UpdateRepo, "/"))
	if trimmedRepo != "" && trimmedRepo != UpdateGitHubRepo {
		fixes = append(fixes, "updateRepo")
	}
	s.UpdateRepo = UpdateGitHubRepo
	if s.LastUpdateCheckAt < 0 {
		s.LastUpdateCheckAt = 0
		fixes = append(fixes, "lastUpdateCheckAt")
	}
	return s, fixes
}

func clampInt(v, minV, maxV, fallback int) int {
	if v <= 0 {
		return fallback
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func strictDecodeSettingsBytes(raw []byte) (Settings, error) {
	if len(raw) == 0 {
		return Settings{}, errors.New("empty settings file")
	}
	if len(raw) > maxSettingsFileBytes {
		return Settings{}, fmt.Errorf("settings file exceeds %d bytes", maxSettingsFileBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return Settings{}, errors.New("settings payload is not a JSON object")
	}
	var disk Settings
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&disk); err != nil {
		return Settings{}, err
	}
	if dec.More() {
		return Settings{}, errors.New("trailing garbage after JSON object")
	}
	// Preserve LogsAutoScroll=true default for pre-v2.0.6 settings files that omit the key.
	var rawKeys map[string]json.RawMessage
	if json.Unmarshal(trimmed, &rawKeys) == nil {
		if _, hasAutoScroll := rawKeys["logsAutoScroll"]; !hasAutoScroll {
			disk.LogsAutoScroll = true
		}
		if _, hasConnectTimeout := rawKeys["connectTimeoutEnabled"]; !hasConnectTimeout {
			disk.ConnectTimeoutEnabled = true
		}
		if _, hasAutoRecover := rawKeys["autoRecoverDeadTunnel"]; !hasAutoRecover {
			disk.AutoRecoverDeadTunnel = true
		}
		if _, hasSubInterval := rawKeys["subAutoUpdateIntervalHours"]; !hasSubInterval {
			disk.SubAutoUpdateIntervalHours = 3
		}
		if _, hasSubStartup := rawKeys["subAutoUpdateOnStartup"]; !hasSubStartup {
			disk.SubAutoUpdateOnStartup = true
		}
		if _, hasWhitelistRules := rawKeys["whitelistRules"]; !hasWhitelistRules {
			if strings.EqualFold(strings.TrimSpace(disk.BypassMode), "whitelist") && strings.TrimSpace(disk.BypassRules) != "" {
				disk.WhitelistRules = disk.BypassRules
				disk.BypassRules = ""
			} else if strings.TrimSpace(disk.BypassRules) != "" && strings.TrimSpace(disk.BypassRules) == strings.TrimSpace(BlockedSitesWhitelistPreset()) {
				// Auto-heal configs where the whitelist starter preset leaked into bypassRules before separation.
				disk.WhitelistRules = disk.BypassRules
				disk.BypassRules = ""
			}
		}
	}
	if encPass := disk.SocksPass; encPass != "" {
		plain, err := UnprotectString(encPass)
		if err != nil {
			// Clear undecryptable DPAPI ciphertext safely rather than crashing or breaking auth
			disk.SocksPass = ""
			disk.SocksAuth = false
		} else {
			disk.SocksPass = plain
		}
	}
	return disk, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func tryReadVerifiedSettingsFile(dataPath, sumPath string, requireChecksum bool) (Settings, []string, error) {
	info, err := os.Stat(dataPath)
	if err != nil {
		return Settings{}, nil, err
	}
	if info.IsDir() || info.Size() <= 0 || info.Size() > maxSettingsFileBytes {
		return Settings{}, nil, fmt.Errorf("invalid settings file size %d", info.Size())
	}
	raw, err := os.ReadFile(dataPath)
	if err != nil {
		return Settings{}, nil, err
	}
	if sumBytes, sumErr := os.ReadFile(sumPath); sumErr == nil {
		expected := strings.TrimSpace(string(sumBytes))
		if expected != "" && !strings.EqualFold(expected, sha256Hex(raw)) {
			// File bytes modified externally or partially corrupted: only allow if strict decode AND validation pass zero repairs
			disk, decErr := strictDecodeSettingsBytes(raw)
			if decErr != nil {
				return Settings{}, nil, fmt.Errorf("checksum mismatch & malformed JSON: %w", decErr)
			}
			if valErr := ValidateSettings(disk); valErr != nil {
				return Settings{}, nil, fmt.Errorf("checksum mismatch & invalid values: %w", valErr)
			}
			return disk, []string{"checksum_resynced"}, nil
		}
	} else if requireChecksum {
		return Settings{}, nil, errors.New("missing backup checksum")
	}

	disk, err := strictDecodeSettingsBytes(raw)
	if err != nil {
		return Settings{}, nil, err
	}
	clean, fixes := sanitizeSettings(disk)
	return clean, fixes, nil
}

func quarantineDamagedFile(path string) {
	if _, err := os.Stat(path); err != nil {
		return
	}
	dst := fmt.Sprintf("%s.corrupt.%d", path, time.Now().Unix())
	_ = os.Rename(path, dst)
}

func (s *SettingsService) ensureLoadedLocked() {
	if s.loaded {
		return
	}
	s.settings = DefaultSettings()

	mainPath := settingsFilePath()
	sumPath := settingsChecksumPath()
	bakPath := settingsBackupPath()

	_, statErr := os.Stat(mainPath)
	switch {
	case os.IsNotExist(statErr):
		// First launch or missing main file: try backup before falling back to defaults
		if bak, _, err := tryReadVerifiedSettingsFile(bakPath, "", false); err == nil {
			s.settings = bak
			s.recoveryWarning = "Recovered settings from backup because settings.json was missing."
			_ = s.persistLocked()
		} else {
			_ = s.persistLocked()
		}

	default:
		disk, fixes, err := tryReadVerifiedSettingsFile(mainPath, sumPath, false)
		if err != nil {
			quarantineDamagedFile(mainPath)
			if bak, _, bakErr := tryReadVerifiedSettingsFile(bakPath, "", false); bakErr == nil {
				s.settings = bak
				s.recoveryWarning = fmt.Sprintf("Damaged settings file was quarantined (%v); restored last known good backup.", err)
			} else {
				s.settings = DefaultSettings()
				s.recoveryWarning = fmt.Sprintf("Damaged settings file was quarantined (%v); reset to safe defaults to prevent a crash loop.", err)
			}
			_ = s.persistLocked()
		} else {
			s.settings = disk
			if len(fixes) > 0 {
				var realFixes []string
				for _, f := range fixes {
					if f != "checksum_resynced" && f != "schema_migrated" {
						realFixes = append(realFixes, f)
					}
				}
				if len(realFixes) > 0 {
					s.recoveryWarning = fmt.Sprintf("Repaired invalid settings fields (%s) before startup.", strings.Join(realFixes, ", "))
				}
				_ = s.persistLocked()
			}
		}
	}

	// Startup crash-loop guard: if previous startup crashed repeatedly before completing, disable AutoConnect safely.
	if s.checkAndIncrementBootGuardLocked() && s.settings.AutoConnect {
		s.settings.AutoConnect = false
		msg := "Detected repeated unfinished startups — disabled Auto-Connect to prevent a crash loop."
		if s.recoveryWarning != "" {
			s.recoveryWarning += " " + msg
		} else {
			s.recoveryWarning = msg
		}
		_ = s.persistLocked()
	}

	s.settings.AutoStart = IsAutoStartEnabled()
	core.SetVerboseLogging(s.settings.VerboseLogs)
	s.loaded = true
	if s.recoveryWarning != "" {
		AppLogf("WARNING", "[SETTINGS] %s", s.recoveryWarning)
	} else {
		AppLog("INFO", appTrf("[SETTINGS] Loaded settings (lang=%s, debug=%v, mode=%s, vkAuth=%s, goDns=%s, connectTimeout=%v)", "[SETTINGS] Загружены настройки (lang=%s, debug=%v, mode=%s, vkAuth=%s, goDns=%s, таймаутПодкл=%v)",
			s.settings.Language, s.settings.VerboseLogs, s.settings.Mode, s.settings.VkAuthMode, s.settings.GoDNS, s.settings.ConnectTimeoutEnabled))
	}
}

type bootGuardState struct {
	PendingCount int   `json:"pendingCount"`
	UpdatedAt    int64 `json:"updatedAt"`
}

func (s *SettingsService) checkAndIncrementBootGuardLocked() bool {
	p := bootGuardPath()
	var st bootGuardState
	if raw, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	crashedLoop := st.PendingCount >= 2
	st.PendingCount++
	st.UpdatedAt = time.Now().Unix()
	if data, err := json.Marshal(st); err == nil {
		_ = AtomicWrite(p, data, 0o600)
	}
	return crashedLoop
}

// MarkStartupHealthy clears the crash-loop counter once startup succeeds cleanly.
func (s *SettingsService) MarkStartupHealthy() {
	_ = os.Remove(bootGuardPath())
}

// ConsumeRecoveryWarning returns and clears any settings repair or crash-recovery warning message.
func (s *SettingsService) ConsumeRecoveryWarning() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	w := s.recoveryWarning
	s.recoveryWarning = ""
	return w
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
	sum := sha256Hex(data)
	if err := AtomicWrite(settingsFilePath(), data, 0o600); err != nil {
		return err
	}
	if err := AtomicWrite(settingsChecksumPath(), []byte(sum+"\n"), 0o600); err != nil {
		return err
	}
	_ = AtomicWrite(settingsBackupPath(), data, 0o600)
	return nil
}

func (s *SettingsService) GetSettings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	return s.settings
}

func (s *SettingsService) SaveSettings(next Settings) (Settings, error) {
	if s.tunnelActive() {
		AppLog("WARNING", appTr("[SETTINGS] Blocked settings update while tunnel is active", "[SETTINGS] Изменение настроек заблокировано при активном туннеле"))
		return s.GetSettings(), errSettingsLockedWhileActive
	}
	if err := ValidateSettings(next); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] Rejected invalid settings update: %v", "[SETTINGS] Отклонены некорректные настройки: %v", err))
		return s.GetSettings(), err
	}
	next.SchemaVersion = settingsSchemaVersion
	normalized, _ := sanitizeSettings(next)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()

	prev := s.settings
	prevBypass := s.settings.BypassRules
	prevWhitelist := s.settings.WhitelistRules
	if normalized.AutoStart != s.settings.AutoStart {
		if err := SetAutoStart(normalized.AutoStart); err != nil {
			AppLog("ERROR", appTrf("[SETTINGS] Failed updating Windows Auto-Start (%v): %v", "[SETTINGS] Ошибка настройки автозапуска Windows (%v): %v", normalized.AutoStart, err))
			return s.settings, err
		}
	}
	s.settings = normalized
	core.SetVerboseLogging(s.settings.VerboseLogs)
	if prevBypass != normalized.BypassRules || prevWhitelist != normalized.WhitelistRules {
		ClearBypassResolveCache()
	}
	if err := s.persistLocked(); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] Failed persisting settings: %v", "[SETTINGS] Не удалось сохранить настройки: %v", err))
		return s.settings, err
	}
	if diff := summarizeSettingsDiff(prev, normalized); diff != "" {
		AppLog("INFO", appTrf("[SETTINGS] Updated: %s", "[SETTINGS] Обновлены настройки: %s", diff))
	}
	emitEvent("settings:changed", s.settings)
	return s.settings, nil
}

// ResetSettings restores safe factory defaults (English UI, safe ports, autoConnect off).
func (s *SettingsService) ResetSettings() (Settings, error) {
	if s.tunnelActive() {
		AppLog("WARNING", appTr("[SETTINGS] Blocked settings reset while tunnel is active", "[SETTINGS] Сброс настроек заблокирован при активном туннеле"))
		return s.GetSettings(), errSettingsLockedWhileActive
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	def := DefaultSettings()
	def.ActiveProfileID = s.settings.ActiveProfileID
	def.ActiveGroupID = s.settings.ActiveGroupID
	def.AutoStart = s.settings.AutoStart
	s.settings = def
	core.SetVerboseLogging(s.settings.VerboseLogs)
	ClearBypassResolveCache()
	if err := s.persistLocked(); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] ResetSettings persist failed: %v", "[SETTINGS] Не удалось сохранить сброшенные настройки: %v", err))
		return s.settings, err
	}
	AppLog("INFO", appTr("[SETTINGS] Restored factory default settings", "[SETTINGS] Восстановлены настройки по умолчанию"))
	emitEvent("settings:changed", s.settings)
	return s.settings, nil
}

// SetLogPreferences updates Debug mode (VerboseLogs) and LogsAutoScroll atomically without overwriting draft settings.
func (s *SettingsService) SetLogPreferences(verboseLogs, logsAutoScroll bool) (Settings, error) {
	if s.tunnelActive() {
		AppLog("WARNING", appTr("[SETTINGS] Blocked log preferences update while tunnel is active", "[SETTINGS] Изменение параметров логирования заблокировано при активном туннеле"))
		return s.GetSettings(), errSettingsLockedWhileActive
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	prevDebug := s.settings.VerboseLogs
	prevScroll := s.settings.LogsAutoScroll
	s.settings.VerboseLogs = verboseLogs
	s.settings.LogsAutoScroll = logsAutoScroll
	core.SetVerboseLogging(verboseLogs)
	if err := s.persistLocked(); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] Failed updating log preferences: %v", "[SETTINGS] Не удалось обновить параметры логирования: %v", err))
		return s.settings, err
	}
	if prevDebug != verboseLogs || prevScroll != logsAutoScroll {
		AppLog("INFO", appTrf("[SETTINGS] Log preferences updated: debug=%v (was %v), autoScroll=%v (was %v)", "[SETTINGS] Параметры логирования обновлены: debug=%v (было %v), автопрокрутка=%v (было %v)", verboseLogs, prevDebug, logsAutoScroll, prevScroll))
	}
	emitEvent("settings:changed", s.settings)
	return s.settings, nil
}

// SetActiveSelection updates activeProfileId / activeGroupId directly without disturbing other settings.
func (s *SettingsService) SetActiveSelection(profileID, groupID string) error {
	if s.tunnelActive() {
		AppLog("WARNING", appTr("[SETTINGS] Blocked active profile switch while tunnel is active", "[SETTINGS] Переключение активного профиля заблокировано при активном туннеле"))
		return errSettingsLockedWhileActive
	}
	s.mu.Lock()
	s.ensureLoadedLocked()
	changed := s.settings.ActiveProfileID != profileID || (groupID != "" && s.settings.ActiveGroupID != groupID)
	s.settings.ActiveProfileID = profileID
	if groupID != "" {
		s.settings.ActiveGroupID = groupID
	}
	err := s.persistLocked()
	snap := s.settings
	s.mu.Unlock()
	if err == nil && changed {
		emitEvent("settings:changed", snap)
	}
	return err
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
		GitHubRepo:    UpdateGitHubRepo,
		GitHubURL:     UpdateGitHubURL,
	}
}

func (s *SettingsService) apiBase() string {
	if s != nil && s.githubAPIBase != "" {
		return strings.TrimRight(s.githubAPIBase, "/")
	}
	return "https://api.github.com"
}

func (s *SettingsService) RegisterURIHandlers() error {
	if err := RegisterURIHandlers(); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] RegisterURIHandlers failed: %v", "[SETTINGS] Не удалось зарегистрировать URI-обработчики: %v", err))
		return err
	}
	AppLog("INFO", appTr("[SETTINGS] Registered qwdtt:// and wdtt:// URI protocol handlers", "[SETTINGS] Зарегистрированы URI-обработчики qwdtt:// и wdtt://"))
	return nil
}

func (s *SettingsService) SetAutoStart(enabled bool) error {
	if s.tunnelActive() {
		AppLog("WARNING", appTr("[SETTINGS] Blocked autostart update while tunnel is active", "[SETTINGS] Изменение автозапуска заблокировано при активном туннеле"))
		return errSettingsLockedWhileActive
	}
	if err := SetAutoStart(enabled); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] SetAutoStart(%v) failed: %v", "[SETTINGS] Ошибка настройки автозапуска (%v): %v", enabled, err))
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	s.settings.AutoStart = enabled
	AppLog("INFO", appTrf("[SETTINGS] Windows Auto-Start updated: enabled=%v", "[SETTINGS] Автозапуск Windows обновлён: enabled=%v", enabled))
	return s.persistLocked()
}

// CheckForUpdates queries GitHub Releases for the hardcoded repository UpdateGitHubRepo.
// User config / external edits to settings.json cannot change which repository is queried.
func (s *SettingsService) CheckForUpdates() UpdateCheckResult {
	s.mu.Lock()
	s.ensureLoadedLocked()
	enabled := s.settings.UpdateCheckEnabled
	s.mu.Unlock()
	AppLog("INFO", appTrf("[SETTINGS] Checking GitHub releases for %s (current=v%s)", "[SETTINGS] Проверка обновлений на GitHub для %s (текущая=v%s)", UpdateGitHubRepo, AppVersion))

	now := time.Now().Unix()
	res := UpdateCheckResult{
		Enabled:        enabled,
		Configured:     true,
		Repo:           UpdateGitHubRepo,
		RepoURL:        UpdateGitHubURL,
		CurrentVersion: AppVersion,
		CheckedAt:      now,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.apiBase()+"/repos/"+UpdateGitHubRepo+"/releases/latest", nil)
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
	res.ReleaseURL = sanitizeOfficialGitHubURL(release.HTMLURL, UpdateGitHubReleasesURL)
	res.Notes = release.Body
	res.Available = isNewerSemver(res.LatestVersion, AppVersion)

	s.mu.Lock()
	s.settings.LastUpdateCheckAt = now
	_ = s.persistLocked()
	s.mu.Unlock()
	AppLog("INFO", appTrf("[SETTINGS] GitHub release check complete: current=v%s latest=v%s updateAvailable=%v", "[SETTINGS] Проверка обновлений на GitHub завершена: текущая=v%s последняя=v%s доступно=%v", AppVersion, res.LatestVersion, res.Available))

	return res
}

// CheckForUpdatesIfEnabled runs an update check only when automatic checks are enabled in settings.
func (s *SettingsService) CheckForUpdatesIfEnabled() UpdateCheckResult {
	s.mu.Lock()
	s.ensureLoadedLocked()
	enabled := s.settings.UpdateCheckEnabled
	s.mu.Unlock()
	AppLog("INFO", appTrf("[SETTINGS] Auto-checking GitHub releases for %s (current=v%s, enabled=%v)", "[SETTINGS] Автопроверка обновлений на GitHub для %s (текущая=v%s, включена=%v)", UpdateGitHubRepo, AppVersion, enabled))
	if !enabled {
		return UpdateCheckResult{
			Enabled:        false,
			Configured:     true,
			Repo:           UpdateGitHubRepo,
			RepoURL:        UpdateGitHubURL,
			CurrentVersion: AppVersion,
			CheckedAt:      time.Now().Unix(),
		}
	}
	return s.CheckForUpdates()
}

// OpenGitHubPage opens the hardcoded BetterPWDTT GitHub repository or releases page in the default browser.
func (s *SettingsService) OpenGitHubPage(targetURL string) error {
	trimmed := strings.TrimSpace(targetURL)
	fallback := UpdateGitHubURL
	if trimmed == "releases" {
		fallback = UpdateGitHubReleasesURL
	}
	dest := sanitizeOfficialGitHubURL(trimmed, fallback)
	AppLog("INFO", appTrf("[SETTINGS] Opening GitHub URL: %s", "[SETTINGS] Открытие страницы GitHub: %s", dest))
	if a := getApp(); a != nil && a.Browser != nil {
		if err := a.Browser.OpenURL(dest); err == nil {
			return nil
		}
	}
	return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", dest).Start()
}

func sanitizeOfficialGitHubURL(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\"'<>") {
		return fallback
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Host, "github.com") {
		return fallback
	}
	expectedPrefix := "/" + UpdateGitHubRepo
	if u.Path != expectedPrefix && !strings.HasPrefix(u.Path, expectedPrefix+"/") {
		return fallback
	}
	return u.String()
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
	b.WriteString(fmt.Sprintf("GoDNS: %s | BlockOutsideDNS: %v | BypassMode: %s | BypassRuGeoIP: %v (bypass=%d whitelist=%d rules) | SubAutoUpdate: %dh (startup=%v) | AutoRecoverDeadTunnel: %v\n", st.GoDNS, st.BlockOutsideDNS, st.BypassMode, st.BypassRuGeoIP, len(ParseBypassRules(st.BypassRules)), len(ParseBypassRules(st.WhitelistRules)), st.SubAutoUpdateIntervalHours, st.SubAutoUpdateOnStartup, st.AutoRecoverDeadTunnel))
	b.WriteString(fmt.Sprintf("ConfigDir: %s\n\n", info.ConfigDir))
	b.WriteString("=== Recent Logs ===\n")
	for _, line := range recentLogs {
		b.WriteString(redactSecrets(line) + "\n")
	}
	return b.String()
}

func (s *SettingsService) SaveBugReport(recentLogs []string) (string, error) {
	logsDir, err := EnsureLogsDir()
	if err != nil {
		return "", err
	}
	report := s.GenerateBugReport(recentLogs)
	out := filepath.Join(logsDir, fmt.Sprintf("bugreport-%s.txt", time.Now().Format("02-01-2006_15-04-05")))
	if err := AtomicWrite(out, []byte(report), 0o600); err != nil {
		AppLog("ERROR", appTrf("[SETTINGS] Failed saving bug report: %v", "[SETTINGS] Не удалось сохранить отчёт об ошибке: %v", err))
		return "", err
	}
	AppLog("INFO", appTrf("[SETTINGS] Saved redacted bug report to %s", "[SETTINGS] Обезличенный отчёт сохранён в %s", out))
	return out, nil
}

func (s *SettingsService) OpenConfigFolder() error {
	dir, err := EnsureAppDirs()
	if err != nil {
		dir = ConfigDir()
	}
	AppLog("INFO", appTrf("[SETTINGS] Opening config directory: %s", "[SETTINGS] Открытие папки конфигурации: %s", dir))
	return exec.Command("explorer.exe", dir).Start()
}

func (s *SettingsService) OpenLogsFolder() error {
	dir, err := EnsureLogsDir()
	if err != nil {
		return err
	}
	AppLog("INFO", appTrf("[SETTINGS] Opening logs folder: %s", "[SETTINGS] Открытие папки логов: %s", dir))
	return exec.Command("explorer.exe", dir).Start()
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(sockspass|password|pass|token|secret|credential|bearer|privatekey|passphrase)\s*[:=]\s*[^\s,;"]+`),
	regexp.MustCompile(`(?i)\b(pass|dk)=[^&\s]+`),
}

func redactSecrets(in string) string {
	out := in
	for _, re := range secretPatterns {
		out = re.ReplaceAllString(out, "$1=[REDACTED]")
	}
	return out
}
