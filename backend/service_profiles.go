package backend

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"betterpwdtt/core"
)

// Profile defines one saved VPN/proxy connection configuration.
type Profile struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	GroupID        string   `json:"groupId"`
	ServerAddr     string   `json:"serverAddr"` // IP:DTLS_PORT
	Password       string   `json:"password"`
	Hashes         []string `json:"hashes"`
	Workers        int      `json:"workers"`
	RawPort        int      `json:"rawPort"`
	DirectPort     int      `json:"directPort"`
	DiagKey        string   `json:"diagKey"`
	AdminPort      int      `json:"adminPort"`
	AdminPin       string   `json:"adminPin"`
	ModeOverride   string   `json:"modeOverride"`   // "" | "vpn" | "rawtun" | "socks"
	ObfsOverride   string   `json:"obfsOverride"`   // "" | "audio" | "video" | "unified"
	NoDTLSOverride string   `json:"noDtlsOverride"` // "" | "true" | "false"
	SubscriptionID string   `json:"subscriptionId"`
	SortOrder      int      `json:"sortOrder"`
	LastLatencyMs  int64    `json:"lastLatencyMs"`
	CreatedAt      int64    `json:"createdAt"`
	UpdatedAt      int64    `json:"updatedAt"`
}

// ProfileGroup organizes profiles visually and optionally links a subscription.
type ProfileGroup struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	SubscriptionID  string `json:"subscriptionId"`
	SubscriptionURL string `json:"subscriptionUrl"`
	Collapsed       bool   `json:"collapsed"`
	SortOrder       int    `json:"sortOrder"`
}

// Subscription stores a remote profile feed URL and parsed usage/expiry metadata.
type Subscription struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	CustomName          bool   `json:"customName,omitempty"`
	URL                 string `json:"url"`
	GroupID             string `json:"groupId"`
	UpdatedAt           int64  `json:"updatedAt"`
	ProfileCount        int    `json:"profileCount"`
	LastError           string `json:"lastError"`
	Description         string `json:"description,omitempty"`
	UploadBytes         int64  `json:"uploadBytes,omitempty"`
	DownloadBytes       int64  `json:"downloadBytes,omitempty"`
	TotalBytes          int64  `json:"totalBytes,omitempty"`
	ExpireAt            int64  `json:"expireAt,omitempty"`
	UpdateIntervalHours int    `json:"updateIntervalHours,omitempty"`
}

// ImportResult summarizes URI, JSON, or subscription import results.
type ImportResult struct {
	Profiles []Profile `json:"profiles"`
	Added    int       `json:"added"`
	Updated  int       `json:"updated"`
	Removed  int       `json:"removed"`
	GroupID  string    `json:"groupId"`
	Error    string    `json:"error,omitempty"`
}

// ProfileSelfStatus represents self-service quota & device bindings from /api/profile/status.
type ProfileSelfStatus struct {
	Active         bool   `json:"active"`
	MaxDevices     int    `json:"maxDevices"`
	BoundDevices   int    `json:"boundDevices"`
	ActiveDevices  int    `json:"activeDevices"`
	OwnDeviceID    string `json:"ownDeviceId"`
	IsCurrentBound bool   `json:"isCurrentBound"`
	ExpiresAt      int64  `json:"expiresAt"`
}

type profilesDiskState struct {
	Profiles      []Profile      `json:"profiles"`
	Groups        []ProfileGroup `json:"groups"`
	Subscriptions []Subscription `json:"subscriptions"`
}

type qwdttConfFile struct {
	Name           string          `json:"name"`
	Peer           string          `json:"peer"`
	VkHashes       string          `json:"vkHashes"`
	Hashes         json.RawMessage `json:"hashes,omitempty"`
	WorkersPerHash int             `json:"workersPerHash"`
	ListenPort     int             `json:"listenPort"`
	Password       string          `json:"password"`
	DiagKey        string          `json:"diagKey,omitempty"`
	RawPort        int             `json:"rawPort,omitempty"`
	DirectPort     int             `json:"directPort,omitempty"`
}

type importedConfJSON struct {
	qwdttConfFile
	Workers      int    `json:"workers,omitempty"`
	Pass         string `json:"pass,omitempty"`
	Dk           string `json:"dk,omitempty"`
	RawSnake     int    `json:"raw_port,omitempty"`
	RawShort     int    `json:"raw,omitempty"`
	DirectSnake  int    `json:"direct_port,omitempty"`
	DirectShort  int    `json:"direct,omitempty"`
	DTLSPort     int    `json:"dtlsPort,omitempty"`
	DTLSSnake    int    `json:"dtls_port,omitempty"`
	ServerPort   int    `json:"serverPort,omitempty"`
	ServerSnake  int    `json:"server_port,omitempty"`
	Mode         string `json:"mode,omitempty"`
	ModeOverride string `json:"modeOverride,omitempty"`
	Obfs         string `json:"obfs,omitempty"`
	ObfsOverride string `json:"obfsOverride,omitempty"`
	NoDTLS       *bool  `json:"noDtls,omitempty"`
	NoDTLSSnake  *bool  `json:"no_dtls,omitempty"`
	NoDTLSOvr    string `json:"noDtlsOverride,omitempty"`
}

// ProfilesService manages profiles, groups, subscriptions, imports/exports, and profile self-service.
type ProfilesService struct {
	mu              sync.Mutex
	settings        *SettingsService
	state           profilesDiskState
	loaded          bool
	pendingDeepLink string

	// Subscription auto-update lifecycle & race protection.
	isTunnelActive      func() bool
	refreshOpMu         sync.Mutex
	shuttingDown        atomic.Bool
	autoMu              sync.Mutex
	autoStarted         bool
	autoRootCtx         context.Context
	autoRootCancel      context.CancelFunc
	autoRunCancel       context.CancelFunc
	autoRunDone         chan struct{}
	autoWg              sync.WaitGroup
	autoWakeCh          chan struct{}
	autoTickEvery       time.Duration
	autoDisconnectDelay time.Duration
	lastAutoAttempt     map[string]int64
	deferredWhileActive bool
	deferredLogged      bool
}

func (s *ProfilesService) QueueDeepLink(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	s.mu.Lock()
	s.pendingDeepLink = raw
	s.mu.Unlock()
	emitEvent("app:deeplink", raw)
}

func (s *ProfilesService) ConsumePendingDeepLink() string {
	s.mu.Lock()
	v := s.pendingDeepLink
	s.pendingDeepLink = ""
	s.mu.Unlock()
	return v
}

func NewProfilesService(settings *SettingsService) *ProfilesService {
	return &ProfilesService{
		settings:            settings,
		autoWakeCh:          make(chan struct{}, 1),
		autoTickEvery:       1 * time.Minute,
		autoDisconnectDelay: 2500 * time.Millisecond,
		lastAutoAttempt:     map[string]int64{},
	}
}

func profilesFilePath() string {
	return filepath.Join(ConfigDir(), "profiles.json")
}

func (s *ProfilesService) ensureLoadedLocked() {
	if s.loaded {
		return
	}
	s.state = profilesDiskState{}
	raw, err := os.ReadFile(profilesFilePath())
	if err == nil {
		var disk profilesDiskState
		if json.Unmarshal(raw, &disk) == nil {
			for i := range disk.Profiles {
				disk.Profiles[i] = unprotectProfile(disk.Profiles[i])
			}
			s.state = disk
		}
	}
	if len(s.state.Groups) == 0 {
		s.state.Groups = []ProfileGroup{{
			ID:        "default",
			Name:      "Default",
			SortOrder: 0,
		}}
	}
	s.loaded = true
	AppLog("INFO", appTrf(
		"[PROFILES] Loaded %d profile(s), %d group(s), %d subscription(s)",
		"[PROFILES] Загружено: профилей=%d, групп=%d, подписок=%d",
		len(s.state.Profiles), len(s.state.Groups), len(s.state.Subscriptions),
	))
}

func protectProfile(p Profile) Profile {
	if p.Password != "" {
		if enc, err := ProtectString(p.Password); err == nil {
			p.Password = enc
		}
	}
	if p.DiagKey != "" {
		if enc, err := ProtectString(p.DiagKey); err == nil {
			p.DiagKey = enc
		}
	}
	return p
}

func unprotectProfile(p Profile) Profile {
	if p.Password != "" {
		if plain, err := UnprotectString(p.Password); err == nil {
			p.Password = plain
		}
	}
	if p.DiagKey != "" {
		if plain, err := UnprotectString(p.DiagKey); err == nil {
			p.DiagKey = plain
		}
	}
	return p
}

func (s *ProfilesService) persistLocked() error {
	disk := profilesDiskState{
		Groups:        append([]ProfileGroup(nil), s.state.Groups...),
		Subscriptions: append([]Subscription(nil), s.state.Subscriptions...),
		Profiles:      make([]Profile, len(s.state.Profiles)),
	}
	for i, p := range s.state.Profiles {
		disk.Profiles[i] = protectProfile(p)
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(profilesFilePath(), data, 0o600)
}

func (s *ProfilesService) ListProfiles() []Profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	out := append([]Profile(nil), s.state.Profiles...)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].SortOrder < out[j].SortOrder
	})
	return out
}

func (s *ProfilesService) GetProfile(id string) (Profile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	for _, p := range s.state.Profiles {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}

func firstValidPort(candidates ...int) int {
	for _, p := range candidates {
		if p >= 1 && p <= 65535 {
			return p
		}
	}
	return 0
}

func normalizeProfileModeOverride(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "vpn", "rawtun", "socks":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func normalizeProfileObfsOverride(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "audio", "video", "unified":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func normalizeProfileNoDTLSOverride(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "false":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func ensurePeerAddrWithPort(peer string, fallbackPort int) string {
	trimmed := strings.TrimSpace(peer)
	if trimmed == "" {
		return ""
	}
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = defaultServerDTLSPort
	}
	h, port := splitServerHostAndPort(trimmed, fallbackPort)
	if h == "" {
		return trimmed
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

func normalizeProfile(p Profile) Profile {
	now := time.Now().Unix()
	if strings.TrimSpace(p.ID) == "" {
		p.ID = newID()
	}
	if strings.TrimSpace(p.GroupID) == "" {
		p.GroupID = "default"
	}
	p.Name = strings.TrimSpace(p.Name)
	p.ServerAddr = ensurePeerAddrWithPort(p.ServerAddr, defaultServerDTLSPort)
	p.RawPort = firstValidPort(p.RawPort)
	p.DirectPort = firstValidPort(p.DirectPort)
	p.ModeOverride = normalizeProfileModeOverride(p.ModeOverride)
	p.ObfsOverride = normalizeProfileObfsOverride(p.ObfsOverride)
	p.NoDTLSOverride = normalizeProfileNoDTLSOverride(p.NoDTLSOverride)
	p.Hashes = core.ParseHashes(strings.Join(p.Hashes, ","))
	if p.Workers <= 0 {
		p.Workers = 1
	}
	if p.AdminPort <= 0 {
		p.AdminPort = 56002
	}
	if p.CreatedAt == 0 {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if p.Name == "" {
		if h := serverHostFromAddr(p.ServerAddr); h != "" {
			p.Name = h
		} else {
			p.Name = "Profile"
		}
	}
	return p
}

func (s *ProfilesService) SaveProfile(p Profile) (Profile, error) {
	p = normalizeProfile(p)
	if p.ServerAddr == "" {
		return Profile{}, errors.New("server address is required")
	}
	if strings.TrimSpace(p.Password) == "" {
		return Profile{}, errors.New("profile password is required")
	}

	s.mu.Lock()
	s.ensureLoadedLocked()
	updated := false
	for i := range s.state.Profiles {
		if s.state.Profiles[i].ID == p.ID {
			if p.SortOrder == 0 {
				p.SortOrder = s.state.Profiles[i].SortOrder
			}
			p.CreatedAt = s.state.Profiles[i].CreatedAt
			s.state.Profiles[i] = p
			updated = true
			break
		}
	}
	if !updated {
		p.SortOrder = len(s.state.Profiles)
		s.state.Profiles = append(s.state.Profiles, p)
	}
	err := s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		return Profile{}, err
	}
	if updated {
		AppLog("INFO", appTrf("[PROFILES] Updated profile %q (%s)", "[PROFILES] Обновлён профиль %q (%s)", p.Name, p.ServerAddr))
	} else {
		AppLog("INFO", appTrf("[PROFILES] Created profile %q (%s)", "[PROFILES] Создан профиль %q (%s)", p.Name, p.ServerAddr))
	}
	if s.settings != nil && s.settings.GetSettings().ActiveProfileID == "" {
		_ = s.settings.SetActiveSelection(p.ID, p.GroupID)
	}
	emitEvent("profiles:changed", s.ListProfiles())
	return p, nil
}

func (s *ProfilesService) UpdateLatency(id string, ms int64) {
	s.mu.Lock()
	s.ensureLoadedLocked()
	changed := false
	for i := range s.state.Profiles {
		if s.state.Profiles[i].ID == id {
			s.state.Profiles[i].LastLatencyMs = ms
			changed = true
			break
		}
	}
	if changed {
		_ = s.persistLocked()
	}
	s.mu.Unlock()
	if changed {
		emitEvent("profiles:changed", s.ListProfiles())
	}
}

func (s *ProfilesService) DeleteProfile(id string) error {
	s.mu.Lock()
	s.ensureLoadedLocked()
	var deletedName string
	filtered := make([]Profile, 0, len(s.state.Profiles))
	for _, p := range s.state.Profiles {
		if p.ID != id {
			filtered = append(filtered, p)
		} else {
			deletedName = p.Name
		}
	}
	s.state.Profiles = filtered
	err := s.persistLocked()
	var fallbackID string
	if len(filtered) > 0 {
		fallbackID = filtered[0].ID
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	AppLog("INFO", appTrf("[PROFILES] Deleted profile %q (id=%s)", "[PROFILES] Удалён профиль %q (id=%s)", deletedName, id))
	if s.settings != nil && s.settings.GetSettings().ActiveProfileID == id {
		_ = s.settings.SetActiveSelection(fallbackID, "")
	}
	emitEvent("profiles:changed", s.ListProfiles())
	return nil
}

func (s *ProfilesService) SetActiveProfile(id string) error {
	p, ok := s.GetProfile(id)
	if !ok {
		return errors.New("profile not found")
	}
	if s.settings != nil {
		if err := s.settings.SetActiveSelection(p.ID, p.GroupID); err != nil {
			return err
		}
	}
	AppLog("INFO", appTrf("[PROFILES] Selected server profile %q (%s, id=%s)", "[PROFILES] Выбран профиль %q (%s, id=%s)", p.Name, p.ServerAddr, p.ID))
	return nil
}

func (s *ProfilesService) ReorderProfiles(orderedIDs []string) error {
	s.mu.Lock()
	s.ensureLoadedLocked()
	order := map[string]int{}
	for idx, id := range orderedIDs {
		order[id] = idx
	}
	nextIdx := len(orderedIDs)
	for i := range s.state.Profiles {
		if pos, ok := order[s.state.Profiles[i].ID]; ok {
			s.state.Profiles[i].SortOrder = pos
		} else {
			s.state.Profiles[i].SortOrder = nextIdx
			nextIdx++
		}
	}
	err := s.persistLocked()
	s.mu.Unlock()
	if err == nil {
		emitEvent("profiles:changed", s.ListProfiles())
	}
	return err
}

func (s *ProfilesService) ListGroups() []ProfileGroup {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	out := append([]ProfileGroup(nil), s.state.Groups...)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].SortOrder < out[j].SortOrder
	})
	return out
}

func (s *ProfilesService) SaveGroup(g ProfileGroup) (ProfileGroup, error) {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return ProfileGroup{}, errors.New("group name is required")
	}
	if strings.TrimSpace(g.ID) == "" {
		g.ID = newID()
	}
	s.mu.Lock()
	s.ensureLoadedLocked()
	found := false
	for i := range s.state.Groups {
		if s.state.Groups[i].ID == g.ID {
			s.state.Groups[i] = g
			found = true
			break
		}
	}
	if !found {
		g.SortOrder = len(s.state.Groups)
		s.state.Groups = append(s.state.Groups, g)
	}
	err := s.persistLocked()
	s.mu.Unlock()
	if err == nil {
		AppLog("INFO", appTrf("[PROFILES] Saved group %q (id=%s)", "[PROFILES] Сохранена группа %q (id=%s)", g.Name, g.ID))
		emitEvent("groups:changed", s.ListGroups())
	}
	return g, err
}

func (s *ProfilesService) DeleteGroup(id string, moveToGroupID string) error {
	if id == "default" {
		return errors.New("cannot delete default group")
	}
	if strings.TrimSpace(moveToGroupID) == "" {
		moveToGroupID = "default"
	}
	s.mu.Lock()
	s.ensureLoadedLocked()
	groups := make([]ProfileGroup, 0, len(s.state.Groups))
	for _, g := range s.state.Groups {
		if g.ID != id {
			groups = append(groups, g)
		}
	}
	s.state.Groups = groups
	for i := range s.state.Profiles {
		if s.state.Profiles[i].GroupID == id {
			s.state.Profiles[i].GroupID = moveToGroupID
		}
	}
	err := s.persistLocked()
	s.mu.Unlock()
	if err == nil {
		AppLog("INFO", appTrf("[PROFILES] Deleted group id=%s", "[PROFILES] Удалена группа id=%s", id))
		emitEvent("groups:changed", s.ListGroups())
		emitEvent("profiles:changed", s.ListProfiles())
	}
	return err
}

func (s *ProfilesService) ListSubscriptions() []Subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	return append([]Subscription(nil), s.state.Subscriptions...)
}

func (s *ProfilesService) DeleteSubscription(id string) error {
	s.cancelInFlightAutoUpdate(2 * time.Second)
	s.mu.Lock()
	s.ensureLoadedLocked()
	subs := make([]Subscription, 0, len(s.state.Subscriptions))
	for _, sub := range s.state.Subscriptions {
		if sub.ID != id {
			subs = append(subs, sub)
		}
	}
	s.state.Subscriptions = subs
	err := s.persistLocked()
	s.mu.Unlock()
	if err == nil {
		s.autoMu.Lock()
		delete(s.lastAutoAttempt, id)
		s.autoMu.Unlock()
		AppLog("INFO", appTrf("[SUBSCRIPTION] Deleted subscription id=%s", "[SUBSCRIPTION] Удалена подписка id=%s", id))
		emitEvent("subscriptions:changed", s.ListSubscriptions())
	}
	return err
}

// ParseImportPayload parses qwdtt://, wdtt://, qwdttConfFile JSON, arrays, and base64 subscription bodies.
func ParseImportPayload(raw string, defaultGroupID string) ([]Profile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty import payload")
	}
	if defaultGroupID == "" {
		defaultGroupID = "default"
	}

	// Try Base64 decode if single token without scheme or JSON braces.
	if !strings.HasPrefix(trimmed, "{") &&
		!strings.HasPrefix(trimmed, "[") &&
		!strings.Contains(trimmed, "qwdtt://") &&
		!strings.Contains(trimmed, "wdtt://") {
		if decoded, err := decodeFlexibleBase64(trimmed); err == nil {
			decTrimmed := strings.TrimSpace(string(decoded))
			if strings.Contains(decTrimmed, "qwdtt://") ||
				strings.Contains(decTrimmed, "wdtt://") ||
				strings.HasPrefix(decTrimmed, "{") ||
				strings.HasPrefix(decTrimmed, "[") {
				trimmed = decTrimmed
			}
		}
	}

	var out []Profile

	// 1) JSON array of configs or JSON object with configs / single qwdttConfFile
	if strings.HasPrefix(trimmed, "[") {
		var arr []importedConfJSON
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			for _, item := range arr {
				if p, ok := profileFromImportedConf(item, 0, 0, 0, defaultGroupID); ok {
					out = append(out, p)
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	if strings.HasPrefix(trimmed, "{") {
		var wrapper struct {
			Servers     []importedConfJSON `json:"servers"`
			Profiles    []importedConfJSON `json:"profiles"`
			Links       []string           `json:"links"`
			Configs     []string           `json:"configs"`
			RawPort     int                `json:"rawPort"`
			RawSnake    int                `json:"raw_port"`
			DirectPort  int                `json:"directPort"`
			DirectSnake int                `json:"direct_port"`
			DTLSPort    int                `json:"dtlsPort"`
			DTLSSnake   int                `json:"dtls_port"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil {
			defDTLS := firstValidPort(wrapper.DTLSPort, wrapper.DTLSSnake)
			defDirect := firstValidPort(wrapper.DirectPort, wrapper.DirectSnake)
			defRaw := firstValidPort(wrapper.RawPort, wrapper.RawSnake)
			for _, c := range append(wrapper.Servers, wrapper.Profiles...) {
				if p, ok := profileFromImportedConf(c, defDTLS, defDirect, defRaw, defaultGroupID); ok {
					out = append(out, p)
				}
			}
			for _, link := range append(wrapper.Links, wrapper.Configs...) {
				if parsed, err := ParseImportPayload(link, defaultGroupID); err == nil {
					out = append(out, parsed...)
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		}
		var single importedConfJSON
		if err := json.Unmarshal([]byte(trimmed), &single); err == nil {
			if p, ok := profileFromImportedConf(single, 0, 0, 0, defaultGroupID); ok {
				return []Profile{p}, nil
			}
		}
	}

	// 2) Line-by-line URI parsing (qwdtt://config?... and wdtt://IP:DTLS:WG:PROXY:PASS:HASH)
	lines := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '\n' || r == '\r'
	})
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToLower(line), "qwdtt://"):
			if p, err := parseQwdttURI(line, defaultGroupID); err == nil {
				out = append(out, p)
			}
		case strings.HasPrefix(strings.ToLower(line), "wdtt://"):
			if p, err := parseWdttURI(line, defaultGroupID); err == nil {
				out = append(out, p)
			}
		}
	}

	if len(out) == 0 {
		return nil, errors.New("no valid qwdtt://, wdtt://, or JSON profiles found")
	}
	return out, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", ""))
	if rem := len(cleaned) % 4; rem != 0 {
		cleaned += strings.Repeat("=", 4-rem)
	}
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(cleaned)
}

func extractConfHashes(raw json.RawMessage, legacy string) []string {
	if len(raw) > 0 {
		var asString string
		if err := json.Unmarshal(raw, &asString); err == nil {
			if parsed := core.ParseHashes(asString); len(parsed) > 0 {
				return parsed
			}
		}
		var asSlice []string
		if err := json.Unmarshal(raw, &asSlice); err == nil && len(asSlice) > 0 {
			if parsed := core.ParseHashes(strings.Join(asSlice, ",")); len(parsed) > 0 {
				return parsed
			}
		}
	}
	return core.ParseHashes(legacy)
}

func profileFromImportedConf(c importedConfJSON, feedDTLS, feedDirect, feedRaw int, groupID string) (Profile, bool) {
	pass := strings.TrimSpace(c.Password)
	if pass == "" {
		pass = strings.TrimSpace(c.Pass)
	}
	peerRaw := strings.TrimSpace(c.Peer)
	if peerRaw == "" || pass == "" {
		return Profile{}, false
	}
	dtlsFallback := firstValidPort(c.DTLSPort, c.DTLSSnake, c.ServerPort, c.ServerSnake, feedDTLS, defaultServerDTLSPort)
	if _, explicitPort := splitServerHostAndPort(peerRaw, 0); explicitPort == 0 {
		peerRaw = ensurePeerAddrWithPort(peerRaw, dtlsFallback)
	}
	workers := c.WorkersPerHash
	if workers <= 0 {
		workers = c.Workers
	}
	if workers <= 0 {
		workers = 1
	}
	diagKey := strings.TrimSpace(c.DiagKey)
	if diagKey == "" {
		diagKey = strings.TrimSpace(c.Dk)
	}
	modeOvr := normalizeProfileModeOverride(c.ModeOverride)
	if modeOvr == "" {
		modeOvr = normalizeProfileModeOverride(c.Mode)
	}
	obfsOvr := normalizeProfileObfsOverride(c.ObfsOverride)
	if obfsOvr == "" {
		obfsOvr = normalizeProfileObfsOverride(c.Obfs)
	}
	noDtlsOvr := normalizeProfileNoDTLSOverride(c.NoDTLSOvr)
	if noDtlsOvr == "" {
		var ptr *bool
		if c.NoDTLS != nil {
			ptr = c.NoDTLS
		} else if c.NoDTLSSnake != nil {
			ptr = c.NoDTLSSnake
		}
		if ptr != nil {
			if *ptr {
				noDtlsOvr = "true"
			} else {
				noDtlsOvr = "false"
			}
		}
	}
	p := normalizeProfile(Profile{
		Name:           c.Name,
		GroupID:        groupID,
		ServerAddr:     peerRaw,
		Password:       pass,
		Hashes:         extractConfHashes(c.Hashes, c.VkHashes),
		Workers:        workers,
		RawPort:        firstValidPort(c.RawPort, c.RawSnake, c.RawShort, feedRaw),
		DirectPort:     firstValidPort(c.DirectPort, c.DirectSnake, c.DirectShort, feedDirect),
		DiagKey:        diagKey,
		ModeOverride:   modeOvr,
		ObfsOverride:   obfsOvr,
		NoDTLSOverride: noDtlsOvr,
	})
	return p, true
}

func parseQwdttURI(raw, groupID string) (Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	peer := strings.TrimSpace(q.Get("peer"))
	pass := strings.TrimSpace(q.Get("pass"))
	if pass == "" {
		pass = strings.TrimSpace(q.Get("password"))
	}
	if peer == "" || pass == "" {
		return Profile{}, errors.New("qwdtt:// link requires peer and pass")
	}
	if _, explicitPort := splitServerHostAndPort(peer, 0); explicitPort == 0 {
		dtlsQ, _ := strconv.Atoi(strings.TrimSpace(q.Get("dtls_port")))
		if dtlsQ <= 0 {
			dtlsQ, _ = strconv.Atoi(strings.TrimSpace(q.Get("server_port")))
		}
		peer = ensurePeerAddrWithPort(peer, firstValidPort(dtlsQ, defaultServerDTLSPort))
	}
	workers, _ := strconv.Atoi(q.Get("workers"))
	if workers <= 0 {
		workers = 1
	}
	rawPort, _ := strconv.Atoi(q.Get("raw"))
	if rawPort <= 0 {
		rawPort, _ = strconv.Atoi(q.Get("raw_port"))
	}
	directPort, _ := strconv.Atoi(q.Get("direct"))
	if directPort <= 0 {
		directPort, _ = strconv.Atoi(q.Get("direct_port"))
	}
	dk := strings.TrimSpace(q.Get("dk"))
	if dk == "" {
		dk = strings.TrimSpace(q.Get("diag_key"))
	}
	p := normalizeProfile(Profile{
		Name:       strings.TrimSpace(q.Get("name")),
		GroupID:    groupID,
		ServerAddr: peer,
		Password:   pass,
		Hashes:     core.ParseHashes(q.Get("hashes")),
		Workers:    workers,
		RawPort:    firstValidPort(rawPort),
		DirectPort: firstValidPort(directPort),
		DiagKey:    dk,
	})
	return p, nil
}

func parseWdttURI(raw, groupID string) (Profile, error) {
	// Format: wdtt://IP:DTLS:WG:PROXY:PASS:HASH (also tolerates optional trailing #name)
	body := raw[len("wdtt://"):]
	var fragment string
	if hashIdx := strings.LastIndexByte(body, '#'); hashIdx >= 0 {
		fragment = body[hashIdx+1:]
		body = body[:hashIdx]
	}
	parts := strings.SplitN(body, ":", 6)
	if len(parts) < 5 {
		return Profile{}, errors.New("invalid wdtt:// URI format")
	}
	ip := strings.TrimSpace(parts[0])
	dtlsPort := strings.TrimSpace(parts[1])
	if ip == "" || dtlsPort == "" {
		return Profile{}, errors.New("missing IP or DTLS port in wdtt:// URI")
	}
	pass := strings.TrimSpace(parts[4])
	var hashesRaw string
	if len(parts) >= 6 {
		hashesRaw = parts[5]
	}
	name, _ := url.QueryUnescape(fragment)
	if strings.TrimSpace(name) == "" {
		name = ip
	}
	return normalizeProfile(Profile{
		Name:       name,
		GroupID:    groupID,
		ServerAddr: ip + ":" + dtlsPort,
		Password:   pass,
		Hashes:     core.ParseHashes(hashesRaw),
		Workers:    1,
	}), nil
}

func (s *ProfilesService) ParseAndImportURI(raw string, groupID string) (ImportResult, error) {
	parsed, err := ParseImportPayload(raw, groupID)
	if err != nil {
		AppLog("ERROR", appTrf("[PROFILES] Failed parsing import payload: %v", "[PROFILES] Ошибка разбора импортированных данных: %v", err))
		return ImportResult{}, err
	}
	res := s.upsertImportedProfiles(parsed, groupID, "")
	AppLog("INFO", appTrf("[PROFILES] Imported URI/JSON payload: added=%d updated=%d profiles=%d", "[PROFILES] Импорт URI/JSON: добавлено=%d обновлено=%d всего=%d", res.Added, res.Updated, len(res.Profiles)))
	return res, nil
}

func mergeProfileWithPrev(item, prev Profile, groupID, subID string) Profile {
	item.ID = prev.ID
	item.CreatedAt = prev.CreatedAt
	// Preserve user-customized ports/overrides when subscription payload omits them.
	if item.RawPort == 0 {
		item.RawPort = prev.RawPort
	}
	if item.DirectPort == 0 {
		item.DirectPort = prev.DirectPort
	}
	if item.AdminPort <= 0 {
		item.AdminPort = prev.AdminPort
	}
	if item.AdminPin == "" {
		item.AdminPin = prev.AdminPin
	}
	if item.ModeOverride == "" {
		item.ModeOverride = prev.ModeOverride
	}
	if item.ObfsOverride == "" {
		item.ObfsOverride = prev.ObfsOverride
	}
	if item.NoDTLSOverride == "" {
		item.NoDTLSOverride = prev.NoDTLSOverride
	}
	item = normalizeProfile(item)
	if subID != "" {
		item.SubscriptionID = subID
	} else if prev.SubscriptionID != "" {
		item.SubscriptionID = prev.SubscriptionID
	}
	if groupID != "" {
		item.GroupID = groupID
	} else if prev.GroupID != "" {
		item.GroupID = prev.GroupID
	}
	return item
}

func (s *ProfilesService) upsertImportedProfiles(parsed []Profile, groupID, subID string) ImportResult {
	s.mu.Lock()
	s.ensureLoadedLocked()
	var res ImportResult
	res.GroupID = groupID
	if len(parsed) == 0 {
		s.mu.Unlock()
		return res
	}

	if subID != "" {
		sort.SliceStable(s.state.Profiles, func(i, j int) bool {
			return s.state.Profiles[i].SortOrder < s.state.Profiles[j].SortOrder
		})
		isOwnedBySub := func(cur Profile) bool {
			if cur.SubscriptionID == subID {
				return true
			}
			// Include legacy/untagged entries stored directly inside this subscription's dedicated group.
			if cur.SubscriptionID == "" && groupID != "" && groupID != "default" && cur.GroupID == groupID {
				return true
			}
			return false
		}

		matchedIdx := make([]int, len(parsed))
		for i := range matchedIdx {
			matchedIdx[i] = -1
		}
		usedExisting := make(map[int]bool)

		// Pass 1: exact (ServerAddr, Password) match so multiple accounts on one host keep their IDs.
		for k, item := range parsed {
			for i := range s.state.Profiles {
				if usedExisting[i] {
					continue
				}
				cur := s.state.Profiles[i]
				if isOwnedBySub(cur) && cur.ServerAddr == item.ServerAddr && cur.Password == item.Password {
					matchedIdx[k] = i
					usedExisting[i] = true
					break
				}
			}
		}
		// Pass 2: fallback (ServerAddr) match within the same subscription to handle rotated passwords/configs.
		for k, item := range parsed {
			if matchedIdx[k] >= 0 {
				continue
			}
			for i := range s.state.Profiles {
				if usedExisting[i] {
					continue
				}
				cur := s.state.Profiles[i]
				if isOwnedBySub(cur) && cur.ServerAddr == item.ServerAddr {
					matchedIdx[k] = i
					usedExisting[i] = true
					break
				}
			}
		}

		syncedSubProfiles := make([]Profile, 0, len(parsed))
		for k, item := range parsed {
			var next Profile
			if matchedIdx[k] >= 0 {
				next = mergeProfileWithPrev(item, s.state.Profiles[matchedIdx[k]], groupID, subID)
				res.Updated++
			} else {
				next = normalizeProfile(item)
				next.SubscriptionID = subID
				if groupID != "" {
					next.GroupID = groupID
				}
				res.Added++
			}
			syncedSubProfiles = append(syncedSubProfiles, next)
			res.Profiles = append(res.Profiles, next)
		}

		nextAll := make([]Profile, 0, len(s.state.Profiles)+len(syncedSubProfiles))
		insertPos := -1
		for i, cur := range s.state.Profiles {
			if isOwnedBySub(cur) {
				if insertPos == -1 {
					insertPos = len(nextAll)
				}
				if !usedExisting[i] {
					res.Removed++
				}
				continue
			}
			nextAll = append(nextAll, cur)
		}
		if insertPos < 0 || insertPos >= len(nextAll) {
			nextAll = append(nextAll, syncedSubProfiles...)
		} else {
			tail := append([]Profile(nil), nextAll[insertPos:]...)
			nextAll = append(nextAll[:insertPos], syncedSubProfiles...)
			nextAll = append(nextAll, tail...)
		}
		for i := range nextAll {
			nextAll[i].SortOrder = i
		}
		s.state.Profiles = nextAll
	} else {
		for _, item := range parsed {
			item.SubscriptionID = ""
			if groupID != "" {
				item.GroupID = groupID
			}
			matched := -1
			for i := range s.state.Profiles {
				cur := s.state.Profiles[i]
				if cur.ServerAddr == item.ServerAddr && cur.Password == item.Password {
					matched = i
					break
				}
			}
			if matched >= 0 {
				item = mergeProfileWithPrev(item, s.state.Profiles[matched], groupID, "")
				item.SortOrder = s.state.Profiles[matched].SortOrder
				s.state.Profiles[matched] = item
				res.Updated++
			} else {
				item = normalizeProfile(item)
				item.SubscriptionID = ""
				if groupID != "" {
					item.GroupID = groupID
				}
				item.SortOrder = len(s.state.Profiles)
				s.state.Profiles = append(s.state.Profiles, item)
				res.Added++
			}
			res.Profiles = append(res.Profiles, item)
		}
	}

	remainingProfiles := append([]Profile(nil), s.state.Profiles...)
	_ = s.persistLocked()
	s.mu.Unlock()

	if s.settings != nil {
		curActiveID := s.settings.GetSettings().ActiveProfileID
		activeExists := false
		if curActiveID != "" {
			for _, p := range remainingProfiles {
				if p.ID == curActiveID {
					activeExists = true
					break
				}
			}
		}
		if curActiveID == "" || !activeExists {
			if len(res.Profiles) > 0 {
				if err := s.settings.SetActiveSelection(res.Profiles[0].ID, res.Profiles[0].GroupID); err != nil && !activeExists && curActiveID != "" {
					AppLog("WARNING", appTrf(
						"[SUBSCRIPTION] Active profile was removed by subscription refresh, keeping active selection unchanged while tunnel is active (%v)",
						"[SUBSCRIPTION] Активный профиль был удалён обновлением подписки, текущий выбор оставлен без изменений во время работы туннеля (%v)",
						err,
					))
				}
			} else if len(remainingProfiles) > 0 {
				_ = s.settings.SetActiveSelection(remainingProfiles[0].ID, remainingProfiles[0].GroupID)
			} else if !activeExists && curActiveID != "" {
				_ = s.settings.SetActiveSelection("", "")
			}
		}
	}
	emitEvent("profiles:changed", s.ListProfiles())
	return res
}

type subscriptionJSONMeta struct {
	SubscriptionName string `json:"subscriptionName"`
	Title            string `json:"title"`
	Description      string `json:"description"`
	TrafficUsedMb    float64 `json:"trafficUsedMb"`
	TrafficLimitMb   float64 `json:"trafficLimitMb"`
}

func parseSubscriptionJSONMeta(body []byte) subscriptionJSONMeta {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") {
		if decoded, err := decodeFlexibleBase64(trimmed); err == nil {
			dec := strings.TrimSpace(string(decoded))
			if strings.HasPrefix(dec, "{") {
				trimmed = dec
			}
		}
	}
	if !strings.HasPrefix(trimmed, "{") {
		return subscriptionJSONMeta{}
	}
	var meta subscriptionJSONMeta
	_ = json.Unmarshal([]byte(trimmed), &meta)
	return meta
}

func parseProfileTitleHeader(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "base64:") {
		if b, err := decodeFlexibleBase64(s[7:]); err == nil {
			if decoded := strings.TrimSpace(string(b)); decoded != "" {
				return decoded
			}
		}
	}
	if strings.Contains(s, "%") {
		if unescaped, err := url.QueryUnescape(s); err == nil && strings.TrimSpace(unescaped) != "" {
			return strings.TrimSpace(unescaped)
		}
	}
	return s
}

func parseProfileUpdateInterval(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 || n > 8760 {
		return 0
	}
	return n
}

func parseSubscriptionUserinfoHeader(raw string) (upload, download, total, expire int64) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ',' || r == ' ' || r == '\t'
	})
	for _, field := range fields {
		eq := strings.IndexByte(field, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(field[:eq]))
		vStr := strings.TrimSpace(field[eq+1:])
		v, err := strconv.ParseInt(vStr, 10, 64)
		if err != nil {
			if fv, fErr := strconv.ParseFloat(vStr, 64); fErr == nil && fv >= 0 {
				v = int64(math.Round(fv))
			} else {
				continue
			}
		}
		if v < 0 {
			v = 0
		}
		switch k {
		case "upload":
			upload = v
		case "download":
			download = v
		case "total":
			total = v
		case "expire":
			expire = v
		}
	}
	return upload, download, total, expire
}

func (s *ProfilesService) ImportSubscription(subURL string, groupName string) (ImportResult, error) {
	s.cancelInFlightAutoUpdate(2 * time.Second)
	s.refreshOpMu.Lock()
	defer s.refreshOpMu.Unlock()
	return s.importSubscriptionInternal(context.Background(), subURL, groupName, false, "")
}

func (s *ProfilesService) importSubscriptionInternal(ctx context.Context, subURL string, groupName string, autoMode bool, expectedSubID string) (ImportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.checkAutoUpdateAllowed(ctx, autoMode); err != nil {
		return ImportResult{}, err
	}

	subURL = strings.TrimSpace(subURL)
	if subURL == "" {
		return ImportResult{}, errors.New("subscription URL is required")
	}
	if !strings.HasPrefix(strings.ToLower(subURL), "http://") && !strings.HasPrefix(strings.ToLower(subURL), "https://") {
		return ImportResult{}, errors.New("subscription URL must use http:// or https://")
	}

	parsedURL, _ := url.Parse(subURL)
	urlHost := ""
	if parsedURL != nil {
		urlHost = parsedURL.Host
	}
	AppLog("INFO", appTrf("[SUBSCRIPTION] Fetching subscription from %s...", "[SUBSCRIPTION] Загрузка подписки с %s...", urlHost))

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, subURL, nil)
	if err != nil {
		AppLog("ERROR", appTrf("[SUBSCRIPTION] Invalid request for %s: %v", "[SUBSCRIPTION] Некорректный запрос для %s: %v", urlHost, err))
		return ImportResult{}, err
	}
	req.Header.Set("User-Agent", "BetterPWDTT/"+AppVersion)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return ImportResult{}, context.Canceled
		}
		AppLog("ERROR", appTrf("[SUBSCRIPTION] Request to %s failed: %v", "[SUBSCRIPTION] Ошибка запроса к %s: %v", urlHost, err))
		return ImportResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		AppLog("ERROR", appTrf("[SUBSCRIPTION] %s returned HTTP %d", "[SUBSCRIPTION] %s вернул HTTP %d", urlHost, resp.StatusCode))
		return ImportResult{}, fmt.Errorf("HTTP %d from subscription endpoint", resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return ImportResult{}, context.Canceled
		}
		return ImportResult{}, err
	}
	if err := s.checkAutoUpdateAllowed(ctx, autoMode); err != nil {
		return ImportResult{}, err
	}

	subID := newID()
	groupID := "sub-" + subID

	jsonMeta := parseSubscriptionJSONMeta(bodyBytes)
	headerTitle := parseProfileTitleHeader(resp.Header.Get("Profile-Title"))
	uploadBytes, downloadBytes, totalBytes, expireAt := parseSubscriptionUserinfoHeader(resp.Header.Get("Subscription-Userinfo"))
	updateInterval := parseProfileUpdateInterval(resp.Header.Get("Profile-Update-Interval"))

	if uploadBytes+downloadBytes == 0 && jsonMeta.TrafficUsedMb > 0 {
		downloadBytes = int64(math.Round(jsonMeta.TrafficUsedMb * 1024 * 1024))
	}
	if totalBytes == 0 && jsonMeta.TrafficLimitMb > 0 {
		totalBytes = int64(math.Round(jsonMeta.TrafficLimitMb * 1024 * 1024))
	}

	customNameArg := strings.TrimSpace(groupName)
	feedTitle := strings.TrimSpace(jsonMeta.SubscriptionName)
	if feedTitle == "" {
		feedTitle = strings.TrimSpace(jsonMeta.Title)
	}
	if feedTitle == "" {
		feedTitle = headerTitle
	}

	parsed, err := ParseImportPayload(string(bodyBytes), groupID)
	if err != nil {
		return ImportResult{}, err
	}

	s.mu.Lock()
	s.ensureLoadedLocked()
	// Re-check lifecycle guards right before committing state so shutdown, tunnel start,
	// or user deletion of the subscription during HTTP fetch never mutates disk state.
	if err := s.checkAutoUpdateAllowed(ctx, autoMode); err != nil {
		s.mu.Unlock()
		return ImportResult{}, err
	}
	if autoMode && expectedSubID != "" {
		stillExists := false
		for _, existing := range s.state.Subscriptions {
			if existing.ID == expectedSubID {
				stillExists = true
				break
			}
		}
		if !stillExists {
			s.mu.Unlock()
			return ImportResult{}, context.Canceled
		}
	}
	// Check if subscription already exists by URL
	prevSubName := ""
	prevCustomName := false
	for _, existing := range s.state.Subscriptions {
		if existing.URL == subURL {
			subID = existing.ID
			groupID = existing.GroupID
			prevSubName = existing.Name
			prevCustomName = existing.CustomName
			break
		}
	}
	resolvedName := customNameArg
	isCustomName := customNameArg != ""
	if resolvedName == "" {
		isCustomName = prevCustomName && prevSubName != "" && feedTitle == ""
		switch {
		case feedTitle != "":
			resolvedName = feedTitle
		case prevSubName != "":
			resolvedName = prevSubName
		case urlHost != "":
			resolvedName = urlHost
		default:
			resolvedName = "Subscription"
		}
	}
	if groupID == "" {
		for _, g := range s.state.Groups {
			if g.SubscriptionURL == subURL && g.ID != "" && g.ID != "default" {
				groupID = g.ID
				break
			}
		}
	}
	groupExists := false
	for i := range s.state.Groups {
		if s.state.Groups[i].ID == groupID {
			groupExists = true
			if resolvedName != "" && (s.state.Groups[i].Name == "" || s.state.Groups[i].Name == urlHost || (prevSubName != "" && s.state.Groups[i].Name == prevSubName)) {
				s.state.Groups[i].Name = resolvedName
			}
			s.state.Groups[i].SubscriptionURL = subURL
			break
		}
	}
	if !groupExists {
		s.state.Groups = append(s.state.Groups, ProfileGroup{
			ID:              groupID,
			Name:            resolvedName,
			SubscriptionID:  subID,
			SubscriptionURL: subURL,
			SortOrder:       len(s.state.Groups),
		})
	}
	subRecord := Subscription{
		ID:                  subID,
		Name:                resolvedName,
		CustomName:          isCustomName,
		URL:                 subURL,
		GroupID:             groupID,
		UpdatedAt:           time.Now().Unix(),
		ProfileCount:        len(parsed),
		Description:         strings.TrimSpace(jsonMeta.Description),
		UploadBytes:         uploadBytes,
		DownloadBytes:       downloadBytes,
		TotalBytes:          totalBytes,
		ExpireAt:            expireAt,
		UpdateIntervalHours: updateInterval,
	}
	subUpdated := false
	for i := range s.state.Subscriptions {
		if s.state.Subscriptions[i].ID == subID {
			s.state.Subscriptions[i] = subRecord
			subUpdated = true
			break
		}
	}
	if !subUpdated {
		s.state.Subscriptions = append(s.state.Subscriptions, subRecord)
	}
	_ = s.persistLocked()
	s.mu.Unlock()

	res := s.upsertImportedProfiles(parsed, groupID, subID)
	AppLog("INFO", appTrf("[SUBSCRIPTION] Updated %q (%s): added=%d updated=%d removed=%d profiles=%d", "[SUBSCRIPTION] Обновлена %q (%s): добавлено=%d обновлено=%d удалено=%d всего=%d", resolvedName, urlHost, res.Added, res.Updated, res.Removed, len(res.Profiles)))
	emitEvent("groups:changed", s.ListGroups())
	emitEvent("subscriptions:changed", s.ListSubscriptions())
	return res, nil
}

func (s *ProfilesService) RefreshSubscription(subID string) (ImportResult, error) {
	s.cancelInFlightAutoUpdate(2 * time.Second)
	s.refreshOpMu.Lock()
	defer s.refreshOpMu.Unlock()
	return s.refreshSubscriptionLocked(context.Background(), subID, false)
}

func (s *ProfilesService) refreshSubscriptionLocked(ctx context.Context, subID string, autoMode bool) (ImportResult, error) {
	s.mu.Lock()
	s.ensureLoadedLocked()
	var target Subscription
	found := false
	for _, sub := range s.state.Subscriptions {
		if sub.ID == subID {
			target = sub
			found = true
			break
		}
	}
	s.mu.Unlock()
	if !found {
		if !autoMode {
			AppLog("ERROR", appTrf("[SUBSCRIPTION] Refresh failed: subscription id=%s not found", "[SUBSCRIPTION] Ошибка обновления: подписка id=%s не найдена", subID))
		}
		return ImportResult{}, errors.New("subscription not found")
	}
	if !autoMode {
		AppLog("INFO", appTrf("[SUBSCRIPTION] Refresh triggered for %q (id=%s)", "[SUBSCRIPTION] Обновление подписки %q (id=%s)", target.Name, subID))
	}
	nameArg := ""
	if target.CustomName {
		nameArg = strings.TrimSpace(target.Name)
		if u, err := url.Parse(target.URL); err == nil && (nameArg == u.Host || nameArg == "Подписка" || nameArg == "Subscription") {
			nameArg = ""
		}
	}
	return s.importSubscriptionInternal(ctx, target.URL, nameArg, autoMode, target.ID)
}

// RefreshAllSubscriptions refreshes every saved subscription URL sequentially, returning aggregate
// added/updated counts and continuing cleanly even if an individual feed fails.
func (s *ProfilesService) RefreshAllSubscriptions() (ImportResult, error) {
	s.cancelInFlightAutoUpdate(2 * time.Second)
	s.refreshOpMu.Lock()
	defer s.refreshOpMu.Unlock()

	subs := s.ListSubscriptions()
	if len(subs) == 0 {
		AppLog("INFO", appTr("[SUBSCRIPTION] Refresh all requested, but no subscriptions exist", "[SUBSCRIPTION] Запрошено обновление всех подписок, но подписок нет"))
		return ImportResult{}, nil
	}

	AppLog("INFO", appTrf("[SUBSCRIPTION] Refreshing all %d subscription(s)...", "[SUBSCRIPTION] Обновление всех подписок (%d)...", len(subs)))
	var total ImportResult
	var errs []string
	for _, sub := range subs {
		res, err := s.refreshSubscriptionLocked(context.Background(), sub.ID, false)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", sub.Name, err))
			continue
		}
		total.Added += res.Added
		total.Updated += res.Updated
		total.Removed += res.Removed
		if total.GroupID == "" {
			total.GroupID = res.GroupID
		}
		total.Profiles = append(total.Profiles, res.Profiles...)
	}
	AppLog("INFO", appTrf(
		"[SUBSCRIPTION] Finished refreshing %d subscription(s): added=%d, updated=%d, removed=%d, failed=%d",
		"[SUBSCRIPTION] Обновление %d подписок завершено: добавлено=%d, обновлено=%d, удалено=%d, ошибок=%d",
		len(subs), total.Added, total.Updated, total.Removed, len(errs),
	))
	if len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		total.Error = msg
		return total, errors.New(msg)
	}
	return total, nil
}

func BuildQwdttURI(p Profile) string {
	v := url.Values{}
	if p.Name != "" {
		v.Set("name", p.Name)
	}
	v.Set("peer", p.ServerAddr)
	if len(p.Hashes) > 0 {
		v.Set("hashes", strings.Join(p.Hashes, ","))
	}
	workers := p.Workers
	if workers <= 0 {
		workers = 1
	}
	v.Set("workers", strconv.Itoa(workers))
	v.Set("port", "0")
	v.Set("pass", p.Password)
	if p.DiagKey != "" {
		v.Set("dk", p.DiagKey)
	}
	if p.RawPort > 0 {
		v.Set("raw", strconv.Itoa(p.RawPort))
	}
	if p.DirectPort > 0 {
		v.Set("direct", strconv.Itoa(p.DirectPort))
	}
	return "qwdtt://config?" + v.Encode()
}

func BuildWdttURI(p Profile, wgPort, proxyPort int) string {
	ip, dtlsPort, err := net.SplitHostPort(p.ServerAddr)
	if err != nil {
		ip = serverHostFromAddr(p.ServerAddr)
		dtlsPort = "56000"
	}
	if wgPort <= 0 {
		wgPort = 56001
	}
	if proxyPort <= 0 {
		proxyPort = 1080
	}
	hash := ""
	if len(p.Hashes) > 0 {
		hash = p.Hashes[0]
	}
	return fmt.Sprintf("wdtt://%s:%s:%d:%d:%s:%s", ip, dtlsPort, wgPort, proxyPort, p.Password, hash)
}

func (s *ProfilesService) ExportProfileQWDTT(id string) (string, error) {
	p, ok := s.GetProfile(id)
	if !ok {
		return "", errors.New("profile not found")
	}
	return BuildQwdttURI(p), nil
}

func (s *ProfilesService) ExportProfileWDTT(id string, wgPort, proxyPort int) (string, error) {
	p, ok := s.GetProfile(id)
	if !ok {
		return "", errors.New("profile not found")
	}
	return BuildWdttURI(p, wgPort, proxyPort), nil
}

func (s *ProfilesService) ExportProfileConfJSON(id string) (string, error) {
	p, ok := s.GetProfile(id)
	if !ok {
		return "", errors.New("profile not found")
	}
	c := qwdttConfFile{
		Name:           p.Name,
		Peer:           p.ServerAddr,
		VkHashes:       strings.Join(p.Hashes, ","),
		WorkersPerHash: p.Workers,
		ListenPort:     0,
		Password:       p.Password,
		DiagKey:        p.DiagKey,
		RawPort:        p.RawPort,
		DirectPort:     p.DirectPort,
	}
	data, err := json.MarshalIndent(c, "", "  ")
	return string(data), err
}

// FetchProfileSelfStatus queries /api/profile/challenge + /api/profile/status on the profile server.
func (s *ProfilesService) FetchProfileSelfStatus(profileID string) (ProfileSelfStatus, error) {
	return s.profileSelfAPICallWithTimeout(profileID, "status", 10*time.Second)
}

// FetchProfileStatuses queries device quota/binding status concurrently for multiple profiles.
func (s *ProfilesService) FetchProfileStatuses(profileIDs []string) map[string]ProfileSelfStatus {
	out := make(map[string]ProfileSelfStatus)
	all := s.ListProfiles()
	if len(all) == 0 {
		return out
	}

	want := make(map[string]bool, len(profileIDs))
	for _, id := range profileIDs {
		if id != "" {
			want[id] = true
		}
	}

	type credKey struct {
		addr string
		pass string
	}
	grouped := make(map[credKey][]string)
	var keys []credKey
	for _, p := range all {
		if len(want) > 0 && !want[p.ID] {
			continue
		}
		k := credKey{addr: strings.TrimSpace(p.ServerAddr), pass: p.Password}
		if k.addr == "" || k.pass == "" {
			continue
		}
		if _, exists := grouped[k]; !exists {
			keys = append(keys, k)
		}
		grouped[k] = append(grouped[k], p.ID)
	}

	var mu sync.Mutex
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, k := range keys {
		ids := grouped[k]
		wg.Add(1)
		go func(repID string, sharedIDs []string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			st, err := s.profileSelfAPICallWithTimeout(repID, "status", 4*time.Second)
			if err != nil || !st.Active {
				return
			}
			mu.Lock()
			for _, id := range sharedIDs {
				out[id] = st
			}
			mu.Unlock()
		}(ids[0], ids)
	}
	wg.Wait()
	return out
}

// UnbindProfileSelfDevice releases the current device slot via /api/profile/unbind and refreshes status.
func (s *ProfilesService) UnbindProfileSelfDevice(profileID string) (ProfileSelfStatus, error) {
	AppLog("INFO", appTrf("[PROFILES] Requesting device unbind for profile id=%s", "[PROFILES] Запрос отвязки устройства для профиля id=%s", profileID))
	if _, err := s.profileSelfAPICallWithTimeout(profileID, "unbind", 10*time.Second); err != nil {
		AppLog("ERROR", appTrf("[PROFILES] Device unbind failed (id=%s): %v", "[PROFILES] Не удалось отвязать устройство (id=%s): %v", profileID, err))
		return ProfileSelfStatus{}, err
	}
	AppLog("INFO", appTrf("[PROFILES] Device unbound for profile id=%s", "[PROFILES] Устройство отвязано для профиля id=%s", profileID))
	return s.profileSelfAPICallWithTimeout(profileID, "status", 10*time.Second)
}

func profileKeyID(password string) string {
	h := sha256.Sum256([]byte("WDTT-PROFILE-ID-v1\x00" + password))
	return hex.EncodeToString(h[:])
}

func profileHMACProof(password, action, deviceID, nonce string) string {
	mac := hmac.New(sha256.New, []byte(password))
	mac.Write([]byte(action + "\n" + deviceID + "\n" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *ProfilesService) profileSelfAPICallWithTimeout(profileID, action string, timeout time.Duration) (ProfileSelfStatus, error) {
	p, ok := s.GetProfile(profileID)
	if !ok {
		return ProfileSelfStatus{}, errors.New("profile not found")
	}
	host := serverHostFromAddr(p.ServerAddr)
	if host == "" {
		return ProfileSelfStatus{}, errors.New("invalid server host")
	}
	_, portStr, err := net.SplitHostPort(p.ServerAddr)
	if err != nil || portStr == "" {
		portStr = "56000"
	}
	ownDevice := GetOrCreateDeviceID()
	keyID := profileKeyID(p.Password)
	baseURL := fmt.Sprintf("http://%s", net.JoinHostPort(host, portStr))
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := &http.Client{Timeout: timeout}

	// Step 1: obtain challenge nonce (server/profile_api.go listens on HTTP *listen port)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	chalReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/profile/challenge", nil)
	if err != nil {
		return ProfileSelfStatus{}, err
	}
	chalResp, err := client.Do(chalReq)
	if err != nil {
		return ProfileSelfStatus{}, err
	}
	defer chalResp.Body.Close()
	if chalResp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(chalResp.Body, 4096))
		return ProfileSelfStatus{}, fmt.Errorf("challenge HTTP %d: %s", chalResp.StatusCode, strings.TrimSpace(string(rawErr)))
	}
	var chal struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(chalResp.Body).Decode(&chal); err != nil || chal.Nonce == "" {
		return ProfileSelfStatus{}, errors.New("invalid challenge nonce response")
	}

	// Step 2: submit signed form request matching authenticateProfileRequest(r, action)
	proof := profileHMACProof(p.Password, action, ownDevice, chal.Nonce)
	form := url.Values{}
	form.Set("key_id", keyID)
	form.Set("device_id", ownDevice)
	form.Set("nonce", chal.Nonce)
	form.Set("proof", proof)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/profile/"+action, strings.NewReader(form.Encode()))
	if err != nil {
		return ProfileSelfStatus{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return ProfileSelfStatus{}, err
	}
	defer resp.Body.Close()
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return ProfileSelfStatus{}, parseAPIError(rawBody, resp.StatusCode)
	}
	if action == "unbind" {
		return ProfileSelfStatus{OwnDeviceID: ownDevice}, nil
	}
	var srv struct {
		MaxDevices     int   `json:"max_devices"`
		BoundDevices   int   `json:"bound_devices"`
		ActiveDevices  int   `json:"active_devices"`
		IsCurrentBound bool  `json:"is_current_bound"`
		ExpiresAt      int64 `json:"expires_at"`
	}
	if err := json.Unmarshal(rawBody, &srv); err != nil {
		return ProfileSelfStatus{}, err
	}
	return ProfileSelfStatus{
		Active:         true,
		MaxDevices:     srv.MaxDevices,
		BoundDevices:   srv.BoundDevices,
		ActiveDevices:  srv.ActiveDevices,
		OwnDeviceID:    ownDevice,
		IsCurrentBound: srv.IsCurrentBound,
		ExpiresAt:      srv.ExpiresAt,
	}, nil
}

func httpClientWithOptionalPin(certPin string, allowUnpinnedSelfSigned bool) *http.Client {
	pin := strings.TrimSpace(certPin)
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // Custom verification happens in VerifyPeerCertificate
	}
	if strings.HasPrefix(pin, "sha256/") {
		expected, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "sha256/"))
		if err == nil && len(expected) == sha256.Size {
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("server presented no certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				if !hmac.Equal(sum[:], expected) {
					return errors.New("TLS certificate pin mismatch")
				}
				return nil
			}
		}
	} else if !allowUnpinnedSelfSigned {
		tlsCfg.VerifyPeerCertificate = func(_ [][]byte, _ [][]*x509.Certificate) error {
			return errors.New("admin TLS pin is missing; redeploy or fetch pin")
		}
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
}

func parseAPIError(raw []byte, code int) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && strings.TrimSpace(e.Error) != "" {
		return errors.New(e.Error)
	}
	return fmt.Errorf("HTTP %d", code)
}
