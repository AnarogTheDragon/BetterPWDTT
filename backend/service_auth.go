package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"betterpwdtt/core"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

const (
	vkWebTokenDefaultTTL = 30 * time.Minute
	vkTokenExpiryMargin  = 90 * time.Second
)

// VKAuthState describes VK account login and active challenge state shown in the UI.
type VKAuthState struct {
	LoggedIn           bool   `json:"loggedIn"`
	LastLoginAt        int64  `json:"lastLoginAt"`
	AccountID          int64  `json:"accountId"`
	AccountName        string `json:"accountName"`
	CaptchaPending     bool   `json:"captchaPending"`
	CaptchaMode        string `json:"captchaMode"`
	AccountJoinPending bool   `json:"accountJoinPending"`
	AccountJoinLink    string `json:"accountJoinLink"`
}

type vkPersistedSession struct {
	LoggedIn             bool   `json:"loggedIn"`
	LastLoginAt          int64  `json:"lastLoginAt"`
	AccountID            int64  `json:"accountId,omitempty"`
	AccountName          string `json:"accountName,omitempty"`
	TokenFetchedAt       int64  `json:"tokenFetchedAt,omitempty"`
	TokenExpiresAt       int64  `json:"tokenExpiresAt,omitempty"`
	EncryptedAccessToken string `json:"encryptedAccessToken,omitempty"`
}

// AuthService manages VK account authentication, DPAPI-encrypted web_token caching,
// fast qWDTT 3-step API call join, and WebView2 fallback windows for login, join, and captcha.
type AuthService struct {
	mu       sync.Mutex
	settings *SettingsService
	api      *vkAccountAPIClient

	loggedIn       bool
	lastLoginAt    int64
	accountID      int64
	accountName    string
	accessToken    string
	tokenFetchedAt int64
	tokenExpiresAt int64

	loginWindow  *application.WebviewWindow
	loginAttempt int

	startupMu     sync.Mutex
	startupCancel context.CancelFunc
	startupDelay  time.Duration

	tokenRefreshMu     sync.Mutex
	tokenRefreshActive bool
	tokenRefreshWindow *application.WebviewWindow
	tokenRefreshCh     chan tokenRefreshOutcome

	logoutMu     sync.Mutex
	logoutWindow *application.WebviewWindow

	captchaMu      sync.Mutex
	captchaActive  bool
	captchaMode    string
	captchaURL     string
	captchaWindow  *application.WebviewWindow
	captchaTimeout *time.Timer

	joinMu            sync.Mutex
	joinActive        bool
	joinLink          string
	joinCleanHash     string
	joinURLIndex      int
	join404Retries    int
	joinAwaitingLogin bool
	joinWindow        *application.WebviewWindow
	joinTimeout       *time.Timer
	joinCancel        context.CancelFunc

	// Overridable in unit tests so AuthService flows can be verified without WebView2.
	silentTokenRefresher func(ctx context.Context) (string, int64, int64, error)
}

type tokenRefreshOutcome struct {
	token   string
	userID  int64
	expires int64
	err     error
}

func NewAuthService(settings *SettingsService) *AuthService {
	svc := &AuthService{
		settings: settings,
		api:      newVKAccountAPIClient(),
	}
	// If the user logged out in the previous run while WebView2 locked Cookies,
	// purge the WebView2 Cookies DB now before the WebView2 runtime starts.
	svc.applyDeferredCookieCleanup()
	svc.loadSession()
	return svc
}

func vkAccountSessionPath() string {
	return filepath.Join(ConfigDir(), "vk_account_session.json")
}

func vkLoginMarkerPath() string {
	return filepath.Join(ConfigDir(), "vk_login_state.json")
}

func vkClearCookiesFlagPath() string {
	return filepath.Join(ConfigDir(), "vk_clear_cookies.flag")
}

func isVKAccountLoggedInOnDisk() bool {
	if raw, err := os.ReadFile(vkAccountSessionPath()); err == nil {
		var sess vkPersistedSession
		if json.Unmarshal(raw, &sess) == nil && sess.LoggedIn {
			return true
		}
	}
	raw, err := os.ReadFile(vkLoginMarkerPath())
	if err != nil {
		return false
	}
	var m struct {
		LoggedIn bool `json:"loggedIn"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	return m.LoggedIn
}

func (s *AuthService) applyDeferredCookieCleanup() {
	flagPath := vkClearCookiesFlagPath()
	if _, err := os.Stat(flagPath); err != nil {
		return
	}
	netDir := filepath.Join(ConfigDir(), "webview2", "EBWebView", "Default", "Network")
	for _, name := range []string{"Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm"} {
		_ = os.Remove(filepath.Join(netDir, name))
	}
	_ = os.Remove(flagPath)
	AppLog("INFO", appTr(
		"[AUTH] Cleared persisted WebView2 cookies from previous VK logout",
		"[AUTH] Очищены сохранённые cookie WebView2 после предыдущего выхода из VK",
	))
}

func (s *AuthService) loadSession() {
	if raw, err := os.ReadFile(vkAccountSessionPath()); err == nil {
		var sess vkPersistedSession
		if json.Unmarshal(raw, &sess) == nil {
			var plainToken string
			if sess.EncryptedAccessToken != "" {
				if dec, decErr := UnprotectString(sess.EncryptedAccessToken); decErr == nil {
					plainToken = strings.TrimSpace(dec)
				} else {
					AppLog("WARNING", appTrf(
						"[AUTH] Could not decrypt stored VK token (will refresh silently on demand): %v",
						"[AUTH] Не удалось расшифровать сохранённый токен VK (будет обновлён автоматически): %v",
						decErr,
					))
				}
			}
			s.mu.Lock()
			s.loggedIn = sess.LoggedIn
			s.lastLoginAt = sess.LastLoginAt
			s.accountID = sess.AccountID
			s.accountName = sess.AccountName
			s.accessToken = plainToken
			s.tokenFetchedAt = sess.TokenFetchedAt
			s.tokenExpiresAt = sess.TokenExpiresAt
			s.mu.Unlock()
			AppLog("INFO", appTrf(
				"[AUTH] Loaded VK account session (loggedIn=%v, accountId=%d, hasToken=%v)",
				"[AUTH] Загружена сессия аккаунта VK (loggedIn=%v, accountId=%d, hasToken=%v)",
				sess.LoggedIn, sess.AccountID, plainToken != "",
			))
			return
		}
	}

	// Backward compatibility with legacy vk_login_state.json marker.
	raw, err := os.ReadFile(vkLoginMarkerPath())
	if err != nil {
		return
	}
	var m struct {
		LoggedIn    bool  `json:"loggedIn"`
		LastLoginAt int64 `json:"lastLoginAt"`
	}
	if json.Unmarshal(raw, &m) == nil {
		s.mu.Lock()
		s.loggedIn = m.LoggedIn
		s.lastLoginAt = m.LastLoginAt
		s.mu.Unlock()
		AppLog("INFO", appTrf(
			"[AUTH] Loaded legacy VK login marker (loggedIn=%v)",
			"[AUTH] Загружен устаревший маркер входа VK (loggedIn=%v)",
			m.LoggedIn,
		))
	}
}

func (s *AuthService) saveSession(loggedIn bool, accessToken string, tokenExpiresAt int64, accountID int64, accountName string) {
	now := time.Now().Unix()
	s.mu.Lock()
	if loggedIn {
		s.loggedIn = true
		if s.lastLoginAt == 0 {
			s.lastLoginAt = now
		}
		if accessToken != "" {
			s.lastLoginAt = now
			s.accessToken = strings.TrimSpace(accessToken)
			s.tokenFetchedAt = now
			s.tokenExpiresAt = tokenExpiresAt
		}
		if accountID > 0 {
			s.accountID = accountID
		}
		if strings.TrimSpace(accountName) != "" {
			s.accountName = strings.TrimSpace(accountName)
		}
	} else {
		s.loggedIn = false
		s.lastLoginAt = 0
		s.accountID = 0
		s.accountName = ""
		s.accessToken = ""
		s.tokenFetchedAt = 0
		s.tokenExpiresAt = 0
	}
	sess := vkPersistedSession{
		LoggedIn:       s.loggedIn,
		LastLoginAt:    s.lastLoginAt,
		AccountID:      s.accountID,
		AccountName:    s.accountName,
		TokenFetchedAt: s.tokenFetchedAt,
		TokenExpiresAt: s.tokenExpiresAt,
	}
	tokToEncrypt := s.accessToken
	s.mu.Unlock()

	if tokToEncrypt != "" {
		enc, err := ProtectString(tokToEncrypt)
		if err == nil {
			sess.EncryptedAccessToken = enc
		} else {
			AppLog("WARNING", appTrf(
				"[AUTH] DPAPI protect failed for VK token (keeping in RAM only): %v",
				"[AUTH] Ошибка DPAPI при шифровании токена VK (сохранён только в памяти): %v",
				err,
			))
		}
	}

	if sess.LoggedIn {
		if data, err := json.MarshalIndent(sess, "", "  "); err == nil {
			_ = AtomicWrite(vkAccountSessionPath(), data, 0o600)
		}
		if legacy, err := json.Marshal(map[string]any{
			"loggedIn":    true,
			"lastLoginAt": sess.LastLoginAt,
		}); err == nil {
			_ = AtomicWrite(vkLoginMarkerPath(), legacy, 0o600)
		}
		AppLog("INFO", appTrf(
			"[AUTH] Saved VK account session (loggedIn=true, account=%q, id=%d, hasToken=%v)",
			"[AUTH] Сохранена сессия аккаунта VK (loggedIn=true, аккаунт=%q, id=%d, hasToken=%v)",
			sess.AccountName, sess.AccountID, tokToEncrypt != "",
		))
	} else {
		_ = os.Remove(vkAccountSessionPath())
		_ = os.Remove(vkLoginMarkerPath())
		AppLog("INFO", appTr(
			"[AUTH] Cleared VK account session state",
			"[AUTH] Состояние сессии аккаунта VK очищено",
		))
	}

	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func (s *AuthService) invalidateCachedToken() {
	s.mu.Lock()
	s.accessToken = ""
	s.tokenFetchedAt = 0
	s.tokenExpiresAt = 0
	loggedIn := s.loggedIn
	accID := s.accountID
	accName := s.accountName
	s.mu.Unlock()
	if loggedIn {
		s.saveSession(true, "", 0, accID, accName)
	}
}

func (s *AuthService) cachedFreshToken() (string, bool) {
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := strings.TrimSpace(s.accessToken)
	if tok == "" {
		return "", false
	}
	if s.tokenExpiresAt > 0 {
		if now >= s.tokenExpiresAt-int64(vkTokenExpiryMargin.Seconds()) {
			return "", false
		}
		return tok, true
	}
	if s.tokenFetchedAt > 0 && now-s.tokenFetchedAt >= int64(vkWebTokenDefaultTTL.Seconds()) {
		return "", false
	}
	return tok, true
}

func (s *AuthService) ensureVKDNS() {
	st := DefaultSettings()
	if s.settings != nil {
		st = s.settings.GetSettings()
	}
	core.EnsureVKResolver(st.GoDNS, effectiveDNSFallback(st.DNSFallback))
}

func (s *AuthService) apiClient() *vkAccountAPIClient {
	if s.api == nil {
		s.api = newVKAccountAPIClient()
	}
	return s.api
}

// InstallDefaultHooks registers global fallback hooks used by standalone HashCheck and NetDiag outside TunnelService.
func (s *AuthService) InstallDefaultHooks() {
	core.SetRuntimeHooks(core.RuntimeHooks{
		OnCaptchaSolve: func(mode, redirectURI, sessionToken string) {
			s.HandleCaptchaChallenge(mode, redirectURI, sessionToken)
		},
		OnVkAuthRequired: func(link string) {
			s.HandleAccountAuthRequired(link)
		},
		OnVkAnonDisabled: func() {
			s.HandleVkAnonDisabled()
		},
	})
}

func (s *AuthService) ServiceStartup(_ context.Context, _ application.ServiceOptions) error {
	s.InstallDefaultHooks()
	s.startAutoSessionCheck()
	return nil
}

func (s *AuthService) ServiceShutdown() error {
	s.stopAutoSessionCheck()
	s.CancelPendingChallenges()
	return nil
}

func (s *AuthService) stopAutoSessionCheck() {
	s.startupMu.Lock()
	cancel := s.startupCancel
	s.startupCancel = nil
	s.startupMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *AuthService) startAutoSessionCheck() {
	s.stopAutoSessionCheck()
	ctx, cancel := context.WithCancel(context.Background())
	s.startupMu.Lock()
	s.startupCancel = cancel
	delay := s.startupDelay
	s.startupMu.Unlock()
	if delay <= 0 {
		delay = 1500 * time.Millisecond
	}
	go s.autoCheckSessionOnStartup(ctx, delay)
}

func (s *AuthService) shouldAutoCheckOnStartup() bool {
	s.mu.Lock()
	loggedIn := s.loggedIn
	hasTok := strings.TrimSpace(s.accessToken) != ""
	s.mu.Unlock()
	if loggedIn || hasTok {
		return true
	}
	if s.settings != nil && s.settings.GetSettings().VkAuthMode == "account" {
		return true
	}
	cookiePath := filepath.Join(ConfigDir(), "webview2", "EBWebView", "Default", "Network", "Cookies")
	return fileExists(cookiePath)
}

func (s *AuthService) autoCheckSessionOnStartup(ctx context.Context, delay time.Duration) {
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return
	}
	if !s.shouldAutoCheckOnStartup() {
		return
	}
	AppLog("INFO", appTr(
		"[AUTH] Running automatic VK session check on startup...",
		"[AUTH] Автоматическая проверка сессии VK при запуске...",
	))
	checkCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	st, err := s.verifyVKSessionWithContext(checkCtx)
	if err != nil {
		if errors.Is(err, errVKTokenExpired) {
			s.mu.Lock()
			wasLoggedIn := s.loggedIn
			s.mu.Unlock()
			if wasLoggedIn {
				AppLog("WARNING", appTr(
					"[AUTH] Startup VK session check: session expired or signed out, clearing local login badge",
					"[AUTH] Проверка сессии VK при запуске: сессия истекла или выполнен выход, сбрасываю локальный статус",
				))
				s.saveSession(false, "", 0, 0, "")
			} else {
				AppLog("INFO", appTr(
					"[AUTH] Startup VK session check: no active VK account session found",
					"[AUTH] Проверка сессии VK при запуске: активная сессия аккаунта VK не найдена",
				))
			}
			return
		}
		AppLog("WARNING", appTrf(
			"[AUTH] Startup VK session check skipped due to error: %v",
			"[AUTH] Автоматическая проверка сессии VK при запуске не удалась: %v",
			err,
		))
		return
	}
	AppLog("INFO", appTrf(
		"[AUTH] Startup VK session check OK: %q (id=%d)",
		"[AUTH] Сессия VK при запуске подтверждена: %q (id=%d)",
		st.AccountName, st.AccountID,
	))
}

// HasActiveChallenge reports whether a VK login, call join, token refresh, or captcha window is currently in progress.
func (s *AuthService) HasActiveChallenge() bool {
	if s == nil {
		return false
	}
	s.captchaMu.Lock()
	capActive := s.captchaActive
	s.captchaMu.Unlock()
	if capActive {
		return true
	}

	s.joinMu.Lock()
	joinActive := s.joinActive
	s.joinMu.Unlock()
	if joinActive {
		return true
	}

	s.tokenRefreshMu.Lock()
	refreshActive := s.tokenRefreshActive
	s.tokenRefreshMu.Unlock()
	if refreshActive {
		return true
	}

	s.mu.Lock()
	loginOpen := s.loginWindow != nil
	s.mu.Unlock()
	return loginOpen
}

func (s *AuthService) GetVKAuthState() VKAuthState {
	s.mu.Lock()
	loggedIn := s.loggedIn
	lastAt := s.lastLoginAt
	accID := s.accountID
	accName := s.accountName
	s.mu.Unlock()

	s.captchaMu.Lock()
	capPending := s.captchaActive
	capMode := s.captchaMode
	s.captchaMu.Unlock()

	s.joinMu.Lock()
	joinPending := s.joinActive
	joinLink := s.joinLink
	s.joinMu.Unlock()

	return VKAuthState{
		LoggedIn:           loggedIn,
		LastLoginAt:        lastAt,
		AccountID:          accID,
		AccountName:        accName,
		CaptchaPending:     capPending,
		CaptchaMode:        capMode,
		AccountJoinPending: joinPending,
		AccountJoinLink:    joinLink,
	}
}

func (s *AuthService) isRussian() bool {
	if s.settings == nil {
		return false
	}
	return s.settings.GetSettings().Language == "ru"
}

func (s *AuthService) pickTitle(en, ru string) string {
	if s.isRussian() {
		return ru
	}
	return en
}

// buildBootstrapRedirectHTML produces an initial HTML shell so Wails v3 registers options.JS via
// WebView2 AddScriptToExecuteOnDocumentCreated before navigating to the target external HTTPS URL.
func buildBootstrapRedirectHTML(targetURL string) string {
	urlJSON, _ := json.Marshal(targetURL)
	escaped := html.EscapeString(targetURL)
	return `<!doctype html><html><head><meta charset="utf-8">` +
		`<meta http-equiv="refresh" content="0;url=` + escaped + `">` +
		`<style>html,body{margin:0;height:100%;background:#0a0c12;color:#94a3b8;font-family:system-ui,-apple-system,Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;font-size:14px;}</style>` +
		`</head><body><div>Loading VK...</div>` +
		`<script>try{window.location.replace(` + string(urlJSON) + `);}catch(e){window.location.href=` + string(urlJSON) + `;}</script>` +
		`</body></html>`
}

func openExternalWebviewWindow(
	a *application.App,
	name, title string,
	width, height int,
	hidden bool,
	startURL, initJS string,
) *application.WebviewWindow {
	return a.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             name,
		Title:            title,
		Width:            width,
		Height:           height,
		Hidden:           hidden,
		BackgroundColour: application.NewRGB(10, 12, 18),
		HTML:             buildBootstrapRedirectHTML(startURL),
		JS:               initJS,
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
	})
}

func vkLoginStartURL(attempt int) string {
	switch attempt {
	case 0:
		return "https://m.vk.ru/login"
	case 1:
		return "https://m.vk.ru/"
	default:
		return "https://vk.ru/login"
	}
}

func vkJoinURLCandidates(cleanHash string) []string {
	escaped := url.PathEscape(cleanHash)
	return []string{
		"https://m.vk.ru/call/join/" + escaped,
		"https://vk.ru/call/join/" + escaped,
		"https://m.vk.com/call/join/" + escaped,
		"https://vk.com/call/join/" + escaped,
	}
}

// OpenVKLogin opens an interactive WebView2 window bound to the app's WebView2 profile
// so the user can sign into VK. Login completion is verified via VK's web_token API and users.get.
func (s *AuthService) OpenVKLogin() error {
	a := getApp()
	if a == nil {
		return errors.New("application runtime not ready")
	}
	AppLog("INFO", appTr("[AUTH] Opening VK Account sign-in window", "[AUTH] Открытие окна входа в аккаунт VK"))

	s.mu.Lock()
	if s.loginWindow != nil {
		w := s.loginWindow
		s.mu.Unlock()
		w.Show()
		w.Focus()
		return nil
	}
	s.loginAttempt = 0
	s.mu.Unlock()

	w := openExternalWebviewWindow(
		a,
		"vk_login",
		s.pickTitle("VK Account Sign-In - BetterPWDTT", "Вход в аккаунт VK - BetterPWDTT"),
		500,
		720,
		false,
		vkLoginStartURL(0),
		vkLoginInitJS,
	)

	s.mu.Lock()
	s.loginWindow = w
	s.mu.Unlock()

	w.OnWindowEvent(events.Windows.WindowClosing, func(_ *application.WindowEvent) {
		s.mu.Lock()
		if s.loginWindow == w {
			s.loginWindow = nil
		}
		s.mu.Unlock()
		emitEvent("vk:auth_state", s.GetVKAuthState())
	})

	w.Show()
	w.Focus()
	return nil
}

// VerifyVKSession checks the stored VK account token (refreshing silently from WebView2 cookies if needed)
// and updates the displayed VK user name/ID.
func (s *AuthService) VerifyVKSession() (VKAuthState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	return s.verifyVKSessionWithContext(ctx)
}

func (s *AuthService) verifyVKSessionWithContext(ctx context.Context) (VKAuthState, error) {
	token, err := s.ensureValidAccessToken(ctx, true)
	if err != nil {
		return s.GetVKAuthState(), err
	}
	s.ensureVKDNS()
	info, err := s.apiClient().FetchAccountInfo(ctx, token)
	if errors.Is(err, errVKTokenExpired) {
		s.invalidateCachedToken()
		token, err = s.ensureValidAccessToken(ctx, true)
		if err != nil {
			return s.GetVKAuthState(), err
		}
		info, err = s.apiClient().FetchAccountInfo(ctx, token)
	}
	if err != nil {
		return s.GetVKAuthState(), err
	}
	s.mu.Lock()
	exp := s.tokenExpiresAt
	s.mu.Unlock()
	s.saveSession(true, token, exp, info.ID, info.Name)
	return s.GetVKAuthState(), nil
}

// GenerateVKCallHash creates a new VK call link via api.vk.ru/method/calls.start using the signed-in account.
func (s *AuthService) GenerateVKCallHash() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	token, err := s.ensureValidAccessToken(ctx, true)
	if err != nil {
		return "", errors.New(s.pickTitle(
			"Sign in to your VK account first before generating a call link.",
			"Сначала войдите в аккаунт VK, чтобы создать ссылку на звонок.",
		))
	}
	s.ensureVKDNS()
	hash, err := s.apiClient().GenerateCallHash(ctx, token)
	if errors.Is(err, errVKTokenExpired) {
		s.invalidateCachedToken()
		token, err = s.ensureValidAccessToken(ctx, true)
		if err != nil {
			return "", errors.New(s.pickTitle(
				"VK session expired. Please sign in to VK again.",
				"Сессия VK истекла. Пожалуйста, войдите в аккаунт VK повторно.",
			))
		}
		hash, err = s.apiClient().GenerateCallHash(ctx, token)
	}
	if err != nil {
		AppLog("WARNING", appTrf(
			"[AUTH] Failed to generate VK call hash: %v",
			"[AUTH] Не удалось создать ссылку на звонок VK: %v",
			err,
		))
		return "", err
	}
	AppLog("INFO", appTrf(
		"[AUTH] Generated fresh VK call hash (%s...)",
		"[AUTH] Создана новая ссылка на звонок VK (%s...)",
		shortVKHash(hash),
	))
	return hash, nil
}

// ClearVKSessionData deletes persisted VK account tokens/state, invalidates cached TURN creds,
// schedules a WebView2 Cookies DB cleanup on next launch, and triggers an immediate hidden VK logout.
func (s *AuthService) ClearVKSessionData() error {
	s.CancelPendingChallenges()
	core.InvalidateAllAccountTurnCreds()
	s.saveSession(false, "", 0, 0, "")

	// Mark WebView2 Cookies DB for guaranteed removal on next app startup (before WebView2 locks it).
	_ = AtomicWrite(vkClearCookiesFlagPath(), []byte("clear\n"), 0o600)

	// Best-effort direct removal if WebView2 isn't currently holding a file lock.
	netDir := filepath.Join(ConfigDir(), "webview2", "EBWebView", "Default", "Network")
	for _, name := range []string{"Cookies", "Cookies-journal", "Cookies-wal", "Cookies-shm"} {
		_ = os.Remove(filepath.Join(netDir, name))
	}

	// Also perform live VK logout inside WebView2 so switching accounts works immediately without restarting.
	if a := getApp(); a != nil {
		go s.triggerLiveWebViewLogout(a)
	}

	AppLog("INFO", appTr("[AUTH] Cleared VK session cookies and login state", "[AUTH] Очищены cookie сессии VK и статус входа"))
	return nil
}

func (s *AuthService) triggerLiveWebViewLogout(a *application.App) {
	s.logoutMu.Lock()
	if s.logoutWindow != nil {
		s.logoutWindow.Close()
		s.logoutWindow = nil
	}
	w := openExternalWebviewWindow(
		a,
		"vk_logout",
		"VK Logout",
		420,
		520,
		true,
		"https://m.vk.ru/menu",
		vkLogoutInitJS,
	)
	s.logoutWindow = w
	s.logoutMu.Unlock()

	time.AfterFunc(8*time.Second, func() {
		s.closeLogoutWindow(w)
	})
}

func (s *AuthService) closeLogoutWindow(target *application.WebviewWindow) {
	s.logoutMu.Lock()
	if s.logoutWindow != target || target == nil {
		s.logoutMu.Unlock()
		return
	}
	s.logoutWindow = nil
	s.logoutMu.Unlock()
	target.Close()
}

// ShowPendingChallengeWindow brings any hidden active WebView2 captcha, login, or join window to front.
func (s *AuthService) ShowPendingChallengeWindow() {
	s.mu.Lock()
	lw := s.loginWindow
	s.mu.Unlock()
	if lw != nil {
		lw.Show()
		lw.Focus()
	}

	s.captchaMu.Lock()
	cw := s.captchaWindow
	s.captchaMu.Unlock()
	if cw != nil {
		cw.Show()
		cw.Focus()
	}

	s.joinMu.Lock()
	jw := s.joinWindow
	s.joinMu.Unlock()
	if jw != nil {
		jw.Show()
		jw.Focus()
	}
}

func (s *AuthService) CancelPendingChallenges() {
	s.captchaMu.Lock()
	if s.captchaTimeout != nil {
		s.captchaTimeout.Stop()
		s.captchaTimeout = nil
	}
	cw := s.captchaWindow
	wasCap := s.captchaActive
	s.captchaWindow = nil
	s.captchaActive = false
	s.captchaMu.Unlock()
	if cw != nil {
		cw.Close()
	}
	if wasCap {
		core.SubmitCaptchaResult("error:cancelled")
	}

	s.cancelTokenRefresh(errors.New("cancelled"))

	s.joinMu.Lock()
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
		s.joinTimeout = nil
	}
	if s.joinCancel != nil {
		s.joinCancel()
		s.joinCancel = nil
	}
	jw := s.joinWindow
	wasJoin := s.joinActive
	s.joinWindow = nil
	s.joinActive = false
	s.joinLink = ""
	s.joinCleanHash = ""
	s.joinMu.Unlock()
	if jw != nil {
		jw.Close()
	}
	if wasJoin {
		core.CancelAccountTurnCreds()
	}
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func (s *AuthService) HandleVkAnonDisabled() {
	emitEvent("vk:anon_disabled", map[string]string{
		"message": s.pickTitle(
			"VK disabled anonymous call join - switch to VK Teams or VK Account auth.",
			"VK отключил анонимный вход для звонков - переключитесь на VK Teams или аккаунт VK.",
		),
	})
}

// ensureValidAccessToken returns a fresh VK API access token from RAM/disk cache, or silently
// obtains one from WebView2's persistent VK session cookies (matching qWDTT's login.vk.ru/?act=web_token).
func (s *AuthService) ensureValidAccessToken(ctx context.Context, allowSilentRefresh bool) (string, error) {
	if tok, ok := s.cachedFreshToken(); ok {
		return tok, nil
	}
	if !allowSilentRefresh {
		return "", errVKTokenExpired
	}
	tok, userID, expires, err := s.refreshVKWebTokenSilent(ctx)
	if err != nil {
		return "", err
	}
	s.saveSession(true, tok, expires, userID, "")
	go s.enrichAccountInfoAsync(tok, expires)
	return tok, nil
}

func (s *AuthService) enrichAccountInfoAsync(token string, expires int64) {
	if strings.TrimSpace(token) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.ensureVKDNS()
	info, err := s.apiClient().FetchAccountInfo(ctx, token)
	if err != nil {
		AppLog("WARNING", appTrf(
			"[AUTH] Could not fetch VK account profile info: %v",
			"[AUTH] Не удалось получить имя профиля VK: %v",
			err,
		))
		return
	}
	s.mu.Lock()
	stillLoggedIn := s.loggedIn
	s.mu.Unlock()
	if !stillLoggedIn {
		return
	}
	s.saveSession(true, token, expires, info.ID, info.Name)
}

func (s *AuthService) refreshVKWebTokenSilent(ctx context.Context) (string, int64, int64, error) {
	if s.silentTokenRefresher != nil {
		return s.silentTokenRefresher(ctx)
	}
	a := getApp()
	if a == nil {
		return "", 0, 0, errors.New("application runtime not ready")
	}

	s.tokenRefreshMu.Lock()
	if s.tokenRefreshWindow != nil {
		s.tokenRefreshWindow.Close()
		s.tokenRefreshWindow = nil
	}
	ch := make(chan tokenRefreshOutcome, 1)
	s.tokenRefreshActive = true
	s.tokenRefreshCh = ch
	w := openExternalWebviewWindow(
		a,
		"vk_token_refresh",
		"VK Session Refresh",
		420,
		520,
		true,
		"https://vk.ru/",
		vkTokenRefreshInitJS,
	)
	s.tokenRefreshWindow = w
	s.tokenRefreshMu.Unlock()

	AppLog("INFO", appTr(
		"[AUTH] Refreshing VK web_token silently via WebView2 session cookies...",
		"[AUTH] Тихое обновление VK web_token через cookie сессии WebView2...",
	))

	defer func() {
		s.tokenRefreshMu.Lock()
		win := s.tokenRefreshWindow
		if s.tokenRefreshCh == ch {
			s.tokenRefreshActive = false
			s.tokenRefreshCh = nil
			s.tokenRefreshWindow = nil
		}
		s.tokenRefreshMu.Unlock()
		if win != nil {
			win.Close()
		}
	}()

	waitCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	select {
	case out := <-ch:
		if out.err != nil {
			AppLog("WARNING", appTrf(
				"[AUTH] Silent VK web_token refresh failed: %v",
				"[AUTH] Тихое обновление VK web_token не удалось: %v",
				out.err,
			))
			return "", 0, 0, out.err
		}
		AppLog("INFO", appTr(
			"[AUTH] Refreshed VK web_token silently",
			"[AUTH] Токен VK web_token успешно обновлён в фоне",
		))
		return out.token, out.userID, out.expires, nil
	case <-waitCtx.Done():
		AppLog("WARNING", appTr(
			"[AUTH] Silent VK web_token refresh timed out",
			"[AUTH] Таймаут тихого обновления VK web_token",
		))
		return "", 0, 0, fmt.Errorf("VK web_token refresh timeout: %w", waitCtx.Err())
	}
}

func (s *AuthService) completeTokenRefresh(out tokenRefreshOutcome) {
	s.tokenRefreshMu.Lock()
	ch := s.tokenRefreshCh
	s.tokenRefreshActive = false
	s.tokenRefreshCh = nil
	w := s.tokenRefreshWindow
	s.tokenRefreshWindow = nil
	s.tokenRefreshMu.Unlock()

	if ch != nil {
		select {
		case ch <- out:
		default:
		}
	}
	if w != nil {
		w.Close()
	}
}

func (s *AuthService) cancelTokenRefresh(err error) {
	s.completeTokenRefresh(tokenRefreshOutcome{err: err})
}

// HandleCaptchaChallenge spawns a WebView2 solver (hidden auto-click first, escalating to visible slider).
func (s *AuthService) HandleCaptchaChallenge(mode, redirectURI, _ string) {
	a := getApp()
	if a == nil {
		core.SubmitCaptchaResult("error:no_webview_runtime")
		return
	}
	if strings.TrimSpace(redirectURI) == "" {
		core.SubmitCaptchaResult("error:empty_redirect_uri")
		return
	}

	s.captchaMu.Lock()
	if s.captchaWindow != nil {
		s.captchaWindow.Close()
		s.captchaWindow = nil
	}
	if s.captchaTimeout != nil {
		s.captchaTimeout.Stop()
	}
	s.captchaActive = true
	s.captchaMode = mode
	s.captchaURL = redirectURI
	s.captchaMu.Unlock()

	showImmediately := mode == "manual" || mode == "selected"
	initScript := buildVKCaptchaInitJS(!showImmediately)
	w := openExternalWebviewWindow(
		a,
		"vk_captcha",
		s.pickTitle("VK Security Verification - BetterPWDTT", "Проверка безопасности VK - BetterPWDTT"),
		440,
		540,
		!showImmediately,
		redirectURI,
		initScript,
	)

	s.captchaMu.Lock()
	s.captchaWindow = w
	timeout := 35 * time.Second
	if showImmediately {
		timeout = 2 * time.Minute
	}
	s.captchaTimeout = time.AfterFunc(timeout, func() {
		s.finishCaptchaWithResult("error:captcha_timeout", true)
	})
	s.captchaMu.Unlock()

	w.OnWindowEvent(events.Windows.WindowClosing, func(_ *application.WindowEvent) {
		s.captchaMu.Lock()
		isSame := s.captchaWindow == w && s.captchaActive
		s.captchaWindow = nil
		s.captchaActive = false
		if s.captchaTimeout != nil {
			s.captchaTimeout.Stop()
			s.captchaTimeout = nil
		}
		s.captchaMu.Unlock()
		if isSame {
			core.SubmitCaptchaResult("error:window_closed")
			emitEvent("vk:auth_state", s.GetVKAuthState())
		}
	})

	if showImmediately {
		w.Show()
		w.Focus()
	}
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func (s *AuthService) finishCaptchaWithResult(result string, closeWin bool) {
	s.captchaMu.Lock()
	if !s.captchaActive {
		s.captchaMu.Unlock()
		return
	}
	s.captchaActive = false
	if s.captchaTimeout != nil {
		s.captchaTimeout.Stop()
		s.captchaTimeout = nil
	}
	w := s.captchaWindow
	s.captchaWindow = nil
	s.captchaMu.Unlock()

	if closeWin && w != nil {
		w.Close()
	}
	core.SubmitCaptchaResult(result)
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

// HandleAccountAuthRequired resolves TURN credentials for a VK call link in Account mode.
// Matching qWDTT:
//  1. Fast 3-step VK Account API join (~1s, no browser window)
//  2. Instant messages.getCallPreview liveness check to fail fast on ended calls
//  3. Hardened WebView2 call join fallback (with pre-document interception, 4-host 404 retry, and interactive login)
func (s *AuthService) HandleAccountAuthRequired(link string) {
	link = strings.TrimSpace(link)
	cleanHash := stripVKCallHash(link)
	if len(cleanHash) < 8 {
		core.FailAccountTurnCreds("invalid VK call hash")
		return
	}

	s.joinMu.Lock()
	if s.joinWindow != nil {
		s.joinWindow.Close()
		s.joinWindow = nil
	}
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
		s.joinTimeout = nil
	}
	if s.joinCancel != nil {
		s.joinCancel()
	}
	joinCtx, joinCancel := context.WithTimeout(context.Background(), 4*time.Minute)
	s.joinActive = true
	s.joinLink = link
	s.joinCleanHash = cleanHash
	s.joinURLIndex = 0
	s.join404Retries = 0
	s.joinAwaitingLogin = false
	s.joinCancel = joinCancel
	s.joinMu.Unlock()

	emitEvent("vk:auth_state", s.GetVKAuthState())

	go s.runAccountJoinFlow(joinCtx, link, cleanHash)
}

func (s *AuthService) runAccountJoinFlow(ctx context.Context, link, cleanHash string) {
	s.ensureVKDNS()
	deviceID := GetOrCreateDeviceID()

	// Step 1: Fast qWDTT 3-step API join (uses cached token or silently refreshes from WebView2 cookies).
	token, tokErr := s.ensureValidAccessToken(ctx, true)
	if ctx.Err() != nil {
		return
	}
	if tokErr == nil && token != "" {
		t0 := time.Now()
		creds, joinErr := s.apiClient().JoinCall(ctx, token, cleanHash, deviceID)
		if errors.Is(joinErr, errVKTokenExpired) {
			AppLog("INFO", appTr(
				"[AUTH] Stored VK access token expired, refreshing silently...",
				"[AUTH] Сохранённый токен VK истёк, обновляю в фоне...",
			))
			s.invalidateCachedToken()
			if refreshed, rErr := s.ensureValidAccessToken(ctx, true); rErr == nil && refreshed != "" {
				token = refreshed
				creds, joinErr = s.apiClient().JoinCall(ctx, token, cleanHash, deviceID)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if joinErr == nil {
			AppLog("INFO", appTrf(
				"[AUTH] VK Account API join succeeded for %s... in %dms (%d TURN URLs)",
				"[AUTH] Вход в звонок VK через API выполнен для %s... за %d мс (%d TURN-адресов)",
				shortVKHash(cleanHash), time.Since(t0).Milliseconds(), len(creds.URLs),
			))
			s.finishJoinSuccess(link, creds)
			return
		}

		// If the call is already confirmed ended by OK/VK, fail fast without opening a WebView2 window.
		var endedErr *vkCallEndedError
		if errors.As(joinErr, &endedErr) {
			AppLog("ERROR", appTrf(
				"[AUTH] VK call %s... ended or invalid: %s",
				"[AUTH] Звонок VK %s... завершён или недействителен: %s",
				shortVKHash(cleanHash), endedErr.Error(),
			))
			s.finishJoinWithError(endedErr.Error())
			return
		}

		AppLog("WARNING", appTrf(
			"[AUTH] VK Account API join failed for %s... (%v), checking call liveness...",
			"[AUTH] Вход в звонок VK через API не удался для %s... (%v), проверяю статус звонка...",
			shortVKHash(cleanHash), joinErr,
		))

		// Step 2: Fast call liveness check (messages.getCallPreview) so dead calls never wait for WebView timeout.
		live := s.apiClient().CheckCallLiveness(ctx, token, cleanHash)
		if ctx.Err() != nil {
			return
		}
		if live.Kind == vkCallLivenessEnded {
			msg := fmt.Sprintf("VK call link ended or not found (%s)", live.Reason)
			AppLog("ERROR", appTrf(
				"[AUTH] VK call %s... confirmed ended via API: %s",
				"[AUTH] VK подтвердил, что звонок %s... завершён: %s",
				shortVKHash(cleanHash), live.Reason,
			))
			s.finishJoinWithError(msg)
			return
		}
	} else {
		AppLog("INFO", appTr(
			"[AUTH] No active VK API session token; falling back to WebView2 login/join window",
			"[AUTH] Нет активного токена VK API; открываю окно WebView2 для входа в аккаунт/звонок",
		))
	}

	// Step 3: Hardened WebView2 fallback (interactive login if no session, or silent->visible call join).
	s.openJoinWebviewFallback(link, cleanHash, tokErr != nil)
}

func (s *AuthService) openJoinWebviewFallback(link, cleanHash string, needsLogin bool) {
	a := getApp()
	if a == nil {
		s.finishJoinWithError("WebView2 runtime unavailable; sign in to VK in the desktop app first")
		return
	}

	candidates := vkJoinURLCandidates(cleanHash)
	startURL := candidates[0]
	hidden := true
	if needsLogin {
		startURL = vkLoginStartURL(0)
		hidden = false
	}

	s.joinMu.Lock()
	if !s.joinActive || s.joinLink != link {
		s.joinMu.Unlock()
		return
	}
	s.joinURLIndex = 0
	s.join404Retries = 0
	s.joinAwaitingLogin = needsLogin
	s.joinMu.Unlock()

	AppLog("INFO", appTrf(
		"[AUTH] Opening WebView2 VK call join fallback (needsLogin=%v, url=%s)",
		"[AUTH] Открытие резервного окна WebView2 для звонка VK (needsLogin=%v, url=%s)",
		needsLogin, startURL,
	))

	w := openExternalWebviewWindow(
		a,
		"vk_join",
		s.pickTitle("Join VK Call - BetterPWDTT", "Подключение к звонку VK - BetterPWDTT"),
		540,
		720,
		hidden,
		startURL,
		buildVKJoinInitJS(needsLogin),
	)

	s.joinMu.Lock()
	if !s.joinActive || s.joinLink != link {
		s.joinMu.Unlock()
		w.Close()
		return
	}
	s.joinWindow = w
	s.joinTimeout = time.AfterFunc(4*time.Minute, func() {
		s.finishJoinWithError("VK call join timed out")
	})
	s.joinMu.Unlock()

	if !hidden {
		w.Show()
		w.Focus()
	} else {
		// Reveal automatically after 6s if silent auto-join hasn't captured turn_server yet.
		time.AfterFunc(6*time.Second, func() {
			s.joinMu.Lock()
			stillWaiting := s.joinActive && s.joinWindow == w
			s.joinMu.Unlock()
			if stillWaiting {
				w.Show()
				w.Focus()
			}
		})
	}

	w.OnWindowEvent(events.Windows.WindowClosing, func(_ *application.WindowEvent) {
		s.joinMu.Lock()
		isSame := s.joinWindow == w && s.joinActive
		s.joinWindow = nil
		if isSame {
			s.joinActive = false
			s.joinLink = ""
			s.joinCleanHash = ""
			if s.joinTimeout != nil {
				s.joinTimeout.Stop()
				s.joinTimeout = nil
			}
			if s.joinCancel != nil {
				s.joinCancel()
				s.joinCancel = nil
			}
		}
		s.joinMu.Unlock()
		if isSame {
			core.CancelAccountTurnCreds()
			emitEvent("vk:auth_state", s.GetVKAuthState())
		}
	})

	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func (s *AuthService) finishJoinSuccess(link string, creds vkTurnCreds) {
	s.joinMu.Lock()
	if !s.joinActive || (link != "" && s.joinLink != link) {
		s.joinMu.Unlock()
		return
	}
	targetLink := s.joinLink
	s.joinActive = false
	s.joinLink = ""
	s.joinCleanHash = ""
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
		s.joinTimeout = nil
	}
	if s.joinCancel != nil {
		s.joinCancel()
		s.joinCancel = nil
	}
	w := s.joinWindow
	s.joinWindow = nil
	s.joinMu.Unlock()

	if w != nil {
		w.Close()
	}
	core.InjectAccountTurnCreds(targetLink, creds.Username, creds.Password, creds.URLs)
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func (s *AuthService) finishJoinWithError(reason string) {
	s.joinMu.Lock()
	if !s.joinActive {
		s.joinMu.Unlock()
		return
	}
	s.joinActive = false
	s.joinLink = ""
	s.joinCleanHash = ""
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
		s.joinTimeout = nil
	}
	if s.joinCancel != nil {
		s.joinCancel()
		s.joinCancel = nil
	}
	w := s.joinWindow
	s.joinWindow = nil
	s.joinMu.Unlock()
	if w != nil {
		w.Close()
	}
	core.FailAccountTurnCreds(reason)
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func shortVKHash(h string) string {
	if len(h) <= 8 {
		return h
	}
	return h[:8]
}

// HandleAuthRawMessage validates WebView2 postMessage origin and routes VK auth/captcha results to Go core.
func HandleAuthRawMessage(s *AuthService, w application.Window, message string, originInfo *application.OriginInfo) {
	if s == nil {
		return
	}
	s.handleRawMessage(w, message, originInfo)
}

func (s *AuthService) handleRawMessage(w application.Window, message string, originInfo *application.OriginInfo) {
	if w == nil || !isTrustedVKOrigin(originInfo) {
		return
	}
	name := w.Name()
	var env struct {
		Type        string   `json:"type"`
		Token       string   `json:"token"`
		AccessToken string   `json:"accessToken"`
		UserID      int64    `json:"userId"`
		Expires     int64    `json:"expires"`
		Error       string   `json:"error"`
		Username    string   `json:"username"`
		Credential  string   `json:"credential"`
		URLs        []string `json:"urls"`
		Verified    bool     `json:"verified"`
	}
	if err := json.Unmarshal([]byte(message), &env); err != nil {
		return
	}

	switch name {
	case "vk_login":
		switch env.Type {
		case "vk_login_ok":
			tok := strings.TrimSpace(env.AccessToken)
			if tok == "" {
				tok = strings.TrimSpace(env.Token)
			}
			s.saveSession(true, tok, env.Expires, env.UserID, "")
			s.mu.Lock()
			lw := s.loginWindow
			s.loginWindow = nil
			s.mu.Unlock()
			if lw != nil {
				lw.Close()
			}
			if tok != "" {
				go s.enrichAccountInfoAsync(tok, env.Expires)
			}
		case "vk_login_page_error":
			s.mu.Lock()
			lw := s.loginWindow
			s.loginAttempt++
			attempt := s.loginAttempt
			s.mu.Unlock()
			if lw != nil && attempt <= 2 {
				nextURL := vkLoginStartURL(attempt)
				AppLog("WARNING", appTrf(
					"[AUTH] VK login page error (%s), retrying with %s",
					"[AUTH] Ошибка страницы входа VK (%s), пробую %s",
					env.Error, nextURL,
				))
				lw.SetURL(nextURL)
			}
		}

	case "vk_token_refresh":
		switch env.Type {
		case "vk_token_ok":
			tok := strings.TrimSpace(env.AccessToken)
			if tok != "" {
				s.completeTokenRefresh(tokenRefreshOutcome{
					token:   tok,
					userID:  env.UserID,
					expires: env.Expires,
				})
			}
		case "vk_token_unauth":
			s.completeTokenRefresh(tokenRefreshOutcome{err: errVKTokenExpired})
		}

	case "vk_logout":
		if env.Type == "vk_logout_done" {
			if env.Verified {
				_ = os.Remove(vkClearCookiesFlagPath())
				AppLog("INFO", appTr(
					"[AUTH] Verified live VK logout in WebView2",
					"[AUTH] Выход из VK в WebView2 подтверждён",
				))
			}
			s.logoutMu.Lock()
			lw := s.logoutWindow
			s.logoutWindow = nil
			s.logoutMu.Unlock()
			if lw != nil {
				lw.Close()
			}
		}

	case "vk_captcha":
		switch env.Type {
		case "captcha_success":
			if env.Token != "" {
				s.finishCaptchaWithResult(env.Token, true)
			}
		case "captcha_slider":
			s.captchaMu.Lock()
			cw := s.captchaWindow
			s.captchaMu.Unlock()
			if cw != nil {
				cw.Show()
				cw.Focus()
			}
		case "captcha_error":
			msg := env.Error
			if msg == "" {
				msg = "vk_captcha_error"
			}
			s.finishCaptchaWithResult("error:"+msg, true)
		}

	case "vk_join":
		switch env.Type {
		case "vk_need_user":
			s.joinMu.Lock()
			jw := s.joinWindow
			s.joinMu.Unlock()
			if jw != nil {
				jw.Show()
				jw.Focus()
			}
		case "vk_join_token":
			tok := strings.TrimSpace(env.AccessToken)
			if tok != "" {
				s.saveSession(true, tok, env.Expires, env.UserID, "")
				go s.enrichAccountInfoAsync(tok, env.Expires)
			}
		case "vk_join_login_ok":
			tok := strings.TrimSpace(env.AccessToken)
			if tok != "" {
				s.saveSession(true, tok, env.Expires, env.UserID, "")
				go s.enrichAccountInfoAsync(tok, env.Expires)
			}
			s.joinMu.Lock()
			if !s.joinActive {
				s.joinMu.Unlock()
				return
			}
			s.joinAwaitingLogin = false
			link := s.joinLink
			cleanHash := s.joinCleanHash
			jw := s.joinWindow
			s.joinMu.Unlock()

			// Try fast 3-step API join right away with the brand new token; if it fails, navigate vk_join to the call URL.
			go func() {
				if tok != "" {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					s.ensureVKDNS()
					if creds, err := s.apiClient().JoinCall(ctx, tok, cleanHash, GetOrCreateDeviceID()); err == nil {
						AppLog("INFO", appTrf(
							"[AUTH] Fast VK API join succeeded right after sign-in (%d TURN URLs)",
							"[AUTH] Быстрый вход в звонок VK через API выполнен сразу после авторизации (%d TURN-адресов)",
							len(creds.URLs),
						))
						s.finishJoinSuccess(link, creds)
						return
					} else {
						var endedErr *vkCallEndedError
						if errors.As(err, &endedErr) {
							s.finishJoinWithError(endedErr.Error())
							return
						}
					}
				}
				if jw != nil {
					candidates := vkJoinURLCandidates(cleanHash)
					jw.SetURL(candidates[0])
				}
			}()
		case "vk_join_404":
			s.joinMu.Lock()
			if !s.joinActive || s.joinAwaitingLogin {
				s.joinMu.Unlock()
				return
			}
			candidates := vkJoinURLCandidates(s.joinCleanHash)
			jw := s.joinWindow
			if s.joinURLIndex < len(candidates)-1 {
				s.joinURLIndex++
				s.join404Retries++
				nextURL := candidates[s.joinURLIndex]
				idx := s.joinURLIndex
				s.joinMu.Unlock()
				AppLog("WARNING", appTrf(
					"[AUTH] VK call page returned 404, trying host %d/%d: %s",
					"[AUTH] Страница звонка VK вернула 404, пробую вариант %d/%d: %s",
					idx+1, len(candidates), nextURL,
				))
				if jw != nil {
					jw.SetURL(nextURL)
				}
				return
			}
			retries := s.join404Retries
			s.joinMu.Unlock()
			if retries > 0 {
				s.finishJoinWithError("VK call link not found or expired (404 across all VK hosts)")
			}
		case "turn_server":
			if env.Username != "" && env.Credential != "" && len(env.URLs) > 0 {
				s.mu.Lock()
				alreadyLogged := s.loggedIn
				s.mu.Unlock()
				if !alreadyLogged {
					s.saveSession(true, "", 0, 0, "")
				}
				s.finishJoinSuccess("", vkTurnCreds{
					Username: env.Username,
					Password: env.Credential,
					URLs:     env.URLs,
				})
			}
		}
	}
}

func isTrustedVKOrigin(info *application.OriginInfo) bool {
	if info == nil {
		return false
	}
	target := info.TopOrigin
	if target == "" {
		target = info.Origin
	}
	u, err := url.Parse(target)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	allowedRoots := []string{"vk.ru", "vk.com", "vk.me", "okcdn.ru", "ok.ru"}
	for _, root := range allowedRoots {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

// vkLoginInitJS runs via WebView2 AddScriptToExecuteOnDocumentCreated on every document in vk_login.
// It detects sign-in reliably on m.vk.ru, vk.ru, id.vk.ru/account, m.vk.com, vk.com, and oauth.vk.com/blank.html
// by verifying an actual VK web_token (POST login.<domain>/?act=web_token with credentials:'include').
const vkLoginInitJS = `(function(){
	if (window.__wdtt_login_init) return;
	window.__wdtt_login_init = true;
	window._wails = window._wails || {};
	window._wails.setResizable = window._wails.setResizable || function(){};

	function post(obj) {
		try {
			if (window.chrome && window.chrome.webview) {
				window.chrome.webview.postMessage(JSON.stringify(obj));
			}
		} catch (e) {}
	}

	var done = false;
	function emitSuccess(token, userId, expires) {
		if (done || !token) return;
		done = true;
		post({
			type: 'vk_login_ok',
			accessToken: String(token),
			userId: Number(userId) || 0,
			expires: Number(expires) || 0
		});
	}

	function parseOAuthFragment(raw) {
		if (!raw || raw.indexOf('access_token=') === -1) return null;
		var q = raw;
		var hashIdx = q.indexOf('#');
		if (hashIdx !== -1) q = q.substring(hashIdx + 1);
		else {
			var qIdx = q.indexOf('?');
			if (qIdx !== -1) q = q.substring(qIdx + 1);
		}
		var parts = q.split('&');
		var tok = '', uid = 0, exp = 0;
		for (var i = 0; i < parts.length; i++) {
			var kv = parts[i].split('=');
			if (kv[0] === 'access_token' && kv[1]) tok = decodeURIComponent(kv[1]);
			if (kv[0] === 'user_id' && kv[1]) uid = parseInt(kv[1], 10) || 0;
			if (kv[0] === 'expires_in' && kv[1]) {
				var sec = parseInt(kv[1], 10) || 0;
				if (sec > 0) exp = Math.floor(Date.now() / 1000) + sec;
			}
		}
		return tok ? { token: tok, userId: uid, expires: exp } : null;
	}

	function inspectWebTokenJSON(obj) {
		if (!obj || typeof obj !== 'object') return;
		var data = obj.data || obj;
		if (data && typeof data.access_token === 'string' && data.access_token.length > 16) {
			emitSuccess(data.access_token, data.user_id || 0, data.expires || 0);
		}
	}

	// Passively capture web_token if VK's own SPA fetches it.
	var origFetch = window.fetch;
	if (typeof origFetch === 'function') {
		window.fetch = async function() {
			var res = await origFetch.apply(this, arguments);
			try {
				var u = (arguments[0] && arguments[0].url) || arguments[0] || '';
				if (typeof u === 'string' && u.indexOf('act=web_token') !== -1) {
					inspectWebTokenJSON(await res.clone().json());
				}
			} catch (e) {}
			return res;
		};
	}

	if (window !== window.top) return;

	var checking = false;
	var idAccountFails = 0;
	var loggedInNoTokenFails = 0;
	var errReported = false;

	function currentBaseDomain() {
		var h = (location.hostname || '').toLowerCase();
		if (h === 'vk.com' || h.endsWith('.vk.com')) return 'vk.com';
		if (h === 'vk.ru' || h.endsWith('.vk.ru')) return 'vk.ru';
		return '';
	}

	function isOnAuthFlow(h, p, hash) {
		if (h === 'id.vk.ru' || h === 'id.vk.com') {
			if (p.indexOf('/account') === 0) return false;
			return true;
		}
		if (p.indexOf('/login') !== -1 || p.indexOf('/auth') !== -1 || p.indexOf('/restore') !== -1 ||
			p.indexOf('/join') !== -1 || p.indexOf('/challenge') !== -1 || p.indexOf('/captcha') !== -1) {
			return true;
		}
		return false;
	}

	async function probeWebToken(baseDomain) {
		try {
			var res = await origFetch.call(window, 'https://login.' + baseDomain + '/?act=web_token', {
				method: 'POST',
				credentials: 'include',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'version=1&app_id=6287487&access_token='
			});
			var data = await res.json();
			if (data && data.data && data.data.access_token) {
				emitSuccess(data.data.access_token, data.data.user_id || 0, data.data.expires || 0);
				return true;
			}
		} catch (e) {}
		return false;
	}

	async function tick() {
		if (done || checking) return;
		if (location.protocol !== 'https:') return;

		var oauth = parseOAuthFragment(location.href);
		if (oauth) {
			emitSuccess(oauth.token, oauth.userId, oauth.expires);
			return;
		}

		// Detect VK "Unknown method passed" error page (same as qWDTT LOGIN_ERROR_WATCHER_JS).
		if (!errReported && document.body) {
			var bodyLow = (document.body.innerText || '').toLowerCase();
			if (bodyLow.indexOf('unknown method') !== -1) {
				errReported = true;
				post({ type: 'vk_login_page_error', error: 'Unknown method passed' });
				return;
			}
		}

		var h = (location.hostname || '').toLowerCase();
		var p = (location.pathname || '').toLowerCase();
		var hash = (location.hash || '').toLowerCase();
		var baseDomain = currentBaseDomain();
		if (!baseDomain) return;

		if (isOnAuthFlow(h, p, hash)) return;

		checking = true;
		try {
			var ok = await probeWebToken(baseDomain);
			if (ok || done) return;

			// User landed on id.vk.ru/account/#/main (logged-in VK ID dashboard) but vk.ru cookie is not synced yet.
			if ((h === 'id.vk.ru' || h === 'id.vk.com') && p.indexOf('/account') === 0) {
				idAccountFails++;
				if (idAccountFails >= 2 && !sessionStorage.getItem('__wdtt_id_hop')) {
					sessionStorage.setItem('__wdtt_id_hop', '1');
					location.href = 'https://m.' + baseDomain + '/';
					return;
				}
			}

			// Clearly logged into feed/im/menu on vk.ru/m.vk.ru, but web_token failed -> OAuth token fallback.
			var onMemberRoute = p.indexOf('/feed') === 0 || p.indexOf('/im') === 0 || p.indexOf('/menu') === 0 || p.indexOf('/settings') === 0;
			if ((h === 'vk.ru' || h === 'm.vk.ru' || h === 'vk.com' || h === 'm.vk.com') && onMemberRoute) {
				loggedInNoTokenFails++;
				if (loggedInNoTokenFails >= 3 && !sessionStorage.getItem('__wdtt_oauth_hop')) {
					sessionStorage.setItem('__wdtt_oauth_hop', '1');
					location.href = 'https://oauth.vk.com/authorize?client_id=6287487&display=mobile&redirect_uri=' +
						encodeURIComponent('https://oauth.vk.com/blank.html') +
						'&response_type=token&scope=messages&state=wdtt&v=5.199';
				}
			}
		} finally {
			checking = false;
		}
	}

	window.addEventListener('DOMContentLoaded', function(){ setTimeout(tick, 350); });
	window.addEventListener('load', function(){ setTimeout(tick, 500); });
	window.addEventListener('hashchange', function(){ setTimeout(tick, 400); });
	window.addEventListener('popstate', function(){ setTimeout(tick, 400); });
	setInterval(tick, 1800);
})();`

// vkTokenRefreshInitJS runs in the hidden vk_token_refresh window to fetch a fresh VK web_token
// using WebView2's persistent HttpOnly remixsid session cookie without showing any UI.
const vkTokenRefreshInitJS = `(function(){
	if (window.__wdtt_tok_refresh_init) return;
	window.__wdtt_tok_refresh_init = true;
	if (window !== window.top) return;

	function post(obj) {
		try {
			if (window.chrome && window.chrome.webview) {
				window.chrome.webview.postMessage(JSON.stringify(obj));
			}
		} catch (e) {}
	}

	var done = false;
	function finish(obj) {
		if (done) return;
		done = true;
		post(obj);
	}

	async function run() {
		if (done || location.protocol !== 'https:') return;
		var h = (location.hostname || '').toLowerCase();
		var baseDomain = (h === 'vk.com' || h.endsWith('.vk.com')) ? 'vk.com' :
			((h === 'vk.ru' || h.endsWith('.vk.ru')) ? 'vk.ru' : '');
		if (!baseDomain) return;

		try {
			var res = await fetch('https://login.' + baseDomain + '/?act=web_token', {
				method: 'POST',
				credentials: 'include',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'version=1&app_id=6287487&access_token='
			});
			var data = await res.json();
			if (data && data.data && data.data.access_token) {
				finish({
					type: 'vk_token_ok',
					accessToken: String(data.data.access_token),
					userId: Number(data.data.user_id) || 0,
					expires: Number(data.data.expires) || 0
				});
				return;
			}
		} catch (e) {}

		// If vk.ru had no session cookie, try legacy vk.com once before reporting unauthorized.
		if (baseDomain === 'vk.ru' && !sessionStorage.getItem('__wdtt_tried_com')) {
			sessionStorage.setItem('__wdtt_tried_com', '1');
			location.replace('https://vk.com/');
			return;
		}
		finish({ type: 'vk_token_unauth' });
	}

	window.addEventListener('DOMContentLoaded', function(){ setTimeout(run, 200); });
	setTimeout(run, 900);
})();`

// vkLogoutInitJS runs inside the hidden vk_logout window to trigger VK's server-side logout link
// (clearing HttpOnly remixsid) and clear web storage.
const vkLogoutInitJS = `(function(){
	if (window.__wdtt_logout_init) return;
	window.__wdtt_logout_init = true;
	if (window !== window.top) return;

	function post(obj) {
		try {
			if (window.chrome && window.chrome.webview) {
				window.chrome.webview.postMessage(JSON.stringify(obj));
			}
		} catch (e) {}
	}

	function clearLocal() {
		try { localStorage.clear(); } catch (e) {}
		try { sessionStorage.clear(); } catch (e) {}
		try {
			var parts = (document.cookie || '').split(';');
			for (var i = 0; i < parts.length; i++) {
				var name = parts[i].split('=')[0].trim();
				if (name) {
					document.cookie = name + '=; Max-Age=0; path=/';
				}
			}
		} catch (e) {}
	}

	async function verifyUnauth() {
		try {
			var res = await fetch('https://login.vk.ru/?act=web_token', {
				method: 'POST',
				credentials: 'include',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'version=1&app_id=6287487&access_token='
			});
			var data = await res.json();
			return !(data && data.data && data.data.access_token);
		} catch (e) {
			return false;
		}
	}

	async function run() {
		if (location.protocol !== 'https:') return;
		var h = (location.hostname || '').toLowerCase();
		if (h !== 'm.vk.ru' && h !== 'vk.ru' && h !== 'm.vk.com' && h !== 'vk.com' && h !== 'id.vk.ru') return;

		if (sessionStorage.getItem('__wdtt_logout_step') === 'done') {
			clearLocal();
			var ok = await verifyUnauth();
			post({ type: 'vk_logout_done', verified: ok });
			return;
		}

		// Look for VK's CSRF-protected logout link (act=logout&hash=...)
		var link = document.querySelector('a[href*="act=logout"]');
		var href = link && link.getAttribute('href');
		if (!href && document.documentElement) {
			var m = document.documentElement.innerHTML.match(/https?:\/\/[^"'\\s<>]*act=logout[^"'\\s<>]*/);
			if (m) href = m[0].replace(/&amp;/g, '&');
		}
		if (href) {
			sessionStorage.setItem('__wdtt_logout_step', 'done');
			clearLocal();
			location.href = href;
			return;
		}

		clearLocal();
		var unauth = await verifyUnauth();
		post({ type: 'vk_logout_done', verified: unauth });
	}

	window.addEventListener('load', function(){ setTimeout(run, 400); });
})();`

func buildVKCaptchaInitJS(autoClick bool) string {
	flag := "false"
	if autoClick {
		flag = "true"
	}
	return `(function(){
	if (window.__wdtt_captcha_hooked) return;
	window.__wdtt_captcha_hooked = true;
	var AUTO_CLICK = ` + flag + `;

	function emit(obj) {
		try {
			if (window.chrome && window.chrome.webview) {
				window.chrome.webview.postMessage(JSON.stringify(obj));
			}
		} catch (e) {}
	}
	function inspectJson(data) {
		if (!data) return;
		if (data.response && data.response.success_token) {
			emit({type:'captcha_success', token: data.response.success_token});
		} else if (data.response && data.response.show_captcha_type === 'slider') {
			emit({type:'captcha_slider'});
		} else if (data.error) {
			emit({type:'captcha_error', error: JSON.stringify(data.error)});
		}
	}
	var origFetch = window.fetch;
	if (typeof origFetch === 'function') {
		window.fetch = async function() {
			var res = await origFetch.apply(this, arguments);
			try {
				var u = (arguments[0] && arguments[0].url) || arguments[0] || '';
				if (typeof u === 'string' && u.indexOf('captchaNotRobot.check') !== -1) {
					inspectJson(await res.clone().json());
				}
			} catch (e) {}
			return res;
		};
	}
	var origOpen = XMLHttpRequest.prototype.open;
	var origSend = XMLHttpRequest.prototype.send;
	XMLHttpRequest.prototype.open = function(m, u) { this.__wdtt_u = u; return origOpen.apply(this, arguments); };
	XMLHttpRequest.prototype.send = function() {
		var xhr = this;
		if (xhr.__wdtt_u && String(xhr.__wdtt_u).indexOf('captchaNotRobot.check') !== -1) {
			xhr.addEventListener('load', function(){
				try { inspectJson(JSON.parse(xhr.responseText)); } catch(e){}
			});
		}
		return origSend.apply(this, arguments);
	};

	if (AUTO_CLICK && window === window.top) {
		window.addEventListener('load', function(){
			setTimeout(function(){
				var slider = document.querySelector('[class*="SliderCaptcha"], [class*="Kaleidoscope"], .vkc__SliderCaptcha-module__description');
				if (slider) { emit({type:'captcha_slider'}); return; }
				var el = document.querySelector('label.vkc__Checkbox-module__Checkbox') ||
					document.querySelector('label[for="not-robot-captcha-checkbox"]') ||
					document.getElementById('not-robot-captcha-checkbox');
				if (el) {
					try { el.click(); } catch (e) {}
					setTimeout(function(){
						var s = document.querySelector('[class*="SliderCaptcha"], [class*="Kaleidoscope"]');
						if (s) emit({type:'captcha_slider'});
					}, 1200);
				} else {
					emit({type:'captcha_slider'});
				}
			}, 700);
		});
	}
})();`
}

func buildVKJoinInitJS(awaitingLogin bool) string {
	flag := "false"
	if awaitingLogin {
		flag = "true"
	}
	return `(function(){
	if (window.__wdtt_vk_join_init) return;
	window.__wdtt_vk_join_init = true;
	var AWAITING_LOGIN = ` + flag + `;
	try {
		if (sessionStorage.getItem('__wdtt_saw_login') === '1') AWAITING_LOGIN = true;
	} catch (e) {}

	function post(obj) {
		try {
			if (window.chrome && window.chrome.webview) {
				window.chrome.webview.postMessage(JSON.stringify(obj));
			}
		} catch (e) {}
	}

	function tryEmitTurn(data) {
		if (!data) return;
		var ts = data.turn_server || (data.response && data.response.turn_server);
		if (ts && ts.username && (ts.credential || ts.password) && (ts.urls || ts.url)) {
			var urls = Array.isArray(ts.urls) ? ts.urls : (ts.url ? [String(ts.url)] : []);
			if (urls.length > 0) {
				post({
					type: 'turn_server',
					username: String(ts.username),
					credential: String(ts.credential || ts.password),
					urls: urls
				});
			}
		}
	}

	var origFetch = window.fetch;
	if (typeof origFetch === 'function') {
		window.fetch = async function() {
			var res = await origFetch.apply(this, arguments);
			try {
				var u = (arguments[0] && arguments[0].url) || arguments[0] || '';
				var txt = await res.clone().text();
				if (txt && txt.indexOf('turn_server') !== -1) {
					tryEmitTurn(JSON.parse(txt));
				} else if (typeof u === 'string' && u.indexOf('act=web_token') !== -1 && txt && txt.indexOf('access_token') !== -1) {
					var parsed = JSON.parse(txt);
					if (parsed && parsed.data && parsed.data.access_token) {
						post({
							type: 'vk_join_token',
							accessToken: String(parsed.data.access_token),
							userId: Number(parsed.data.user_id) || 0,
							expires: Number(parsed.data.expires) || 0
						});
					}
				}
			} catch (e) {}
			return res;
		};
	}

	var origOpen = XMLHttpRequest.prototype.open;
	var origSend = XMLHttpRequest.prototype.send;
	XMLHttpRequest.prototype.open = function(m, u) { this.__wdtt_u = u; return origOpen.apply(this, arguments); };
	XMLHttpRequest.prototype.send = function() {
		var xhr = this;
		xhr.addEventListener('load', function(){
			try {
				if (xhr.responseText && xhr.responseText.indexOf('turn_server') !== -1) {
					tryEmitTurn(JSON.parse(xhr.responseText));
				}
			} catch (e) {}
		});
		return origSend.apply(this, arguments);
	};

	if (window !== window.top) return;

	var loginNotified = false;
	var checkingLogin = false;
	var reported404 = false;

	async function checkLoginCompletion() {
		if (loginNotified || checkingLogin || location.protocol !== 'https:') return;
		var h = (location.hostname || '').toLowerCase();
		var p = (location.pathname || '').toLowerCase();
		if (p.indexOf('/call/join/') !== -1) return;

		var isLoginPage = ((h === 'id.vk.ru' || h === 'id.vk.com') && p.indexOf('/account') !== 0) ||
			p.indexOf('/login') !== -1 || p.indexOf('/auth') !== -1 || p.indexOf('/captcha') !== -1;
		if (isLoginPage) {
			AWAITING_LOGIN = true;
			try { sessionStorage.setItem('__wdtt_saw_login', '1'); } catch (e) {}
			post({ type: 'vk_need_user' });
			return;
		}
		if (!AWAITING_LOGIN) return;

		var baseDomain = (h === 'vk.com' || h.endsWith('.vk.com')) ? 'vk.com' :
			((h === 'vk.ru' || h.endsWith('.vk.ru')) ? 'vk.ru' : '');
		if (!baseDomain) return;

		checkingLogin = true;
		try {
			var res = await origFetch.call(window, 'https://login.' + baseDomain + '/?act=web_token', {
				method: 'POST',
				credentials: 'include',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'version=1&app_id=6287487&access_token='
			});
			var data = await res.json();
			if (data && data.data && data.data.access_token) {
				loginNotified = true;
				post({
					type: 'vk_join_login_ok',
					accessToken: String(data.data.access_token),
					userId: Number(data.data.user_id) || 0,
					expires: Number(data.data.expires) || 0
				});
			}
		} catch (e) {} finally {
			checkingLogin = false;
		}
	}

	// qWDTT-compatible auto-join button scorer + 404 detector
	var rejectPhrases = ['открыть в приложении','open in app','open in the','vk звонки','скачать приложение'];
	function norm(s){ return (s || '').replace(/\s+/g,' ').trim().toLowerCase(); }
	function txt(el){ return norm(el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || ''); }
	function score(el){
		var t = txt(el);
		if (!t || t.length > 120) return -1;
		for (var i = 0; i < rejectPhrases.length; i++) if (t.indexOf(rejectPhrases[i]) !== -1) return -1;
		if (t.indexOf('продолжить в браузере') !== -1 && t.indexOf('открыть') !== -1 && t.length > 30) return -1;
		if (t === 'продолжить в браузере' || t === 'continue in browser') return 100;
		if (t === 'присоединиться' || t === 'join') return 95;
		if (t.indexOf('продолжить в браузере') !== -1) return 90 - Math.min(t.length, 80);
		if (t.indexOf('continue in browser') !== -1) return 85 - Math.min(t.length, 80);
		if (t.indexOf('присоединиться к звонку через браузер') !== -1) return 70;
		if (t.indexOf('присоединиться через браузер') !== -1) return 65;
		if (t.indexOf('присоединиться к звонку') !== -1) return 60;
		if (t.indexOf('присоединиться') !== -1 && t.length <= 40) return 55;
		if (t.indexOf('войти в звонок') !== -1) return 50;
		if (t === 'продолжить' || t === 'continue') return 40;
		if (t.indexOf('продолжить') !== -1 && t.length <= 25) return 35;
		return -1;
	}
	function hasBetterChild(el, ps){
		var kids = el.querySelectorAll('button, a, [role="button"], input[type="button"], input[type="submit"]');
		for (var i = 0; i < kids.length; i++) {
			if (kids[i] !== el && score(kids[i]) >= ps) return true;
		}
		return false;
	}
	var clickCooldown = false;
	var clickCount = 0;
	function tryAutoJoin(){
		if (location.protocol !== 'https:') return;
		var p = (location.pathname || '').toLowerCase();
		if (p.indexOf('/call/join/') === -1) return;

		if (!reported404 && document.body) {
			var bodyTxt = document.body.innerText || '';
			if (bodyTxt.indexOf('Такой страницы нет') !== -1 || bodyTxt.indexOf('Страница не найдена') !== -1 || bodyTxt.indexOf('Page not found') !== -1) {
				reported404 = true;
				post({ type: 'vk_join_404' });
				return;
			}
		}

		if (clickCooldown || clickCount >= 6) return;
		var nodes = document.querySelectorAll('button, a, [role="button"], input[type="button"], input[type="submit"], .vkuiButton, [class*="Button"]');
		var best = null, bs = -1, blen = 9999;
		for (var i = 0; i < nodes.length; i++) {
			var sc = score(nodes[i]);
			if (sc < 35) continue;
			if (hasBetterChild(nodes[i], sc)) continue;
			var tlen = txt(nodes[i]).length;
			if (sc > bs || (sc === bs && tlen < blen)) {
				bs = sc; best = nodes[i]; blen = tlen;
			}
		}
		if (best) {
			clickCount++;
			clickCooldown = true;
			try { best.scrollIntoView({block:'center', inline:'nearest'}); } catch (e0) {}
			try { best.click(); } catch (e1) {}
			try { best.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, view: window })); } catch (e2) {}
			setTimeout(function(){ clickCooldown = false; }, 2200);
		}
	}

	window.addEventListener('DOMContentLoaded', function(){
		setTimeout(checkLoginCompletion, 350);
		setTimeout(tryAutoJoin, 500);
		if (typeof MutationObserver !== 'undefined') {
			var obs = new MutationObserver(tryAutoJoin);
			var root = document.documentElement || document.body;
			if (root) obs.observe(root, { childList: true, subtree: true });
			setTimeout(function(){ try { obs.disconnect(); } catch (e) {} }, 45000);
		}
	});
	window.addEventListener('load', function(){
		setTimeout(checkLoginCompletion, 400);
		setTimeout(tryAutoJoin, 600);
	});
	window.addEventListener('hashchange', function(){ setTimeout(checkLoginCompletion, 400); });
	setInterval(function(){
		checkLoginCompletion();
		tryAutoJoin();
	}, 1800);
})();`
}
