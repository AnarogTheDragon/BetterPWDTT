package backend

import (
	"context"
	"encoding/json"
	"errors"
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

// VKAuthState describes VK account login & active challenge state shown in the UI.
type VKAuthState struct {
	LoggedIn           bool   `json:"loggedIn"`
	LastLoginAt        int64  `json:"lastLoginAt"`
	CaptchaPending     bool   `json:"captchaPending"`
	CaptchaMode        string `json:"captchaMode"`
	AccountJoinPending bool   `json:"accountJoinPending"`
	AccountJoinLink    string `json:"accountJoinLink"`
}

// AuthService manages native Wails v3 WebView2 windows for VK login, call join TURN capture, and captcha fallback.
type AuthService struct {
	mu       sync.Mutex
	settings *SettingsService

	loggedIn    bool
	lastLoginAt int64

	captchaMu      sync.Mutex
	captchaActive  bool
	captchaMode    string
	captchaURL     string
	captchaWindow  *application.WebviewWindow
	captchaTimeout *time.Timer

	joinMu      sync.Mutex
	joinActive  bool
	joinLink    string
	joinWindow  *application.WebviewWindow
	joinTimeout *time.Timer

	loginWindow *application.WebviewWindow
}

func NewAuthService(settings *SettingsService) *AuthService {
	svc := &AuthService{settings: settings}
	svc.loadMarker()
	return svc
}

func vkLoginMarkerPath() string {
	return filepath.Join(ConfigDir(), "vk_login_state.json")
}

func isVKAccountLoggedInOnDisk() bool {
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

func (s *AuthService) loadMarker() {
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
		AppLog("INFO", appTrf("[AUTH] Loaded VK login marker (loggedIn=%v)", "[AUTH] Загружен маркер входа VK (loggedIn=%v)", m.LoggedIn))
	}
}

func (s *AuthService) saveMarker(loggedIn bool) {
	now := int64(0)
	if loggedIn {
		now = time.Now().Unix()
	}
	s.mu.Lock()
	s.loggedIn = loggedIn
	s.lastLoginAt = now
	s.mu.Unlock()
	data, _ := json.Marshal(map[string]any{
		"loggedIn":    loggedIn,
		"lastLoginAt": now,
	})
	_ = AtomicWrite(vkLoginMarkerPath(), data, 0o600)
	AppLog("INFO", appTrf("[AUTH] Saved VK login marker (loggedIn=%v)", "[AUTH] Сохранён маркер входа VK (loggedIn=%v)", loggedIn))
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

// InstallDefaultHooks registers global fallback hooks used by standalone HashCheck & NetDiag outside TunnelService.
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
	return nil
}

func (s *AuthService) ServiceShutdown() error {
	s.CancelPendingChallenges()
	return nil
}

func (s *AuthService) GetVKAuthState() VKAuthState {
	s.mu.Lock()
	loggedIn := s.loggedIn
	lastAt := s.lastLoginAt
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

// OpenVKLogin opens an interactive WebView2 window bound to app cookies so the user can sign into VK.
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
	s.mu.Unlock()

	w := a.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "vk_login",
		Title:  s.pickTitle("VK Account Sign-In — BetterPWDTT", "Вход в аккаунт VK — BetterPWDTT"),
		Width:  480,
		Height: 700,
		URL:    "https://id.vk.ru/",
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
	})

	s.mu.Lock()
	s.loginWindow = w
	s.mu.Unlock()

	w.OnWindowEvent(events.Windows.WebViewNavigationCompleted, func(_ *application.WindowEvent) {
		w.ExecJS(`(function(){
			var h = (location.hostname || '').toLowerCase();
			var p = (location.pathname || '');
			if ((h === 'vk.ru' || h === 'm.vk.ru' || h === 'vk.com' || h === 'm.vk.com') &&
				p.indexOf('login') === -1 && p.indexOf('auth') === -1) {
				if (window.chrome && window.chrome.webview) {
					window.chrome.webview.postMessage(JSON.stringify({type:'vk_login_ok'}));
				}
			}
		})();`)
	})

	w.OnWindowEvent(events.Windows.WindowClosing, func(_ *application.WindowEvent) {
		s.mu.Lock()
		s.loginWindow = nil
		s.mu.Unlock()
		emitEvent("vk:auth_state", s.GetVKAuthState())
	})

	w.Show()
	w.Focus()
	return nil
}

// ClearVKSessionData deletes persisted WebView2 cookies/storage for VK accounts and logs out local marker.
func (s *AuthService) ClearVKSessionData() error {
	s.CancelPendingChallenges()
	s.saveMarker(false)
	wvDir := filepath.Join(ConfigDir(), "webview2")
	_ = os.RemoveAll(filepath.Join(wvDir, "EBWebView", "Default", "Network", "Cookies"))
	AppLog("INFO", appTr("[AUTH] Cleared VK session cookies and login state", "[AUTH] Очищены cookie сессии VK и статус входа"))
	return nil
}

// ShowPendingChallengeWindow brings any hidden active WebView2 captcha or join window to front.
func (s *AuthService) ShowPendingChallengeWindow() {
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

	s.joinMu.Lock()
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
		s.joinTimeout = nil
	}
	jw := s.joinWindow
	wasJoin := s.joinActive
	s.joinWindow = nil
	s.joinActive = false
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
			"VK disabled anonymous call join — switch to VK Teams or VK Account auth.",
			"VK отключил анонимный вход для звонков — переключитесь на VK Teams или аккаунт VK.",
		),
	})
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
	w := a.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "vk_captcha",
		Title:  s.pickTitle("VK Security Verification — BetterPWDTT", "Проверка безопасности VK — BetterPWDTT"),
		Width:  440,
		Height: 540,
		Hidden: !showImmediately,
		URL:    redirectURI,
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
	})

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

	w.OnWindowEvent(events.Windows.WebViewNavigationCompleted, func(_ *application.WindowEvent) {
		w.ExecJS(vkCaptchaInterceptorJS)
		if !showImmediately {
			// Give VK widget ~700ms to render before automated checkbox click
			time.AfterFunc(700*time.Millisecond, func() {
				s.captchaMu.Lock()
				stillSame := s.captchaWindow == w && s.captchaActive
				s.captchaMu.Unlock()
				if stillSame {
					w.ExecJS(vkCaptchaCheckboxJS)
				}
			})
		}
	})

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

// HandleAccountAuthRequired opens vk_join WebView2 (hidden briefly for auto-join, visible on login/prompt).
func (s *AuthService) HandleAccountAuthRequired(link string) {
	a := getApp()
	if a == nil {
		core.CancelAccountTurnCreds()
		return
	}
	link = strings.TrimSpace(link)
	if link == "" {
		core.CancelAccountTurnCreds()
		return
	}

	joinURL := "https://m.vk.ru/call/join/" + url.PathEscape(link)

	s.joinMu.Lock()
	if s.joinWindow != nil {
		s.joinWindow.Close()
		s.joinWindow = nil
	}
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
	}
	s.joinActive = true
	s.joinLink = link
	s.joinMu.Unlock()

	w := a.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "vk_join",
		Title:  s.pickTitle("Join VK Call — BetterPWDTT", "Подключение к звонку VK — BetterPWDTT"),
		Width:  540,
		Height: 720,
		Hidden: true,
		URL:    joinURL,
		Windows: application.WindowsWindow{
			Theme: application.Dark,
		},
	})

	s.joinMu.Lock()
	s.joinWindow = w
	s.joinTimeout = time.AfterFunc(4*time.Minute, func() {
		s.finishJoinWithError()
	})
	s.joinMu.Unlock()

	// Show automatically after 6s if silent auto-join hasn't captured turn_server yet
	time.AfterFunc(6*time.Second, func() {
		s.joinMu.Lock()
		stillWaiting := s.joinActive && s.joinWindow == w
		s.joinMu.Unlock()
		if stillWaiting {
			w.Show()
			w.Focus()
		}
	})

	w.OnWindowEvent(events.Windows.WebViewNavigationCompleted, func(_ *application.WindowEvent) {
		w.ExecJS(vkJoinInterceptorJS)
		w.ExecJS(vkAutoJoinJS)
		// If navigated to login screen, reveal window immediately
		w.ExecJS(`(function(){
			var h = (location.hostname || '').toLowerCase();
			var p = (location.pathname || '').toLowerCase();
			if (h.indexOf('id.vk') !== -1 || p.indexOf('login') !== -1 || p.indexOf('auth') !== -1) {
				if (window.chrome && window.chrome.webview) {
					window.chrome.webview.postMessage(JSON.stringify({type:'vk_need_user'}));
				}
			}
		})();`)
	})

	w.OnWindowEvent(events.Windows.WindowClosing, func(_ *application.WindowEvent) {
		s.joinMu.Lock()
		isSame := s.joinWindow == w && s.joinActive
		s.joinWindow = nil
		s.joinActive = false
		if s.joinTimeout != nil {
			s.joinTimeout.Stop()
			s.joinTimeout = nil
		}
		s.joinMu.Unlock()
		if isSame {
			core.CancelAccountTurnCreds()
			emitEvent("vk:auth_state", s.GetVKAuthState())
		}
	})

	emitEvent("vk:auth_state", s.GetVKAuthState())
}

func (s *AuthService) finishJoinWithError() {
	s.joinMu.Lock()
	if !s.joinActive {
		s.joinMu.Unlock()
		return
	}
	s.joinActive = false
	if s.joinTimeout != nil {
		s.joinTimeout.Stop()
		s.joinTimeout = nil
	}
	w := s.joinWindow
	s.joinWindow = nil
	s.joinMu.Unlock()
	if w != nil {
		w.Close()
	}
	core.CancelAccountTurnCreds()
	emitEvent("vk:auth_state", s.GetVKAuthState())
}

// HandleAuthRawMessage validates WebView2 postMessage origin & routes VK auth/captcha results to Go core.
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
		Type       string   `json:"type"`
		Token      string   `json:"token"`
		Error      string   `json:"error"`
		Username   string   `json:"username"`
		Credential string   `json:"credential"`
		URLs       []string `json:"urls"`
	}
	if err := json.Unmarshal([]byte(message), &env); err != nil {
		return
	}

	switch name {
	case "vk_login":
		if env.Type == "vk_login_ok" {
			s.saveMarker(true)
			s.mu.Lock()
			lw := s.loginWindow
			s.loginWindow = nil
			s.mu.Unlock()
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
		case "turn_server":
			if env.Username != "" && env.Credential != "" && len(env.URLs) > 0 {
				s.saveMarker(true)
				s.joinMu.Lock()
				link := s.joinLink
				if !s.joinActive {
					s.joinMu.Unlock()
					return
				}
				s.joinActive = false
				if s.joinTimeout != nil {
					s.joinTimeout.Stop()
					s.joinTimeout = nil
				}
				jw := s.joinWindow
				s.joinWindow = nil
				s.joinMu.Unlock()
				if jw != nil {
					jw.Close()
				}
				core.InjectAccountTurnCreds(link, env.Username, env.Credential, env.URLs)
				emitEvent("vk:auth_state", s.GetVKAuthState())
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
	allowedRoots := []string{"vk.ru", "vk.com", "vk.me", "calls.okcdn.ru"}
	for _, root := range allowedRoots {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

const vkCaptchaInterceptorJS = `(function(){
	if (window.__wdtt_captcha_hooked) return;
	window.__wdtt_captcha_hooked = true;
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
	window.fetch = async function() {
		var res = await origFetch.apply(this, arguments);
		try {
			var u = (arguments[0] && arguments[0].url) || arguments[0] || '';
			if (typeof u === 'string' && u.indexOf('captchaNotRobot.check') !== -1) {
				var clone = res.clone();
				inspectJson(await clone.json());
			}
		} catch (e) {}
		return res;
	};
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
})();`

const vkCaptchaCheckboxJS = `(function(){
	function emit(obj) {
		try { if (window.chrome && window.chrome.webview) window.chrome.webview.postMessage(JSON.stringify(obj)); } catch (e) {}
	}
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
})();`

const vkJoinInterceptorJS = `(function(){
	if (window.__wdtt_vk_auth_installed) return;
	window.__wdtt_vk_auth_installed = true;
	function tryEmit(data) {
		if (!data) return;
		var ts = data.turn_server || (data.response && data.response.turn_server);
		if (ts && ts.username && ts.credential && ts.urls) {
			try {
				if (window.chrome && window.chrome.webview) {
					window.chrome.webview.postMessage(JSON.stringify({
						type: 'turn_server',
						username: String(ts.username),
						credential: String(ts.credential),
						urls: Array.isArray(ts.urls) ? ts.urls : []
					}));
				}
			} catch (e) {}
		}
	}
	var origFetch = window.fetch;
	window.fetch = async function() {
		var res = await origFetch.apply(this, arguments);
		try {
			var txt = await res.clone().text();
			if (txt && txt.indexOf('turn_server') !== -1) tryEmit(JSON.parse(txt));
		} catch (e) {}
		return res;
	};
	var origOpen = XMLHttpRequest.prototype.open;
	var origSend = XMLHttpRequest.prototype.send;
	XMLHttpRequest.prototype.open = function(m, u) { this.__wdtt_u = u; return origOpen.apply(this, arguments); };
	XMLHttpRequest.prototype.send = function() {
		var xhr = this;
		xhr.addEventListener('load', function(){
			try {
				if (xhr.responseText && xhr.responseText.indexOf('turn_server') !== -1) {
					tryEmit(JSON.parse(xhr.responseText));
				}
			} catch (e) {}
		});
		return origSend.apply(this, arguments);
	};
})();`

const vkAutoJoinJS = `(function(){
	window.__wdtt_clicks = 0;
	var reject = ['открыть в приложении','open in app','open in the','vk звонки','скачать приложение'];
	function norm(s){ return (s || '').replace(/\s+/g,' ').trim().toLowerCase(); }
	function txt(el){ return norm(el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || ''); }
	function score(el){
		var t = txt(el);
		if (!t || t.length > 120) return -1;
		for (var i = 0; i < reject.length; i++) if (t.indexOf(reject[i]) !== -1) return -1;
		if (t === 'продолжить в браузере' || t === 'continue in browser') return 100;
		if (t === 'присоединиться' || t === 'join') return 95;
		if (t.indexOf('продолжить в браузере') !== -1) return 90;
		if (t.indexOf('присоединиться к звонку через браузер') !== -1) return 70;
		if (t.indexOf('присоединиться к звонку') !== -1) return 60;
		if (t === 'продолжить' || t === 'continue') return 40;
		return -1;
	}
	function tryClick(){
		var nodes = document.querySelectorAll('button, a, [role="button"], input[type="button"], input[type="submit"]');
		var best = null, bs = -1;
		for (var i = 0; i < nodes.length; i++){
			var s = score(nodes[i]);
			if (s > bs){ bs = s; best = nodes[i]; }
		}
		if (best && window.__wdtt_clicks < 5){
			window.__wdtt_clicks++;
			try { best.click(); } catch (e) {}
		}
	}
	tryClick();
	if (typeof MutationObserver !== 'undefined') {
		var obs = new MutationObserver(tryClick);
		var root = document.documentElement || document.body;
		if (root) obs.observe(root, {childList:true, subtree:true});
		setTimeout(function(){ try{obs.disconnect();}catch(e){} }, 25000);
	}
})();`
