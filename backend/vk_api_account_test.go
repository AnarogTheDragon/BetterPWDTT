package backend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"betterpwdtt/core"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func TestStripVKCallHashAndDeviceUUID(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://vk.com/call/join/AbCdEf1234567890?foo=1", "AbCdEf1234567890"},
		{"https://m.vk.ru/call/join/XyZ_9876543210#frag", "XyZ_9876543210"},
		{"  MyBareHash123456  ", "MyBareHash123456"},
		{"https://vk.ru/call/join/HashWithSlash/", "HashWithSlash"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := stripVKCallHash(tc.in); got != tc.want {
			t.Fatalf("stripVKCallHash(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	u1 := vkAccountDeviceUUID("win-dev-1", "HashA")
	u2 := vkAccountDeviceUUID("win-dev-1", "HashA")
	u3 := vkAccountDeviceUUID("win-dev-1", "HashB")
	if u1 != u2 {
		t.Fatalf("expected deterministic UUID, got %q vs %q", u1, u2)
	}
	if u1 == u3 {
		t.Fatalf("expected different UUIDs for different hashes, got identical %q", u1)
	}
	if len(u1) != 36 || u1[14] != '3' {
		t.Fatalf("expected RFC4122 v3 UUID format, got %q", u1)
	}
}

func TestResolveOKCallsEndpointWhitelist(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://calls.okcdn.ru/", "https://calls.okcdn.ru/fb.do"},
		{"https://api.calls.okcdn.ru", "https://api.calls.okcdn.ru/fb.do"},
		{"https://api.ok.ru/", "https://api.ok.ru/fb.do"},
		{"https://evil-okcdn.ru.attacker.example/", "https://calls.okcdn.ru/fb.do"},
		{"http://calls.okcdn.ru/", "https://calls.okcdn.ru/fb.do"},
		{"", "https://calls.okcdn.ru/fb.do"},
	}
	for _, tc := range cases {
		if got := resolveOKCallsEndpoint(tc.in); got != tc.want {
			t.Fatalf("resolveOKCallsEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestScrubVKSecrets(t *testing.T) {
	raw := "error_msg: bad token vk1.a.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef in session_data"
	got := scrubVKSecrets(raw)
	if strings.Contains(got, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
		t.Fatalf("expected long token to be scrubbed, got %q", got)
	}
	if !strings.Contains(got, "<redacted>") {
		t.Fatalf("expected <redacted> placeholder, got %q", got)
	}
}

func TestVKAccountAPIClient3StepJoinAndLivenessAndGenerate(t *testing.T) {
	var callStartAttempts atomic.Int32
	var sawAuthToken string
	var sawSessionKey string

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		method := r.FormValue("method")
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "auth.anonymLogin":
			var sd map[string]any
			if err := json.Unmarshal([]byte(r.FormValue("session_data")), &sd); err != nil {
				t.Errorf("invalid session_data JSON: %v", err)
			}
			sawAuthToken, _ = sd["auth_token"].(string)
			if r.FormValue("application_key") != vkOKAppKey {
				t.Errorf("unexpected application_key: %q", r.FormValue("application_key"))
			}
			_, _ = w.Write([]byte(`{"session_key":"ok_sess_key_999"}`))
		case "vchat.joinConversationByLink":
			sawSessionKey = r.FormValue("session_key")
			link := r.FormValue("joinLink")
			if link == "DeadCallHash12345" {
				_, _ = w.Write([]byte(`{"error_code":951,"error_msg":"Call not found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"turn_server":{"username":"turn_u","credential":"turn_p","urls":["turn:91.231.135.89:19302?transport=tcp"]}}`))
		default:
			http.Error(w, "unknown OK method", http.StatusBadRequest)
		}
	}))
	defer okSrv.Close()

	vkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/method/users.get":
			if r.URL.Query().Get("access_token") == "expired_tok" {
				_, _ = w.Write([]byte(`{"error":{"error_code":5,"error_msg":"User authorization failed"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"response":[{"id":424242,"first_name":"Anastasia","last_name":"Rybakova"}]}`))
		case "/method/messages.getCallToken":
			_ = r.ParseForm()
			if r.FormValue("access_token") == "expired_tok" {
				_, _ = w.Write([]byte(`{"error":{"error_code":5,"error_msg":"User authorization failed"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"response":{"token":"call_tok_abc","api_base_url":"https://calls.okcdn.ru/"}}`))
		case "/method/messages.getCallPreview":
			link := r.URL.Query().Get("link")
			if strings.Contains(link, "EndedLink123456") {
				_, _ = w.Write([]byte(`{"error":{"error_code":954,"error_msg":"Call already finished"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"response":{"call_id":"123"}}`))
		case "/method/calls.start":
			n := callStartAttempts.Add(1)
			if n == 1 {
				_, _ = w.Write([]byte(`{"error":{"error_code":10,"error_msg":"Internal server error"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"response":{"join_link":"https://vk.com/call/join/FreshGeneratedHash987654"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer vkSrv.Close()

	client := &vkAccountAPIClient{
		httpClient:         vkSrv.Client(),
		vkAPIBase:          vkSrv.URL,
		okEndpointOverride: okSrv.URL + "/fb.do",
		callStartBackoffs:  []time.Duration{5 * time.Millisecond, 5 * time.Millisecond},
	}

	ctx := context.Background()

	// 1. users.get success and expired token detection
	info, err := client.FetchAccountInfo(ctx, "valid_tok")
	if err != nil {
		t.Fatalf("FetchAccountInfo: %v", err)
	}
	if info.ID != 424242 || info.Name != "Anastasia Rybakova" {
		t.Fatalf("unexpected account info: %+v", info)
	}
	if _, err := client.FetchAccountInfo(ctx, "expired_tok"); !errors.Is(err, errVKTokenExpired) {
		t.Fatalf("expected errVKTokenExpired, got %v", err)
	}

	// 2. 3-step API JoinCall success
	creds, err := client.JoinCall(ctx, "valid_tok", "https://vk.com/call/join/LiveCallHash12345", "win-dev-42")
	if err != nil {
		t.Fatalf("JoinCall: %v", err)
	}
	if sawAuthToken != "call_tok_abc" || sawSessionKey != "ok_sess_key_999" {
		t.Fatalf("3-step handshake mismatch: authToken=%q sessionKey=%q", sawAuthToken, sawSessionKey)
	}
	if creds.Username != "turn_u" || creds.Password != "turn_p" || len(creds.URLs) != 1 {
		t.Fatalf("unexpected TURN creds: %+v", creds)
	}

	// 3. 3-step JoinCall detects expired token & ended call
	if _, err := client.JoinCall(ctx, "expired_tok", "LiveCallHash12345", "win-dev-42"); !errors.Is(err, errVKTokenExpired) {
		t.Fatalf("expected errVKTokenExpired on JoinCall, got %v", err)
	}
	_, deadErr := client.JoinCall(ctx, "valid_tok", "DeadCallHash12345", "win-dev-42")
	var ended *vkCallEndedError
	if !errors.As(deadErr, &ended) || ended.Code != 951 {
		t.Fatalf("expected vkCallEndedError(951), got %v", deadErr)
	}

	// 4. CheckCallLiveness alive vs ended
	if r := client.CheckCallLiveness(ctx, "valid_tok", "LiveCallHash12345"); r.Kind != vkCallLivenessAlive {
		t.Fatalf("expected alive, got %+v", r)
	}
	if r := client.CheckCallLiveness(ctx, "valid_tok", "EndedLink123456"); r.Kind != vkCallLivenessEnded || r.Code != 954 {
		t.Fatalf("expected ended(954), got %+v", r)
	}

	// 5. GenerateCallHash retries error_code=10 and strips prefix
	gen, err := client.GenerateCallHash(ctx, "valid_tok")
	if err != nil {
		t.Fatalf("GenerateCallHash: %v", err)
	}
	if gen != "FreshGeneratedHash987654" {
		t.Fatalf("expected stripped hash, got %q", gen)
	}
	if callStartAttempts.Load() != 2 {
		t.Fatalf("expected 2 calls.start attempts (retry after error 10), got %d", callStartAttempts.Load())
	}
}

func TestVKAccountSessionDPAPIRoundtripAndLogoutCleanup(t *testing.T) {
	setupTempAppData(t)

	// Seed a fake WebView2 Cookies file to confirm ClearVKSessionData writes the deferred flag
	// and a fresh AuthService instance cleans it before WebView2 launches.
	netDir := filepath.Join(ConfigDir(), "webview2", "EBWebView", "Default", "Network")
	if err := os.MkdirAll(netDir, 0o700); err != nil {
		t.Fatalf("mkdir network dir: %v", err)
	}

	settings := NewSettingsService()
	auth := NewAuthService(settings)
	secretTok := "vk1.a.SuperSecretAccessTokenForDPAPITest987654321"
	exp := time.Now().Add(45 * time.Minute).Unix()
	auth.saveSession(true, secretTok, exp, 987654, "Anastasia Rybakova")

	raw, err := os.ReadFile(vkAccountSessionPath())
	if err != nil {
		t.Fatalf("read vk_account_session.json: %v", err)
	}
	if strings.Contains(string(raw), secretTok) {
		t.Fatalf("plaintext VK access token must never be written to disk")
	}
	if !isVKAccountLoggedInOnDisk() {
		t.Fatal("expected isVKAccountLoggedInOnDisk() == true")
	}

	// Reload in a brand new AuthService and confirm DPAPI decryption restores token & identity.
	reloaded := NewAuthService(settings)
	st := reloaded.GetVKAuthState()
	if !st.LoggedIn || st.AccountID != 987654 || st.AccountName != "Anastasia Rybakova" {
		t.Fatalf("unexpected reloaded VKAuthState: %+v", st)
	}
	gotTok, ok := reloaded.cachedFreshToken()
	if !ok || gotTok != secretTok {
		t.Fatalf("expected decrypted token %q, got %q (ok=%v)", secretTok, gotTok, ok)
	}

	// Clear session, recreate Cookies file (simulating locked file during runtime), then restart AuthService.
	if err := reloaded.ClearVKSessionData(); err != nil {
		t.Fatalf("ClearVKSessionData: %v", err)
	}
	if isVKAccountLoggedInOnDisk() {
		t.Fatal("expected isVKAccountLoggedInOnDisk() == false after clear")
	}
	cookieFile := filepath.Join(netDir, "Cookies")
	if err := os.WriteFile(cookieFile, []byte("sqlite-cookies"), 0o600); err != nil {
		t.Fatalf("seed Cookies: %v", err)
	}
	_ = NewAuthService(settings)
	if _, err := os.Stat(cookieFile); !os.IsNotExist(err) {
		t.Fatalf("expected startup deferred cleanup to remove %s, err=%v", cookieFile, err)
	}
	if _, err := os.Stat(vkClearCookiesFlagPath()); !os.IsNotExist(err) {
		t.Fatalf("expected deferred cleanup flag to be removed")
	}
}

func TestHandleAccountAuthRequiredUsesFastAPIAndRefreshesExpiredToken(t *testing.T) {
	setupTempAppData(t)

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.FormValue("method") {
		case "auth.anonymLogin":
			_, _ = w.Write([]byte(`{"session_key":"sess_fast_1"}`))
		case "vchat.joinConversationByLink":
			_, _ = w.Write([]byte(`{"turn_server":{"username":"fast_u","credential":"fast_p","urls":["turn:90.156.234.242:19302?transport=tcp"]}}`))
		}
	}))
	defer okSrv.Close()

	vkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/method/messages.getCallToken":
			_ = r.ParseForm()
			if r.FormValue("access_token") == "stale_tok" {
				_, _ = w.Write([]byte(`{"error":{"error_code":5,"error_msg":"User authorization failed"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"response":{"token":"fresh_call_tok","api_base_url":"https://calls.okcdn.ru/"}}`))
		case "/method/users.get":
			_, _ = w.Write([]byte(`{"response":[{"id":777,"first_name":"Test","last_name":"User"}]}`))
		}
	}))
	defer vkSrv.Close()

	settings := NewSettingsService()
	auth := NewAuthService(settings)
	auth.api = &vkAccountAPIClient{
		httpClient:         vkSrv.Client(),
		vkAPIBase:          vkSrv.URL,
		okEndpointOverride: okSrv.URL + "/fb.do",
	}
	var refreshed atomic.Int32
	auth.silentTokenRefresher = func(_ context.Context) (string, int64, int64, error) {
		refreshed.Add(1)
		return "fresh_tok", 777, time.Now().Add(1 * time.Hour).Unix(), nil
	}
	auth.saveSession(true, "stale_tok", time.Now().Add(1*time.Hour).Unix(), 777, "Test User")

	core.InvalidateAllAccountTurnCreds()
	select {
	case <-core.TurnCredsResultChan:
	default:
	}

	auth.HandleAccountAuthRequired("LiveHashFastJoin123")

	select {
	case payload := <-core.TurnCredsResultChan:
		if payload.Err != "" {
			t.Fatalf("unexpected TURN creds error: %s", payload.Err)
		}
		if payload.User != "fast_u" || payload.Pass != "fast_p" || len(payload.URLs) != 1 {
			t.Fatalf("unexpected injected TURN creds: %+v", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fast API account TURN creds")
	}
	if refreshed.Load() != 1 {
		t.Fatalf("expected exactly 1 silent token refresh after error_code=5, got %d", refreshed.Load())
	}
}

func TestConnectTimeoutPausesWhileVKAuthChallengeActive(t *testing.T) {
	setupTempAppData(t)

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	auth := NewAuthService(settings)
	tun := NewTunnelService(settings, profiles, auth)

	auth.joinMu.Lock()
	auth.joinActive = true
	auth.joinLink = "SomeHash123456"
	auth.joinMu.Unlock()

	tun.mu.Lock()
	tun.connectAttemptID = 99
	tun.status.State = "connecting"
	tun.status.ProfileName = "Test Server"
	tun.status.Mode = "vpn"
	tun.mu.Unlock()

	tun.handleConnectTimeout(99, 60*time.Millisecond)

	if st := tun.GetStatus(); st.State != "connecting" {
		t.Fatalf("expected connect timeout to pause while VK challenge active, got state=%q err=%q", st.State, st.Error)
	}

	// Stop the rescheduled timer cleanly before test ends.
	tun.mu.Lock()
	if tun.connectTimer != nil {
		tun.connectTimer.Stop()
		tun.connectTimer = nil
	}
	tun.mu.Unlock()
	auth.joinMu.Lock()
	auth.joinActive = false
	auth.joinMu.Unlock()
}

func TestHandleRawMessageVKLoginAndOriginCheck(t *testing.T) {
	setupTempAppData(t)

	if !isTrustedVKOrigin(&application.OriginInfo{TopOrigin: "https://id.vk.ru/account/#/main"}) {
		t.Fatal("expected https://id.vk.ru/account/#/main to be trusted")
	}
	if !isTrustedVKOrigin(&application.OriginInfo{TopOrigin: "https://oauth.vk.com/blank.html"}) {
		t.Fatal("expected https://oauth.vk.com/blank.html to be trusted")
	}
	if isTrustedVKOrigin(&application.OriginInfo{TopOrigin: "about:blank"}) {
		t.Fatal("expected about:blank to be rejected")
	}
}

func TestAuthServiceAutoCheckSessionOnStartup(t *testing.T) {
	setupTempAppData(t)

	vkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/method/users.get" {
			_, _ = w.Write([]byte(`{"response":[{"id":12345,"first_name":"Auto","last_name":"Verified"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer vkSrv.Close()

	settings := NewSettingsService()
	st := settings.GetSettings()
	st.VkAuthMode = "account"
	if _, err := settings.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	auth := NewAuthService(settings)
	auth.api = &vkAccountAPIClient{
		httpClient: vkSrv.Client(),
		vkAPIBase:  vkSrv.URL,
	}
	auth.startupDelay = 15 * time.Millisecond
	auth.silentTokenRefresher = func(_ context.Context) (string, int64, int64, error) {
		return "startup_refreshed_tok", 12345, time.Now().Add(1 * time.Hour).Unix(), nil
	}

	if err := auth.ServiceStartup(context.Background(), application.ServiceOptions{}); err != nil {
		t.Fatalf("ServiceStartup: %v", err)
	}
	defer func() { _ = auth.ServiceShutdown() }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur := auth.GetVKAuthState()
		if cur.LoggedIn && cur.AccountName == "Auto Verified" && cur.AccountID == 12345 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cur := auth.GetVKAuthState()
	if !cur.LoggedIn || cur.AccountName != "Auto Verified" || cur.AccountID != 12345 {
		t.Fatalf("expected startup auto-check to populate verified account, got %+v", cur)
	}

	// Now verify explicit errVKTokenExpired clears a stale logged-in badge on startup,
	// whereas a transient network error preserves it.
	auth.invalidateCachedToken()
	auth.silentTokenRefresher = func(_ context.Context) (string, int64, int64, error) {
		return "", 0, 0, errors.New("temporary network timeout")
	}
	auth.autoCheckSessionOnStartup(context.Background(), time.Millisecond)
	if !auth.GetVKAuthState().LoggedIn {
		t.Fatal("transient network error on startup must preserve loggedIn state")
	}

	auth.silentTokenRefresher = func(_ context.Context) (string, int64, int64, error) {
		return "", 0, 0, errVKTokenExpired
	}
	auth.autoCheckSessionOnStartup(context.Background(), time.Millisecond)
	if auth.GetVKAuthState().LoggedIn {
		t.Fatal("explicit errVKTokenExpired on startup should clear stale loggedIn state")
	}
}

func TestPingResultFromDiagVerdict(t *testing.T) {
	okRes, err := pingResultFromDiagVerdict("p1", "Finland", core.DiagEvent{
		Ev:    "verdict",
		Code:  "path_ok",
		Sev:   "ok",
		Title: "Path to server is healthy",
		Facts: map[string]string{"rtt_ms": "158"},
	})
	if err != nil || okRes.LatencyMs != 158 || okRes.Error != "" {
		t.Fatalf("expected 158ms ok result, got res=%+v err=%v", okRes, err)
	}

	portRes, err := pingResultFromDiagVerdict("p2", "Netherlands", core.DiagEvent{
		Ev:    "verdict",
		Code:  "port_closed",
		Sev:   "error",
		Title: "Port 56000 is not responding",
		Facts: map[string]string{"alive_port": "raw=56003"},
	})
	if err == nil || portRes.LatencyMs != -1 || !strings.Contains(portRes.Error, "raw=56003") {
		t.Fatalf("expected port_closed error with alive_port detail, got res=%+v err=%v", portRes, err)
	}

	deadRes, err := pingResultFromDiagVerdict("p3", "Dead", core.DiagEvent{
		Ev:    "verdict",
		Code:  "server_unreachable",
		Sev:   "error",
		Title: "Server is not responding",
	})
	if err == nil || deadRes.LatencyMs != -1 || deadRes.Error != "Server is not responding" {
		t.Fatalf("expected unreachable error, got res=%+v err=%v", deadRes, err)
	}
}
