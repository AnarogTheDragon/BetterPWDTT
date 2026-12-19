package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/google/uuid"
)

// CaptchaResultChan receives solved captcha tokens from an external WebView solver.
var CaptchaResultChan = make(chan string, 1)

var captchaModeValue atomic.Value

func init() {
	captchaModeValue.Store("auto")
}

func normalizeCaptchaMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "rjs", "wv":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
}

func setCaptchaMode(mode string) string {
	normalized := normalizeCaptchaMode(mode)
	captchaModeValue.Store(normalized)
	return normalized
}

func getCaptchaMode() string {
	mode, _ := captchaModeValue.Load().(string)
	if mode == "" {
		return "auto"
	}
	return mode
}

func drainCaptchaResult() {
	select {
	case <-CaptchaResultChan:
	default:
	}
}

// SubmitCaptchaResult delivers a solved captcha token (or "error:...") to waiting solvers.
func SubmitCaptchaResult(token string) {
	drainCaptchaResult()
	CaptchaResultChan <- token
}

// ─── VK Credential Sets (2 stable app_id with rotating fallback) ───

type VKCredentials struct {
	ClientID     string
	ClientSecret string
}

var vkCredentialsList = []VKCredentials{
	{ClientID: "6287487", ClientSecret: "MuAxFaKDYDOICzGnEOhp"},
	{ClientID: "8202606", ClientSecret: "lMRsTiMCyPnp5vfoldmn"},
}

// CallUnavailableError is a non-retryable VK error about the call/link itself:
// the call was ended/deleted or the join link is invalid. Retrying another
// client_id or solving captcha cannot fix this.
type CallUnavailableError struct {
	Code    int
	Message string
}

func (e *CallUnavailableError) Error() string {
	if e == nil {
		return "VK call is unavailable"
	}
	if e.Message != "" {
		return fmt.Sprintf("VK returns error: %s (error_code=%d)", e.Message, e.Code)
	}
	return fmt.Sprintf("VK call is unavailable (error_code=%d)", e.Code)
}

func asCallUnavailableError(err error) (*CallUnavailableError, bool) {
	var callErr *CallUnavailableError
	if errors.As(err, &callErr) {
		return callErr, true
	}
	return nil, false
}

func fatalCallError(resp map[string]interface{}) *CallUnavailableError {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return nil
	}

	code := vkErrorCode(errObj["error_code"])
	switch {
	case code == 951, code == 954:
		// VKCalls messages.*: call not found / invalid join link.
	case code >= 9000 && code <= 9999:
		// Legacy calls.getAnonymousToken call-domain errors.
	default:
		return nil
	}

	msg, _ := errObj["error_msg"].(string)
	return &CallUnavailableError{Code: code, Message: msg}
}

func vkErrorCode(raw interface{}) int {
	switch v := raw.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}

const vkCredentialAttemptLimit = 4

// ─── Credential Caching ───

type TurnCredentials struct {
	Username    string
	Password    string
	ServerAddrs []string
	ExpiresAt   time.Time
	Link        string
}

type StreamCredentialsCache struct {
	creds         TurnCredentials
	mutex         sync.RWMutex
	errorCount    atomic.Int32
	lastErrorTime atomic.Int64
}

const (
	credentialLifetime = 10 * time.Minute
	cacheSafetyMargin  = 60 * time.Second
	maxCacheErrors     = 3
	errorWindow        = 10 * time.Second
)

var streamsPerCache = 10

func getCacheID(streamID int) int {
	return streamID / streamsPerCache
}

var credentialsStore = struct {
	mu     sync.RWMutex
	caches map[int]*StreamCredentialsCache
}{
	caches: make(map[int]*StreamCredentialsCache),
}

func getStreamCache(streamID int) *StreamCredentialsCache {
	cacheID := getCacheID(streamID)

	credentialsStore.mu.RLock()
	cache, exists := credentialsStore.caches[cacheID]
	credentialsStore.mu.RUnlock()

	if exists {
		return cache
	}

	credentialsStore.mu.Lock()
	defer credentialsStore.mu.Unlock()

	if cache, exists = credentialsStore.caches[cacheID]; exists {
		return cache
	}

	cache = &StreamCredentialsCache{}
	credentialsStore.caches[cacheID] = cache
	return cache
}

func (c *StreamCredentialsCache) invalidate(streamID int) {
	c.mutex.Lock()
	c.creds = TurnCredentials{}
	c.mutex.Unlock()

	if getVkAuthMode() == vkAuthModeTeams {
		dropTeamsStored(getCacheID(streamID))
	}

	c.errorCount.Store(0)
	c.lastErrorTime.Store(0)

	log.Printf(tr(
		"[STREAM %d] [VK Auth] Creds cache cleared",
		"[STREAM %d] [VK Auth] Кэш кредов сброшен",
	), streamID)
}

func cloneStringSlice(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func isAuthError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	return strings.Contains(errStr, "401") ||
		strings.Contains(errStr, "Unauthorized") ||
		strings.Contains(errStr, "authentication") ||
		strings.Contains(errStr, "invalid credential") ||
		strings.Contains(errStr, "stale nonce")
}

func handleAuthError(streamID int) bool {
	cache := getStreamCache(streamID)
	cacheID := getCacheID(streamID)

	now := time.Now().Unix()

	if now-cache.lastErrorTime.Load() > int64(errorWindow.Seconds()) {
		cache.errorCount.Store(0)
	}

	count := cache.errorCount.Add(1)
	cache.lastErrorTime.Store(now)

	log.Printf(tr(
		"[STREAM %d] [VK Auth] TURN auth error (cache %d, %d/%d)",
		"[STREAM %d] [VK Auth] Ошибка авторизации TURN (кэш %d, %d/%d)",
	), streamID, cacheID, count, maxCacheErrors)

	if count >= maxCacheErrors {
		log.Printf(tr(
			"[VK Auth] Consecutive auth errors: %d, clearing cache %d",
			"[VK Auth] Ошибок авторизации подряд: %d, сбрасываю кэш %d",
		), count, cacheID)
		cache.invalidate(streamID)
		return true
	}
	return false
}

// ─── Captcha lockout ───

var globalCaptchaLockout atomic.Int64

const (
	captchaAutoWebViewTimeout     = 10 * time.Second
	captchaManualWebViewTimeout   = 60 * time.Second
	captchaSelectedWebViewTimeout = 120 * time.Second
)

// ─── Random delay ───

func vkDelayRandom(minMs, maxMs int) {
	ms := minMs + rand.Intn(maxMs-minMs+1)
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

// ─── Cached credential fetcher ───

func getVkCredsCached(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	source := fetchCachedVKCredentials
	if getVkAuthMode() == vkAuthModeTeams {
		source = fetchTeamsCredentials
	}
	return getStreamCache(streamID).getOrRefresh(ctx, link, streamID, source)
}

type credentialSource func(context.Context, string, int) (TurnCredentials, error)

func (cache *StreamCredentialsCache) getOrRefresh(ctx context.Context, link string, streamID int, fetch credentialSource) (string, string, []string, error) {
	cacheID := getCacheID(streamID)
	cache.mutex.RLock()
	if cache.creds.Link == link && time.Now().Before(cache.creds.ExpiresAt) && len(cache.creds.ServerAddrs) > 0 {
		expires := time.Until(cache.creds.ExpiresAt)
		u, p := cache.creds.Username, cache.creds.Password
		addr := cache.creds.ServerAddrs[streamID%len(cache.creds.ServerAddrs)]
		addrs := cloneStringSlice(cache.creds.ServerAddrs)
		cache.mutex.RUnlock()
		log.Printf(tr(
			"[STREAM %d] [VK Auth] Creds from cache %d: TURN %s (total %d), valid for %v",
			"[STREAM %d] [VK Auth] Креды из кэша %d: TURN %s (всего %d), живут ещё %v",
		), streamID, cacheID, addr, len(addrs), expires.Truncate(time.Second))
		return u, p, addrs, nil
	}
	cache.mutex.RUnlock()

	cache.mutex.Lock()
	defer cache.mutex.Unlock()

	// Double-check inside lock
	if cache.creds.Link == link && time.Now().Before(cache.creds.ExpiresAt) && len(cache.creds.ServerAddrs) > 0 {
		return cache.creds.Username, cache.creds.Password, cloneStringSlice(cache.creds.ServerAddrs), nil
	}

	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	fresh, err := fetch(ctx, link, streamID)
	if err != nil {
		return "", "", nil, err
	}
	if !time.Now().Before(fresh.ExpiresAt) || len(fresh.ServerAddrs) == 0 || fresh.Username == "" || fresh.Password == "" {
		return "", "", nil, fmt.Errorf("TURN source returned expired or incomplete credentials")
	}
	fresh.Link = link
	cache.creds = fresh
	return fresh.Username, fresh.Password, cloneStringSlice(fresh.ServerAddrs), nil
}

func fetchCachedVKCredentials(ctx context.Context, link string, streamID int) (TurnCredentials, error) {
	user, pass, addrs, err := fetchVkCredsSerialized(ctx, link, streamID)
	if err != nil {
		if getVkAuthMode() != "account" && isVkAnonDisabledError(err) {
			announceVkAnonDisabled()
		}
		return TurnCredentials{}, err
	}

	return TurnCredentials{
		Username:    user,
		Password:    pass,
		ServerAddrs: addrs,
		ExpiresAt:   time.Now().Add(credentialLifetime - cacheSafetyMargin),
	}, nil
}

// ─── Serialized (throttled) fetcher ───

var (
	vkRequestMu           sync.Mutex
	globalLastVkFetchTime time.Time
)

func fetchVkCredsSerialized(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	vkRequestMu.Lock()
	defer vkRequestMu.Unlock()

	// Запросы кредов к VK идут строго по одному (мьютекс выше) с короткой
	// паузой между ними. Раньше пауза была 3-6 с, и каждая следующая группа
	// из 9 потоков ждала её целиком — на 18-36 потоках это главная задержка
	// набора. csqtt держит 0,1 с при тех же VK-лимитах; берём с запасом.
	minInterval := 600*time.Millisecond + time.Duration(rand.Intn(400))*time.Millisecond
	elapsed := time.Since(globalLastVkFetchTime)

	if !globalLastVkFetchTime.IsZero() && elapsed < minInterval {
		wait := minInterval - elapsed
		log.Printf(tr(
			"[STREAM %d] [VK Auth] Pausing %v to avoid VK rate limit",
			"[STREAM %d] [VK Auth] Пауза %v, чтобы VK не включил rate limit",
		), streamID, wait.Truncate(time.Millisecond))
		select {
		case <-ctx.Done():
			return "", "", nil, ctx.Err()
		case <-time.After(wait):
		}
	}

	defer func() {
		globalLastVkFetchTime = time.Now()
	}()

	return fetchVkCreds(ctx, link, streamID)
}

// ─── Main credential fetcher (rotates through stable credential sets) ───

func fetchVkCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if getVkAuthMode() == "account" {
		return fetchAccountVkCreds(ctx, link, streamID)
	}

	if time.Now().Unix() < globalCaptchaLockout.Load() {
		return "", "", nil, fmt.Errorf("CAPTCHA_WAIT_REQUIRED: global lockout active")
	}

	if getVkAnonPath() == "vkcalls" {
		if user, pass, addrs, err := getVKCredsViaVKCallsPath(ctx, link, streamID); err == nil {
			log.Printf(tr(
				"[STREAM %d] [VK Auth] Signed in via VK Calls",
				"[STREAM %d] [VK Auth] Вход через VK Calls выполнен",
			), streamID)
			return user, pass, addrs, nil
		} else {
			if callErr, ok := asCallUnavailableError(err); ok {
				log.Printf(tr(
					"[STREAM %d] [VK Auth] VK Calls: call unavailable, retry useless: %v",
					"[STREAM %d] [VK Auth] VK Calls: ошибка звонка, повтор бесполезен: %v",
				), streamID, callErr)
				return "", "", nil, callErr
			}
			if isVkAnonDisabledError(err) {
				// Legacy ответит тем же 9005 — не тратим лишний запрос.
				log.Printf(tr(
					"[STREAM %d] [VK Auth] VK Calls: anonymous login disabled (%s)",
					"[STREAM %d] [VK Auth] VK Calls: анонимный вход отключён (%s)",
				), streamID, describeVKCallsFailure(err))
				return "", "", nil, err
			}
			log.Printf(tr(
				"[STREAM %d] [VK Auth] VK Calls failed (%s), trying legacy path",
				"[STREAM %d] [VK Auth] VK Calls не сработал (%s), пробую старый способ",
			), streamID, describeVKCallsFailure(err))
		}
	} else {
		log.Printf(tr(
			"[STREAM %d] [VK Auth] Legacy path selected in settings, skipping VK Calls",
			"[STREAM %d] [VK Auth] В настройках выбран старый способ, VK Calls пропускаю",
		), streamID)
	}

	var lastErr error
	jar := tlsclient.NewCookieJar()

	for attempt := 0; attempt < vkCredentialAttemptLimit; attempt++ {
		creds := vkCredentialsList[attempt%len(vkCredentialsList)]
		log.Printf(tr(
			"[STREAM %d] [VK Auth] Signing in with client_id=%s (attempt %d/%d)",
			"[STREAM %d] [VK Auth] Вход с client_id=%s (попытка %d/%d)",
		), streamID, creds.ClientID, attempt+1, vkCredentialAttemptLimit)

		user, pass, addrs, err := getTokenChain(ctx, link, streamID, creds, jar)

		if err == nil {
			log.Printf(tr(
				"[STREAM %d] [VK Auth] Signed in with client_id=%s",
				"[STREAM %d] [VK Auth] Вход с client_id=%s прошёл",
			), streamID, creds.ClientID)
			return user, pass, addrs, nil
		}

		lastErr = err
		log.Printf(tr(
			"[STREAM %d] [VK Auth] Sign-in failed with client_id=%s: %v",
			"[STREAM %d] [VK Auth] Ошибка входа с client_id=%s: %v",
		), streamID, creds.ClientID, err)

		if callErr, ok := asCallUnavailableError(err); ok {
			return "", "", nil, callErr
		}

		if strings.Contains(err.Error(), "CAPTCHA_WAIT_REQUIRED") || strings.Contains(err.Error(), "FATAL_CAPTCHA") {
			return "", "", nil, err
		}

		if strings.Contains(err.Error(), "error_code:29") || strings.Contains(err.Error(), "error_code: 29") || strings.Contains(err.Error(), "Rate limit") {
			log.Printf(tr(
				"[STREAM %d] [VK Auth] VK rate limit hit, trying another client_id",
				"[STREAM %d] [VK Auth] VK включил rate limit, пробую другой client_id",
			), streamID)
		}

		if attempt%len(vkCredentialsList) == len(vkCredentialsList)-1 && attempt+1 < vkCredentialAttemptLimit {
			wait := time.Duration(900+rand.Intn(900)) * time.Millisecond
			log.Printf(tr(
				"[STREAM %d] [VK Auth] Both client_id attempts failed, retrying in %v",
				"[STREAM %d] [VK Auth] Оба client_id не подошли, повтор через %v",
			), streamID, wait)
			select {
			case <-ctx.Done():
				return "", "", nil, ctx.Err()
			case <-time.After(wait):
			}
		}
	}

	return "", "", nil, fmt.Errorf("all VK credentials failed: %w", lastErr)
}

// ─── Token chain: anon_token → getCallPreview → getAnonymousToken → OK session → joinConversation → TURN creds ───

func getTokenChain(ctx context.Context, link string, streamID int, creds VKCredentials, jar tlsclient.CookieJar) (string, string, []string, error) {
	profile := getRandomProfile()
	if saved, err := LoadProfileFromDisk(); err == nil && saved != nil && strings.TrimSpace(saved.UserAgent) != "" {
		profile = saved.Profile
		log.Printf(tr(
			"[STREAM %d] [VK Auth] Loaded device profile from vk_profile.json",
			"[STREAM %d] [VK Auth] Профиль устройства из vk_profile.json",
		), streamID)
	}

	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(jar),
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to initialize tls_client: %w", err)
	}

	name := generateName()
	escapedName := neturl.QueryEscape(name)

	log.Printf(tr(
		"[STREAM %d] [VK Auth] Name: %s, UA: %s",
		"[STREAM %d] [VK Auth] Имя: %s, UA: %s",
	), streamID, name, profile.UserAgent)

	doRequest := func(data string, url string) (resp map[string]interface{}, err error) {
		parsedURL, err := neturl.Parse(url)
		if err != nil {
			return nil, fmt.Errorf("parse request URL: %w", err)
		}
		domain := parsedURL.Hostname()

		req, err := fhttp.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer([]byte(data)))
		if err != nil {
			return nil, err
		}

		req.Host = domain
		applyBrowserProfileFhttp(req, profile)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Origin", "https://vk.ru")
		req.Header.Set("Referer", "https://vk.ru/")
		req.Header.Set("Sec-Fetch-Site", "same-site")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Priority", "u=1, i")

		httpResp, err := client.Do(req)
		if err != nil {
			VerboseErrorf("[HTTP/VK] POST %s transport error: %v", safeURLForLog(url), err)
			return nil, err
		}
		defer func() {
			if closeErr := httpResp.Body.Close(); closeErr != nil {
				log.Printf(tr(
					"[VK Auth] Response close error: %v",
					"[VK Auth] Ошибка закрытия ответа: %v",
				), closeErr)
			}
		}()

		body, err := io.ReadAll(httpResp.Body)
		if err != nil {
			VerboseErrorf("[HTTP/VK] POST %s HTTP %d read error: %v", safeURLForLog(url), httpResp.StatusCode, err)
			return nil, err
		}

		err = json.Unmarshal(body, &resp)
		if err != nil {
			VerboseErrorf("[HTTP/VK] POST %s HTTP %d invalid JSON (%d bytes): %v", safeURLForLog(url), httpResp.StatusCode, len(body), err)
			return nil, err
		}
		if httpResp.StatusCode >= 400 || resp["error"] != nil {
			VerboseErrorf("[HTTP/VK] POST %s -> HTTP %d (%d bytes) err=%v", safeURLForLog(url), httpResp.StatusCode, len(body), resp["error"])
		} else {
			DebugLogf("[HTTP/VK] POST %s -> HTTP %d (%d bytes)", safeURLForLog(url), httpResp.StatusCode, len(body))
		}
		return resp, nil
	}

	// Step 1: get_anonym_token
	data := fmt.Sprintf("client_id=%s&token_type=messages&client_secret=%s&version=1&app_id=%s", creds.ClientID, creds.ClientSecret, creds.ClientID)
	resp, err := doRequest(data, "https://login.vk.ru/?act=get_anonym_token")
	if err != nil {
		return "", "", nil, err
	}
	dataMap, ok := resp["data"].(map[string]interface{})
	if !ok {
		return "", "", nil, fmt.Errorf("unexpected anon token response: %v", resp)
	}
	token1, ok := dataMap["access_token"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing access_token in response: %v", resp)
	}

	vkDelayRandom(100, 150)

	// Step 2: getCallPreview (mimics real VK client behavior)
	data = fmt.Sprintf("vk_join_link=https://vk.com/call/join/%s&fields=photo_200&access_token=%s", link, token1)
	resp, err = doRequest(data, "https://api.vk.ru/method/calls.getCallPreview?v=5.275&client_id="+creds.ClientID)
	if err != nil {
		log.Printf(tr(
			"[STREAM %d] [VK Auth] getCallPreview did not reply: %v",
			"[STREAM %d] [VK Auth] getCallPreview не ответил: %v",
		), streamID, err)
	} else if callErr := fatalCallError(resp); callErr != nil {
		log.Printf(tr(
			"[STREAM %d] [VK Auth] getCallPreview: call unavailable, retry useless: %v",
			"[STREAM %d] [VK Auth] getCallPreview: ошибка звонка, повтор бесполезен: %v",
		), streamID, callErr)
		return "", "", nil, callErr
	}

	vkDelayRandom(200, 400)

	// Step 3: getAnonymousToken (with captcha handling)
	originalData := fmt.Sprintf("vk_join_link=https://vk.com/call/join/%s&name=%s&access_token=%s", link, escapedName, token1)
	data = originalData
	urlAddr := fmt.Sprintf("https://api.vk.ru/method/calls.getAnonymousToken?v=5.275&client_id=%s", creds.ClientID)

	var token2 string
	var savedProfile *SavedProfile
	savedProfile, _ = LoadProfileFromDisk()

	for attempt := 0; ; attempt++ {
		resp, err = doRequest(data, urlAddr)
		if err != nil {
			return "", "", nil, err
		}

		if errObj, hasErr := resp["error"].(map[string]interface{}); hasErr {
			if callErr := fatalCallError(resp); callErr != nil {
				log.Printf(tr(
					"[STREAM %d] [VK Auth] getAnonymousToken: call unavailable, retry useless: %v",
					"[STREAM %d] [VK Auth] getAnonymousToken: ошибка звонка, повтор бесполезен: %v",
				), streamID, callErr)
				return "", "", nil, callErr
			}

			captchaErr := parseVkCaptchaError(errObj)
			if captchaErr != nil && captchaErr.RedirectURI != "" && captchaErr.SessionToken != "" {
				if attempt >= 3 {
					log.Printf(tr(
						"[STREAM %d] [CAPTCHA] Out of attempts",
						"[STREAM %d] [КАПЧА] Попытки кончились",
					), streamID)
					globalCaptchaLockout.Store(time.Now().Add(60 * time.Second).Unix())
					return "", "", nil, fmt.Errorf("CAPTCHA_WAIT_REQUIRED")
				}

				successToken, solveErr := solveCaptchaBySelectedMode(ctx, streamID, attempt+1, captchaErr, client, profile, savedProfile)
				if solveErr != nil {
					if errors.Is(solveErr, errCaptchaSessionExpired) {
						log.Printf(tr(
							"[STREAM %d] [CAPTCHA] Captcha session expired, requesting new one from VK",
							"[STREAM %d] [КАПЧА] Сессия капчи кончилась, запрашиваю новую у VK",
						), streamID)
						savedProfile, _ = LoadProfileFromDisk()
						data = originalData
						vkDelayRandom(800, 1500)
						continue
					}
					log.Printf(tr(
						"[STREAM %d] [CAPTCHA] Solve error: %v",
						"[STREAM %d] [КАПЧА] Ошибка решения: %v",
					), streamID, solveErr)
					globalCaptchaLockout.Store(time.Now().Add(60 * time.Second).Unix())
					return "", "", nil, fmt.Errorf("CAPTCHA_WAIT_REQUIRED")
				}

				captchaAttempt := captchaErr.CaptchaAttempt
				if captchaAttempt == "0" || captchaAttempt == "" {
					captchaAttempt = "1"
				}

				data = fmt.Sprintf("vk_join_link=https://vk.com/call/join/%s&name=%s&captcha_key=&captcha_sid=%s&is_sound_captcha=0&success_token=%s&captcha_ts=%s&captcha_attempt=%s&access_token=%s",
					link, escapedName, captchaErr.CaptchaSid, neturl.QueryEscape(successToken), captchaErr.CaptchaTs, captchaAttempt, token1)
				continue
			}
			return "", "", nil, fmt.Errorf("VK API error: %v", errObj)
		}

		respMap, okLoop := resp["response"].(map[string]interface{})
		if !okLoop {
			return "", "", nil, fmt.Errorf("unexpected getAnonymousToken response: %v", resp)
		}
		token2, okLoop = respMap["token"].(string)
		if !okLoop {
			return "", "", nil, fmt.Errorf("missing token in response: %v", resp)
		}
		break
	}

	vkDelayRandom(100, 150)

	// Step 4: OK.ru anonymLogin
	sessionData := fmt.Sprintf(`{"version":2,"device_id":"%s","client_version":1.1,"client_type":"SDK_JS"}`, uuid.New())
	data = fmt.Sprintf("session_data=%s&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA", neturl.QueryEscape(sessionData))
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", nil, err
	}
	token3, ok := resp["session_key"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing session_key in response: %v", resp)
	}

	vkDelayRandom(100, 150)

	// Step 5: joinConversationByLink → TURN creds
	data = fmt.Sprintf("joinLink=%s&isVideo=false&protocolVersion=5&capabilities=2F7F&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key=%s", link, token2, token3)
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", nil, err
	}

	tsRaw, ok := resp["turn_server"].(map[string]interface{})
	if !ok {
		return "", "", nil, fmt.Errorf("missing turn_server in response: %v", resp)
	}
	user, ok := tsRaw["username"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing username in turn_server")
	}
	pass, ok := tsRaw["credential"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing credential in turn_server")
	}
	urlsRaw, ok := tsRaw["urls"].([]interface{})
	if !ok || len(urlsRaw) == 0 {
		return "", "", nil, fmt.Errorf("missing or empty urls in turn_server")
	}

	log.Printf(tr(
		"[STREAM %d] [VK Auth] TURN addresses: %d",
		"[STREAM %d] [VK Auth] TURN-адресов: %d",
	), streamID, len(urlsRaw))
	for i, u := range urlsRaw {
		log.Printf("[STREAM %d] [VK Auth]   [%d] %v", streamID, i, u)
	}

	var addresses []string
	for _, u := range urlsRaw {
		urlStr, ok := u.(string)
		if !ok {
			continue
		}
		addresses = append(addresses, turnURLsToAddresses([]string{urlStr})...)
	}

	if len(addresses) == 0 {
		return "", "", nil, fmt.Errorf("no valid TURN addresses found")
	}

	return user, pass, addresses, nil
}

func markCaptchaSessionExpired(streamID int) error {
	if _, err := rotateCaptchaBrowserFP(); err != nil {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] Failed to refresh browser_fp: %v",
			"[STREAM %d] [КАПЧА] не удалось обновить browser_fp: %v",
		), streamID, err)
	} else {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] browser_fp refreshed",
			"[STREAM %d] [КАПЧА] browser_fp обновлён",
		), streamID)
	}
	return errCaptchaSessionExpired
}

func solveCaptchaBySelectedMode(
	ctx context.Context,
	streamID int,
	attempt int,
	captchaErr *VkCaptchaError,
	client tlsclient.HttpClient,
	profile Profile,
	savedProfile *SavedProfile,
) (string, error) {
	if fresh, err := rotateCaptchaProfile(); err == nil {
		savedProfile = fresh
	} else {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] Profile rotation error: %v",
			"[STREAM %d] [КАПЧА] Ошибка смены профиля: %v",
		), streamID, err)
	}

	switch getCaptchaMode() {
	case "wv":
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] WBV: selected in settings (attempt %d)",
			"[STREAM %d] [КАПЧА] WBV: выбран в настройках (попытка %d)",
		), streamID, attempt)
		return requestWebViewCaptcha(streamID, captchaErr, "selected", captchaSelectedWebViewTimeout)
	case "rjs":
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] RJS: Go v2 selected in settings (attempt %d)",
			"[STREAM %d] [КАПЧА] RJS: Go v2 выбран в настройках (попытка %d)",
		), streamID, attempt)
		token, solveErr := solveVkCaptchaV2Attempts(ctx, captchaErr, client, profile, savedProfile, 2)
		if solveErr == nil {
			return token, nil
		}
		if ctx.Err() != nil {
			return "", solveErr
		}
		if isCaptchaSessionDead(solveErr) {
			log.Printf(tr(
				"[STREAM %d] [CAPTCHA] RJS: captcha session expired, requesting new one from VK",
				"[STREAM %d] [КАПЧА] RJS: сессия капчи истекла, запрашиваю новую у VK",
			), streamID)
			return "", markCaptchaSessionExpired(streamID)
		}
		if isCaptchaSessionExhausted(solveErr) {
			log.Printf(tr(
				"[STREAM %d] [CAPTCHA] RJS: rate limit, switching to WBV Auto",
				"[STREAM %d] [КАПЧА] RJS: rate limit, переключаюсь на WBV Auto",
			), streamID)
			return requestWebViewCaptcha(streamID, captchaErr, "auto", captchaAutoWebViewTimeout)
		}
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] RJS: failed, switching to WBV Auto: %v",
			"[STREAM %d] [КАПЧА] RJS: ошибка, переключаюсь на WBV Auto: %v",
		), streamID, solveErr)
		return requestWebViewCaptcha(streamID, captchaErr, "auto", captchaAutoWebViewTimeout)
	}

	log.Printf(tr(
		"[STREAM %d] [CAPTCHA] AUTO: started (attempt %d)",
		"[STREAM %d] [КАПЧА] AUTO: старт (попытка %d)",
	), streamID, attempt)

	token, solveErr := solveVkCaptchaV2Attempts(ctx, captchaErr, client, profile, savedProfile, 2)
	if solveErr == nil {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] AUTO: Go v2 solved captcha",
			"[STREAM %d] [КАПЧА] AUTO: Go v2 решил капчу",
		), streamID)
		return token, nil
	}
	if ctx.Err() != nil {
		return "", solveErr
	}
	lastErr := solveErr
	if isCaptchaSessionDead(solveErr) {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] AUTO: captcha session expired, requesting new one from VK",
			"[STREAM %d] [КАПЧА] AUTO: сессия капчи истекла, запрашиваю новую у VK",
		), streamID)
		return "", markCaptchaSessionExpired(streamID)
	}
	if errors.Is(solveErr, errCaptchaV2RateLimit) || strings.Contains(strings.ToLower(solveErr.Error()), "rate limit") {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] AUTO: Go v2 rate limited, trying WBV",
			"[STREAM %d] [КАПЧА] AUTO: rate limit на Go v2, пробуем WBV",
		), streamID)
	}
	log.Printf(tr(
		"[STREAM %d] [CAPTCHA] AUTO: Go v2 failed after 2 attempts: %v",
		"[STREAM %d] [КАПЧА] AUTO: Go v2 не решил за 2 попытки: %v",
	), streamID, solveErr)

	for wbvAttempt := 1; wbvAttempt <= 2; wbvAttempt++ {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] AUTO: WBV Auto attempt %d/2 (timeout %s)",
			"[STREAM %d] [КАПЧА] AUTO: WBV Auto попытка %d/2 (timeout %s)",
		), streamID, wbvAttempt, captchaAutoWebViewTimeout)
		token, solveErr = requestWebViewCaptcha(streamID, captchaErr, "auto", captchaAutoWebViewTimeout)
		if solveErr == nil {
			log.Printf(tr(
				"[STREAM %d] [CAPTCHA] AUTO: WBV Auto solved captcha",
				"[STREAM %d] [КАПЧА] AUTO: WBV Auto решил капчу",
			), streamID)
			return token, nil
		}
		if ctx.Err() != nil {
			return "", solveErr
		}
		lastErr = solveErr
		if isWebViewCaptchaTimeout(solveErr) {
			log.Printf(tr(
				"[STREAM %d] [CAPTCHA] AUTO: WBV Auto timed out %d/2",
				"[STREAM %d] [КАПЧА] AUTO: WBV Auto таймаут %d/2",
			), streamID, wbvAttempt)
		} else {
			log.Printf(tr(
				"[STREAM %d] [CAPTCHA] AUTO: WBV Auto error %d/2: %v",
				"[STREAM %d] [КАПЧА] AUTO: WBV Auto ошибка %d/2: %v",
			), streamID, wbvAttempt, solveErr)
		}

		timer := time.NewTimer(time.Duration(250+rand.Intn(250)) * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}

	log.Printf(tr(
		"[STREAM %d] [CAPTCHA] AUTO: final Go v2 attempt after WBV",
		"[STREAM %d] [КАПЧА] AUTO: финальная Go v2 попытка после WBV",
	), streamID)
	token, solveErr = solveVkCaptchaV2Attempts(ctx, captchaErr, client, profile, savedProfile, 1)
	if solveErr == nil {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] AUTO: final Go v2 solved captcha",
			"[STREAM %d] [КАПЧА] AUTO: финальная Go v2 решила капчу",
		), streamID)
		return token, nil
	}
	if ctx.Err() != nil {
		return "", solveErr
	}
	lastErr = solveErr
	log.Printf(tr(
		"[STREAM %d] [CAPTCHA] AUTO: final Go v2 error: %v",
		"[STREAM %d] [КАПЧА] AUTO: финальная Go v2 ошибка: %v",
	), streamID, solveErr)

	log.Printf(tr(
		"[STREAM %d] [CAPTCHA] AUTO: automatic solve failed, opening manual WebView",
		"[STREAM %d] [КАПЧА] AUTO: автоматически не решилась, открыт ручной WebView",
	), streamID)
	token, solveErr = requestWebViewCaptcha(streamID, captchaErr, "manual", captchaManualWebViewTimeout)
	if solveErr == nil {
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] AUTO: manual WebView solved captcha",
			"[STREAM %d] [КАПЧА] AUTO: ручной WebView решил капчу",
		), streamID)
		return token, nil
	}
	if lastErr != nil {
		return "", fmt.Errorf("automatic captcha chain failed: %w; manual fallback failed: %v", lastErr, solveErr)
	}
	return "", solveErr
}

func requestWebViewCaptcha(streamID int, captchaErr *VkCaptchaError, mode string, timeout time.Duration) (string, error) {
	if CaptchaResultChan == nil || captchaErr == nil || captchaErr.RedirectURI == "" || captchaErr.SessionToken == "" {
		return "", fmt.Errorf("webview captcha data is incomplete")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "manual" && mode != "selected" {
		mode = "auto"
	}
	if timeout <= 0 {
		timeout = captchaAutoWebViewTimeout
	}

	drainCaptchaResult()
	if cb := getRuntimeHooks().OnCaptchaSolve; cb != nil {
		cb(mode, captchaErr.RedirectURI, captchaErr.SessionToken)
	} else {
		fmt.Printf("CAPTCHA_SOLVE|%s|%s|%s\n", mode, captchaErr.RedirectURI, captchaErr.SessionToken)
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	select {
	case result := <-CaptchaResultChan:
		result = strings.TrimSpace(result)
		if result == "" {
			return "", fmt.Errorf("webview captcha returned empty result")
		}
		lowerResult := strings.ToLower(result)
		if lowerResult == "error:timeout" {
			return "", fmt.Errorf("webview captcha timed out")
		}
		if strings.HasPrefix(lowerResult, "error:") {
			return "", fmt.Errorf("webview captcha failed: %s", result)
		}
		log.Printf(tr(
			"[STREAM %d] [CAPTCHA] WBV: solved (%s)",
			"[STREAM %d] [КАПЧА] WBV: решена (%s)",
		), streamID, mode)
		return result, nil
	case <-waitCtx.Done():
		return "", fmt.Errorf("webview captcha timed out")
	}
}

func isWebViewCaptchaTimeout(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "timed out")
}

// ─── GetCreds returns TURN credentials for a given stream ───

func GetCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	return getVkCredsCached(ctx, link, streamID)
}

// ─── DNS dialer setup ───

func goDNSServersForPreset(preset string) []string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "cloudflare":
		return []string{"1.1.1.1:53", "1.0.0.1:53"}
	case "google":
		return []string{"8.8.8.8:53", "8.8.4.4:53"}
	case "adguard":
		return []string{"94.140.14.14:53", "94.140.15.15:53"}
	case "quad9":
		return []string{"9.9.9.9:53", "149.112.112.112:53"}
	default:
		return []string{"77.88.8.8:53", "77.88.8.1:53"}
	}
}

func parseCustomUDPServers(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if ip := net.ParseIP(strings.Trim(part, "[]")); ip != nil {
			out = append(out, net.JoinHostPort(ip.String(), "53"))
			continue
		}
		if _, _, err := net.SplitHostPort(part); err == nil {
			out = append(out, part)
			continue
		}
		out = append(out, net.JoinHostPort(part, "53"))
	}
	return out
}

func goDNSServersForArg(arg string) []string {
	arg = strings.TrimSpace(arg)
	low := strings.ToLower(arg)
	if strings.HasPrefix(low, "custom:") {
		if out := parseCustomUDPServers(arg[7:]); len(out) > 0 {
			return out
		}
		return goDNSServersForPreset("yandex")
	}
	switch low {
	case "", "yandex", "cloudflare", "google", "adguard", "quad9":
		return goDNSServersForPreset(low)
	}
	if strings.ContainsAny(arg, ".:") {
		if out := parseCustomUDPServers(arg); len(out) > 0 {
			return out
		}
	}
	return goDNSServersForPreset(arg)
}

func goDNSLabel(arg string) string {
	arg = strings.TrimSpace(arg)
	low := strings.ToLower(arg)
	if strings.HasPrefix(low, "custom:") || (!strings.HasPrefix(low, "doh") && !strings.HasPrefix(low, "https://") && strings.ContainsAny(arg, ".:")) {
		return "Custom DNS"
	}
	if strings.HasPrefix(low, "doh:") || strings.HasPrefix(low, "https://") {
		return "Custom DoH"
	}
	switch low {
	case "operator", "system":
		return "Network / Operator DNS"
	case "cloudflare":
		return "Cloudflare"
	case "google":
		return "Google DNS"
	case "adguard":
		return "AdGuard DNS"
	case "quad9":
		return "Quad9"
	case "doh-cloudflare":
		return "Cloudflare DoH"
	case "doh-google":
		return "Google DoH"
	case "doh-adguard":
		return "AdGuard DoH"
	case "doh-quad9":
		return "Quad9 DoH"
	case "doh-yandex":
		return "Yandex DoH"
	default:
		return "Yandex DNS"
	}
}
