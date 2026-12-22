package backend

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	vkWebAppID         = "6287487"
	vkDefaultAPIBase   = "https://api.vk.ru"
	vkDefaultOKBase    = "https://calls.okcdn.ru"
	vkOKAppKey         = "CGMMEJLGDIHBABABA"
	vkCallTokenAPIVer  = "5.275"
	vkGeneralAPIVer    = "5.199"
	vkAccountUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var (
	errVKTokenExpired = errors.New("VK access token expired or unauthorized")
	vkLongTokenRE     = regexp.MustCompile(`[A-Za-z0-9_$-]{32,}`)
)

type vkCallEndedError struct {
	Code   int
	Reason string
}

func (e *vkCallEndedError) Error() string {
	if e == nil {
		return "VK call ended or not found"
	}
	if e.Code != 0 && e.Reason != "" {
		return fmt.Sprintf("VK call ended or not found (error_code=%d: %s)", e.Code, e.Reason)
	}
	if e.Reason != "" {
		return fmt.Sprintf("VK call ended or not found: %s", e.Reason)
	}
	if e.Code != 0 {
		return fmt.Sprintf("VK call ended or not found (error_code=%d)", e.Code)
	}
	return "VK call ended or not found"
}

type vkAccountInfo struct {
	ID   int64
	Name string
}

type vkTurnCreds struct {
	Username string
	Password string
	URLs     []string
}

type vkCallLivenessKind string

const (
	vkCallLivenessAlive        vkCallLivenessKind = "alive"
	vkCallLivenessEnded        vkCallLivenessKind = "ended"
	vkCallLivenessTokenExpired vkCallLivenessKind = "token_expired"
	vkCallLivenessUnknown      vkCallLivenessKind = "unknown"
)

type vkCallLivenessResult struct {
	Kind   vkCallLivenessKind
	Code   int
	Reason string
}

// vkAccountAPIClient implements qWDTT's VK Account HTTP APIs:
//   - users.get (verify account identity)
//   - messages.getCallToken -> OK auth.anonymLogin -> OK vchat.joinConversationByLink (fast ~1s TURN join)
//   - messages.getCallPreview (instant call liveness check)
//   - calls.start (generate a fresh VK call link from the user's account)
type vkAccountAPIClient struct {
	httpClient         *http.Client
	vkAPIBase          string
	okEndpointOverride string // test-only override for OK /fb.do endpoint
	callStartBackoffs  []time.Duration
}

func newVKAccountAPIClient() *vkAccountAPIClient {
	return &vkAccountAPIClient{
		httpClient: &http.Client{
			Timeout: 12 * time.Second,
		},
		vkAPIBase:         vkDefaultAPIBase,
		callStartBackoffs: []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second},
	}
}

func (c *vkAccountAPIClient) apiBase() string {
	if c != nil && strings.TrimSpace(c.vkAPIBase) != "" {
		return strings.TrimRight(strings.TrimSpace(c.vkAPIBase), "/")
	}
	return vkDefaultAPIBase
}

func (c *vkAccountAPIClient) client() *http.Client {
	if c != nil && c.httpClient != nil {
		return c.httpClient
	}
	return &http.Client{Timeout: 12 * time.Second}
}

// stripVKCallHash normalizes a VK call link or bare hash into the clean join hash.
func stripVKCallHash(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "/call/join/"); idx != -1 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(s); err == nil {
			path := strings.Trim(u.Path, "/")
			if parts := strings.Split(path, "/"); len(parts) > 0 {
				s = parts[len(parts)-1]
			}
		}
	}
	if q := strings.IndexAny(s, "?#"); q != -1 {
		s = s[:q]
	}
	return strings.Trim(strings.TrimSpace(s), "/")
}

// scrubVKSecrets strips long token-like substrings so OK/VK error responses never leak credentials to logs.
func scrubVKSecrets(text string) string {
	clean := vkLongTokenRE.ReplaceAllString(text, "<redacted>")
	clean = strings.ReplaceAll(clean, "\r", " ")
	clean = strings.ReplaceAll(clean, "\n", " ")
	if len(clean) > 160 {
		clean = clean[:160]
	}
	return strings.TrimSpace(clean)
}

// vkAccountDeviceUUID produces a deterministic RFC 4122 UUIDv3 matching qWDTT's
// UUID.nameUUIDFromBytes("qwdtt:<deviceId>:<hash>") so VK sees the same device on every 9-minute refresh.
func vkAccountDeviceUUID(deviceID, cleanHash string) string {
	id := strings.TrimSpace(deviceID)
	if id == "" {
		id = "unknown"
	}
	sum := md5.Sum([]byte("qwdtt:" + id + ":" + cleanHash))
	sum[6] = (sum[6] & 0x0f) | 0x30 // version 3
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// resolveOKCallsEndpoint validates VK's api_base_url against trusted OK call domains, matching qWDTT VkApiJoin.
func resolveOKCallsEndpoint(apiBaseURL string) string {
	raw := strings.TrimSpace(apiBaseURL)
	base := vkDefaultOKBase
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		if u, err := url.Parse(raw); err == nil {
			host := strings.ToLower(u.Hostname())
			if host == "ok.ru" || strings.HasSuffix(host, ".ok.ru") || host == "okcdn.ru" || strings.HasSuffix(host, ".okcdn.ru") {
				base = strings.TrimRight(raw, "/")
			}
		}
	}
	return strings.TrimRight(base, "/") + "/fb.do"
}

func (c *vkAccountAPIClient) postFormJSON(ctx context.Context, endpoint string, form url.Values) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", vkAccountUserAgent)
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")

	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, fmt.Errorf("non-JSON response (%d bytes, HTTP %d)", len(body), resp.StatusCode)
	}
	return obj, nil
}

func (c *vkAccountAPIClient) getJSON(ctx context.Context, endpoint string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", vkAccountUserAgent)

	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, fmt.Errorf("non-JSON response (%d bytes, HTTP %d)", len(body), resp.StatusCode)
	}
	return obj, nil
}

func parseVKOrOKAPIError(obj map[string]any) (int, string, bool) {
	if obj == nil {
		return 0, "", false
	}
	if errObj, ok := obj["error"].(map[string]any); ok {
		code := anyToInt(errObj["error_code"])
		msg := strings.TrimSpace(anyToString(errObj["error_msg"]))
		return code, scrubVKSecrets(msg), true
	}
	if _, hasCode := obj["error_code"]; hasCode {
		code := anyToInt(obj["error_code"])
		msg := strings.TrimSpace(anyToString(obj["error_msg"]))
		return code, scrubVKSecrets(msg), true
	}
	return 0, "", false
}

func isVKCallEndedCodeOrMsg(code int, msg string) bool {
	if code == 951 || code == 954 || (code >= 9000 && code <= 9004) {
		return true
	}
	low := strings.ToLower(msg)
	return strings.Contains(low, "not found") ||
		strings.Contains(low, "finished") ||
		strings.Contains(low, "ended") ||
		strings.Contains(low, "conversation_not_found")
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func anyToInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}

func anyToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	default:
		return ""
	}
}

func parseTurnServerObject(raw any) (vkTurnCreds, bool) {
	ts, ok := raw.(map[string]any)
	if !ok || ts == nil {
		return vkTurnCreds{}, false
	}
	user := strings.TrimSpace(anyToString(ts["username"]))
	pass := strings.TrimSpace(anyToString(ts["credential"]))
	if pass == "" {
		pass = strings.TrimSpace(anyToString(ts["password"]))
	}
	var urls []string
	if arr, ok := ts["urls"].([]any); ok {
		for _, item := range arr {
			if s := strings.TrimSpace(anyToString(item)); s != "" {
				urls = append(urls, s)
			}
		}
	}
	if single := strings.TrimSpace(anyToString(ts["url"])); single != "" {
		urls = append(urls, single)
	}
	if user == "" || pass == "" || len(urls) == 0 {
		return vkTurnCreds{}, false
	}
	return vkTurnCreds{
		Username: user,
		Password: pass,
		URLs:     urls,
	}, true
}

// FetchAccountInfo calls api.vk.ru/method/users.get to confirm the token is valid and retrieve the user's name and ID.
func (c *vkAccountAPIClient) FetchAccountInfo(ctx context.Context, accessToken string) (vkAccountInfo, error) {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return vkAccountInfo{}, errVKTokenExpired
	}
	q := url.Values{}
	q.Set("access_token", token)
	q.Set("v", vkGeneralAPIVer)
	obj, err := c.getJSON(ctx, c.apiBase()+"/method/users.get?"+q.Encode())
	if err != nil {
		return vkAccountInfo{}, err
	}
	if code, msg, hasErr := parseVKOrOKAPIError(obj); hasErr {
		if code == 5 {
			return vkAccountInfo{}, errVKTokenExpired
		}
		return vkAccountInfo{}, fmt.Errorf("users.get VK error %d: %s", code, msg)
	}
	respArr, ok := obj["response"].([]any)
	if !ok || len(respArr) == 0 {
		return vkAccountInfo{}, errors.New("users.get: empty response")
	}
	userObj, ok := respArr[0].(map[string]any)
	if !ok {
		return vkAccountInfo{}, errors.New("users.get: invalid user payload")
	}
	id := anyToInt64(userObj["id"])
	if id <= 0 {
		return vkAccountInfo{}, errors.New("users.get: missing user id")
	}
	first := strings.TrimSpace(anyToString(userObj["first_name"]))
	last := strings.TrimSpace(anyToString(userObj["last_name"]))
	name := strings.TrimSpace(strings.Join([]string{first, last}, " "))
	if name == "" {
		name = fmt.Sprintf("ID %d", id)
	}
	return vkAccountInfo{ID: id, Name: name}, nil
}

// JoinCall performs qWDTT's 3-step VK Account API join without needing a browser window:
//  1. api.vk.ru messages.getCallToken
//  2. OK auth.anonymLogin
//  3. OK vchat.joinConversationByLink -> turn_server
func (c *vkAccountAPIClient) JoinCall(ctx context.Context, accessToken, hash, deviceID string) (vkTurnCreds, error) {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return vkTurnCreds{}, errVKTokenExpired
	}
	clean := stripVKCallHash(hash)
	if len(clean) < 8 {
		return vkTurnCreds{}, errors.New("invalid VK call hash")
	}

	// Step 1: messages.getCallToken
	f1 := url.Values{}
	f1.Set("access_token", token)
	callTokenResp, err := c.postFormJSON(ctx, c.apiBase()+"/method/messages.getCallToken?v="+vkCallTokenAPIVer, f1)
	if err != nil {
		return vkTurnCreds{}, fmt.Errorf("getCallToken: %w", err)
	}
	if code, msg, hasErr := parseVKOrOKAPIError(callTokenResp); hasErr {
		if code == 5 {
			return vkTurnCreds{}, errVKTokenExpired
		}
		return vkTurnCreds{}, fmt.Errorf("getCallToken: VK %d %s", code, msg)
	}
	respMap, ok := callTokenResp["response"].(map[string]any)
	if !ok {
		return vkTurnCreds{}, errors.New("getCallToken: missing response")
	}
	callToken := strings.TrimSpace(anyToString(respMap["token"]))
	if callToken == "" {
		return vkTurnCreds{}, errors.New("getCallToken: missing token")
	}
	okEndpoint := resolveOKCallsEndpoint(anyToString(respMap["api_base_url"]))
	if strings.TrimSpace(c.okEndpointOverride) != "" {
		okEndpoint = strings.TrimSpace(c.okEndpointOverride)
	}

	// Step 2: OK auth.anonymLogin
	sessionDataBytes, _ := json.Marshal(map[string]any{
		"version":        3,
		"device_id":      vkAccountDeviceUUID(deviceID, clean),
		"client_version": 1.1,
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	f2 := url.Values{}
	f2.Set("session_data", string(sessionDataBytes))
	f2.Set("method", "auth.anonymLogin")
	f2.Set("format", "JSON")
	f2.Set("application_key", vkOKAppKey)

	loginResp, err := c.postFormJSON(ctx, okEndpoint, f2)
	if err != nil {
		return vkTurnCreds{}, fmt.Errorf("anonymLogin: %w", err)
	}
	if code, msg, hasErr := parseVKOrOKAPIError(loginResp); hasErr {
		return vkTurnCreds{}, fmt.Errorf("anonymLogin: %d %s", code, msg)
	}
	sessionKey := strings.TrimSpace(anyToString(loginResp["session_key"]))
	if sessionKey == "" {
		return vkTurnCreds{}, errors.New("anonymLogin: missing session_key")
	}

	// Step 3: OK vchat.joinConversationByLink
	f3 := url.Values{}
	f3.Set("joinLink", clean)
	f3.Set("isVideo", "false")
	f3.Set("protocolVersion", "5")
	f3.Set("capabilities", "2F7F")
	f3.Set("method", "vchat.joinConversationByLink")
	f3.Set("format", "JSON")
	f3.Set("application_key", vkOKAppKey)
	f3.Set("session_key", sessionKey)

	joinResp, err := c.postFormJSON(ctx, okEndpoint, f3)
	if err != nil {
		return vkTurnCreds{}, fmt.Errorf("joinConversationByLink: %w", err)
	}
	if code, msg, hasErr := parseVKOrOKAPIError(joinResp); hasErr {
		if isVKCallEndedCodeOrMsg(code, msg) {
			return vkTurnCreds{}, &vkCallEndedError{Code: code, Reason: msg}
		}
		return vkTurnCreds{}, fmt.Errorf("joinConversationByLink: %d %s", code, msg)
	}
	creds, ok := parseTurnServerObject(joinResp["turn_server"])
	if !ok {
		if nested, ok := joinResp["response"].(map[string]any); ok {
			creds, ok = parseTurnServerObject(nested["turn_server"])
			if ok {
				return creds, nil
			}
		}
		return vkTurnCreds{}, errors.New("joinConversationByLink: missing turn_server")
	}
	return creds, nil
}

// CheckCallLiveness calls api.vk.ru/method/messages.getCallPreview to detect ended/invalid calls in milliseconds.
func (c *vkAccountAPIClient) CheckCallLiveness(ctx context.Context, accessToken, hash string) vkCallLivenessResult {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return vkCallLivenessResult{Kind: vkCallLivenessTokenExpired, Reason: "missing token"}
	}
	clean := stripVKCallHash(hash)
	if len(clean) < 8 {
		return vkCallLivenessResult{Kind: vkCallLivenessEnded, Reason: "invalid hash"}
	}
	q := url.Values{}
	q.Set("access_token", token)
	q.Set("v", vkGeneralAPIVer)
	q.Set("link", "https://vk.com/call/join/"+clean)

	obj, err := c.getJSON(ctx, c.apiBase()+"/method/messages.getCallPreview?"+q.Encode())
	if err != nil {
		return vkCallLivenessResult{Kind: vkCallLivenessUnknown, Reason: scrubVKSecrets(err.Error())}
	}
	if code, msg, hasErr := parseVKOrOKAPIError(obj); hasErr {
		if code == 5 {
			return vkCallLivenessResult{Kind: vkCallLivenessTokenExpired, Code: code, Reason: msg}
		}
		if isVKCallEndedCodeOrMsg(code, msg) {
			reason := msg
			if reason == "" {
				reason = fmt.Sprintf("code %d", code)
			}
			return vkCallLivenessResult{Kind: vkCallLivenessEnded, Code: code, Reason: reason}
		}
		return vkCallLivenessResult{Kind: vkCallLivenessUnknown, Code: code, Reason: fmt.Sprintf("VK %d: %s", code, msg)}
	}
	if _, ok := obj["response"].(map[string]any); ok {
		return vkCallLivenessResult{Kind: vkCallLivenessAlive}
	}
	return vkCallLivenessResult{Kind: vkCallLivenessUnknown, Reason: "missing response"}
}

// GenerateCallHash calls api.vk.ru/method/calls.start to create a new VK call link under the signed-in account.
func (c *vkAccountAPIClient) GenerateCallHash(ctx context.Context, accessToken string) (string, error) {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return "", errVKTokenExpired
	}
	backoffs := c.callStartBackoffs
	if len(backoffs) == 0 {
		backoffs = []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}
	}

	for attempt := 0; ; attempt++ {
		q := url.Values{}
		q.Set("access_token", token)
		q.Set("v", vkGeneralAPIVer)
		obj, err := c.getJSON(ctx, c.apiBase()+"/method/calls.start?"+q.Encode())
		if err != nil {
			return "", err
		}
		if code, msg, hasErr := parseVKOrOKAPIError(obj); hasErr {
			if code == 5 {
				return "", errVKTokenExpired
			}
			retryable := code == 10 || strings.Contains(strings.ToLower(msg), "internal server error")
			if retryable && attempt < len(backoffs) {
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(backoffs[attempt]):
					continue
				}
			}
			return "", fmt.Errorf("VK calls.start error %d: %s", code, msg)
		}
		respMap, ok := obj["response"].(map[string]any)
		if !ok {
			return "", errors.New("VK calls.start returned empty response")
		}
		joinLink := strings.TrimSpace(anyToString(respMap["join_link"]))
		clean := stripVKCallHash(joinLink)
		if len(clean) < 16 {
			return "", errors.New("VK calls.start returned an invalid call link")
		}
		return clean, nil
	}
}
