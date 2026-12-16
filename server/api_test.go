package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupTestServerDB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	dbFile = filepath.Join(dir, "passwords.json")
	db = &Database{
		MainPassword: "owner-secret-password",
		Passwords:    map[string]*PasswordEntry{},
		Devices:      map[string]*ClientDevice{},
	}
	serverWrapKeys = newWrapKeyStore()
	_ = serverWrapKeys.SetPasswords(db.MainPassword, nil)
	setAdminAPIToken("test-admin-token-123")
	adminAuthMu.Lock()
	adminAuthAttempts = map[string]adminAuthAttempt{}
	adminAuthMu.Unlock()
	profileChallenges.Lock()
	profileChallenges.items = map[string]time.Time{}
	profileChallenges.attempts = map[string]adminAuthAttempt{}
	profileChallenges.Unlock()
}

func TestAdminAPILifecycle(t *testing.T) {
	setupTestServerDB(t)
	mux := http.NewServeMux()
	registerAdminAPIRoutes(mux)

	// Unauthorized request
	req := httptest.NewRequest(http.MethodGet, "/admin/passwords", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Create password
	form := url.Values{
		"label":       {"Alice"},
		"days":        {"14"},
		"max_devices": {"2"},
		"vk_hash":     {"abc12345"},
	}
	req = httptest.NewRequest(http.MethodPost, "/admin/passwords", strings.NewReader(form.Encode()))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer test-admin-token-123")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create password failed: %d %s", rec.Code, rec.Body.String())
	}

	var created adminPasswordView
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Password == "" || created.Label != "Alice" || created.MaxDevices != 2 {
		t.Fatalf("unexpected created view: %+v", created)
	}

	// Deactivate & activate
	for _, path := range []string{"/admin/passwords/deactivate", "/admin/passwords/activate"} {
		f := url.Values{"password": {created.Password}}
		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(f.Encode()))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer test-admin-token-123")
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s failed: %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// Delete
	f := url.Values{"password": {created.Password}}
	req = httptest.NewRequest(http.MethodPost, "/admin/passwords/delete", strings.NewReader(f.Encode()))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer test-admin-token-123")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestProfileAPIStatusAndUnbind(t *testing.T) {
	setupTestServerDB(t)
	pass := "client-pass-01"
	devID := "win-device-01"
	db.Passwords[pass] = &PasswordEntry{
		Label:      "Bob",
		DeviceID:   devID,
		DeviceIDs:  []string{devID},
		MaxDevices: 2,
		ExpiresAt:  time.Now().Add(24 * time.Hour).Unix(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/profile/challenge", handleAPIProfileChallenge)
	mux.HandleFunc("/api/profile/status", handleAPIProfileStatus)
	mux.HandleFunc("/api/profile/unbind", handleAPIProfileUnbind)

	getNonce := func() string {
		req := httptest.NewRequest(http.MethodPost, "/api/profile/challenge", nil)
		req.RemoteAddr = "127.0.0.1:4567"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("challenge failed: %d", rec.Code)
		}
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out["nonce"]
	}

	sign := func(action, nonce string) url.Values {
		mac := hmac.New(sha256.New, []byte(pass))
		mac.Write([]byte(action + "\n" + devID + "\n" + nonce))
		return url.Values{
			"device_id": {devID},
			"nonce":     {nonce},
			"key_id":    {profileKeyID(pass)},
			"proof":     {hex.EncodeToString(mac.Sum(nil))},
		}
	}

	// Status
	form := sign("status", getNonce())
	req := httptest.NewRequest(http.MethodPost, "/api/profile/status", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", rec.Code, rec.Body.String())
	}
	var st struct {
		MaxDevices     int  `json:"max_devices"`
		BoundDevices   int  `json:"bound_devices"`
		IsCurrentBound bool `json:"is_current_bound"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.MaxDevices != 2 || st.BoundDevices != 1 || !st.IsCurrentBound {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Unbind
	form = sign("unbind", getNonce())
	req = httptest.NewRequest(http.MethodPost, "/api/profile/unbind", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unbind failed: %d %s", rec.Code, rec.Body.String())
	}
	if len(db.Passwords[pass].DeviceIDs) != 0 {
		t.Fatalf("expected device to be unbound, remaining: %v", db.Passwords[pass].DeviceIDs)
	}
}
