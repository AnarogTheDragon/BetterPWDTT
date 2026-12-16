package backend

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func setupTempAppData(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("APPDATA", tmp)
	t.Setenv("AppData", tmp)
	t.Setenv("HOME", tmp)
}

func TestDPAPIRoundTrip(t *testing.T) {
	secret := "s3cr3t-tun-p@ssw0rd-Тест"
	enc, err := ProtectString(secret)
	if err != nil {
		t.Fatalf("ProtectString: %v", err)
	}
	if enc == secret || !strings.HasPrefix(enc, "dpapi:") {
		t.Fatalf("expected dpapi: prefix and opaque payload, got %q", enc)
	}
	dec, err := UnprotectString(enc)
	if err != nil {
		t.Fatalf("UnprotectString: %v", err)
	}
	if dec != secret {
		t.Fatalf("mismatch: got %q want %q", dec, secret)
	}
	if empty, err := ProtectString(""); err != nil || empty != "" {
		t.Fatalf("expected empty roundtrip, got %q, %v", empty, err)
	}
}

func TestBypassRulesParsing(t *testing.T) {
	raw := `
# comment line
1.2.3.4
10.20.0.0/16 # inline comment
192.168.*.*
https://example.org/some/path
example.org
`
	rules := ParseBypassRules(raw)
	if len(rules) != 4 {
		t.Fatalf("expected 4 deduped rules, got %v", rules)
	}
	res := BuildBypassCIDRs(context.Background(), "1.2.3.4\n10.20.0.0/16\n192.168.*.*", nil)
	want := []string{"1.2.3.4/32", "10.20.0.0/16", "192.168.0.0/16"}
	if fmt.Sprint(res.CIDRs) != fmt.Sprint(want) {
		t.Fatalf("CIDRs mismatch: got %v want %v", res.CIDRs, want)
	}
}

func TestURIAndSubscriptionImportExport(t *testing.T) {
	setupTempAppData(t)
	settings := NewSettingsService()
	profiles := NewProfilesService(settings)

	qUri := "qwdtt://config?name=Frankfurt&peer=1.2.3.4:56000&hashes=abc123,def456&workers=4&port=0&pass=myPass99&dk=diagkey1&raw=56004&direct=56003"
	parsed, err := ParseImportPayload(qUri, "default")
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseImportPayload qwdtt failed: %v (%d)", err, len(parsed))
	}
	p := parsed[0]
	if p.Name != "Frankfurt" || p.ServerAddr != "1.2.3.4:56000" || p.Password != "myPass99" || p.Workers != 4 || p.RawPort != 56004 || p.DirectPort != 56003 || p.DiagKey != "diagkey1" || len(p.Hashes) != 2 {
		t.Fatalf("unexpected qwdtt parsed profile: %+v", p)
	}

	reEncoded := BuildQwdttURI(p)
	reParsed, err := ParseImportPayload(reEncoded, "default")
	if err != nil || len(reParsed) != 1 || reParsed[0].Password != "myPass99" || reParsed[0].RawPort != 56004 {
		t.Fatalf("qwdtt roundtrip failed: %v", err)
	}

	wUri := "wdtt://5.6.7.8:56000:56001:1080:legacyPass:hashXYZ#Moscow"
	wParsed, err := ParseImportPayload(wUri, "default")
	if err != nil || len(wParsed) != 1 || wParsed[0].ServerAddr != "5.6.7.8:56000" || wParsed[0].Password != "legacyPass" || wParsed[0].Name != "Moscow" {
		t.Fatalf("ParseImportPayload wdtt failed: %v %+v", err, wParsed)
	}

	b64Sub := base64.StdEncoding.EncodeToString([]byte(qUri + "\n" + wUri))
	subRes, err := profiles.ParseAndImportURI(b64Sub, "default")
	if err != nil || subRes.Added != 2 {
		t.Fatalf("base64 subscription import failed: added=%d err=%v", subRes.Added, err)
	}
	if got := profiles.ListProfiles(); len(got) != 2 {
		t.Fatalf("expected 2 persisted profiles, got %d", len(got))
	}
}

func TestUpdateCheckerDisabledByDefault(t *testing.T) {
	setupTempAppData(t)
	settings := NewSettingsService()
	st := settings.GetSettings()
	if st.UpdateCheckEnabled || st.UpdateRepo != "" {
		t.Fatalf("expected updates disabled & repo empty by default, got %+v", st)
	}
	res := settings.CheckForUpdates()
	if res.Error != "no connection to GitHub" || res.Configured || res.Available {
		t.Fatalf("expected unconfigured/offline error, got %+v", res)
	}
}

func TestAdminClientTLSPinAndPasswords(t *testing.T) {
	setupTempAppData(t)
	const wantToken = "adm-secret-token"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/admin/passwords" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"passwords": []map[string]any{{
					"password":    "user1234",
					"label":       "Alice",
					"vk_hash":     "h1",
					"max_devices": 2,
					"raw_port":    56004,
					"direct_port": 56003,
				}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	sum := sha256.Sum256(srv.Certificate().Raw)
	goodPin := "sha256/" + base64.StdEncoding.EncodeToString(sum[:])

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	servers := NewServersService(settings, profiles)

	saved, err := servers.SaveServer(ManagedServer{
		IP:            host,
		Name:          "TestVPS",
		AdminPort:     port,
		AdminAPIToken: wantToken,
		AdminCertPin:  goodPin,
	})
	if err != nil {
		t.Fatalf("SaveServer: %v", err)
	}
	recs, err := servers.AdminListPasswords(saved.ID)
	if err != nil || len(recs) != 1 || recs[0].Label != "Alice" || recs[0].RawPort != 56004 {
		t.Fatalf("AdminListPasswords failed: recs=%+v err=%v", recs, err)
	}

	// Verify bad pin is strictly rejected
	saved.AdminCertPin = "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	_, _ = servers.SaveServer(saved)
	if _, err := servers.AdminListPasswords(saved.ID); err == nil {
		t.Fatal("expected certificate pin mismatch error")
	}
}

func TestProfileSelfStatusAndUnbind(t *testing.T) {
	setupTempAppData(t)
	unboundCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/profile/challenge":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "nonce-xyz"})
		case "/api/profile/status":
			_ = r.ParseForm()
			if r.FormValue("proof") == "" || r.FormValue("key_id") == "" || r.FormValue("nonce") != "nonce-xyz" {
				http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"max_devices":      3,
				"bound_devices":    1,
				"active_devices":   1,
				"is_current_bound": !unboundCalled,
				"expires_at":       time.Now().Add(48 * time.Hour).Unix(),
			})
		case "/api/profile/unbind":
			_ = r.ParseForm()
			unboundCalled = true
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	p, err := profiles.SaveProfile(Profile{
		Name:       "SelfCheck",
		ServerAddr: u.Host,
		Password:   "profPass",
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	st, err := profiles.FetchProfileSelfStatus(p.ID)
	if err != nil || st.MaxDevices != 3 || !st.IsCurrentBound {
		t.Fatalf("FetchProfileSelfStatus failed: %+v err=%v", st, err)
	}
	st2, err := profiles.UnbindProfileSelfDevice(p.ID)
	if err != nil || !unboundCalled || st2.IsCurrentBound {
		t.Fatalf("UnbindProfileSelfDevice failed: %+v err=%v unboundCalled=%v", st2, err, unboundCalled)
	}
}

func TestTrustedVKOriginValidation(t *testing.T) {
	valid := []string{"https://id.vk.ru/", "https://m.vk.com/call/join/123", "https://calls.okcdn.ru/fb.do"}
	for _, raw := range valid {
		if !isTrustedVKOrigin(&application.OriginInfo{TopOrigin: raw}) {
			t.Fatalf("expected %s to be trusted", raw)
		}
	}
	invalid := []string{"http://vk.ru/", "https://vk.ru.evil.com/", "https://example.org/", ""}
	for _, raw := range invalid {
		if isTrustedVKOrigin(&application.OriginInfo{TopOrigin: raw}) {
			t.Fatalf("expected %s to be rejected", raw)
		}
	}
	// Verify persistence root stays isolated inside BetterPWDTT (never pwdtt)
	if !strings.HasSuffix(filepath.Clean(ConfigDir()), "BetterPWDTT") || os.Getenv("APPDATA") == "" {
		t.Fatalf("unexpected ConfigDir: %s", ConfigDir())
	}
}
