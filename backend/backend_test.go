package backend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"betterpwdtt/backend/deployassets"
	"betterpwdtt/core"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func setupTempAppData(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("APPDATA", tmp)
	t.Setenv("AppData", tmp)
	t.Setenv("HOME", tmp)
	core.SetLogLanguage("en")
	t.Cleanup(func() { core.SetLogLanguage("en") })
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

func TestUpdateCheckerHardcodedAndAutoDisabledByDefault(t *testing.T) {
	setupTempAppData(t)
	settings := NewSettingsService()
	st := settings.GetSettings()
	if st.UpdateCheckEnabled || st.UpdateRepo != UpdateGitHubRepo {
		t.Fatalf("expected auto-updates disabled & repo hardcoded to %q, got %+v", UpdateGitHubRepo, st)
	}

	// Automatic startup check must make zero network calls when UpdateCheckEnabled is false
	autoRes := settings.CheckForUpdatesIfEnabled()
	if autoRes.Enabled || !autoRes.Configured || autoRes.Repo != UpdateGitHubRepo || autoRes.RepoURL != UpdateGitHubURL || autoRes.LatestVersion != "" {
		t.Fatalf("unexpected disabled auto-check result: %+v", autoRes)
	}

	// Attempted user/programmatic override of UpdateRepo must always be pinned to UpdateGitHubRepo
	st.UpdateRepo = "attacker/evil-fork"
	saved, err := settings.SaveSettings(st)
	if err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if saved.UpdateRepo != UpdateGitHubRepo {
		t.Fatalf("expected UpdateRepo pinned to %q, got %q", UpdateGitHubRepo, saved.UpdateRepo)
	}

	// Mock GitHub API verifying exact hardcoded repo path & URL sanitization
	wantPath := "/repos/" + UpdateGitHubRepo + "/releases/latest"
	gotPath := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]string{
			"tag_name": "v99.1.0",
			"html_url": "https://evil.example/hijack",
			"body":     "New release notes",
		})
	}))
	defer srv.Close()

	settings.githubAPIBase = srv.URL
	res := settings.CheckForUpdates()
	if gotPath != wantPath {
		t.Fatalf("expected update query path %q, got %q", wantPath, gotPath)
	}
	if res.Error != "" || !res.Available || res.LatestVersion != "99.1.0" || res.CurrentVersion != AppVersion {
		t.Fatalf("unexpected update check result: %+v", res)
	}
	if res.ReleaseURL != UpdateGitHubReleasesURL {
		t.Fatalf("expected foreign html_url sanitized to %q, got %q", UpdateGitHubReleasesURL, res.ReleaseURL)
	}

	// Verify helper URL sanitizer rejects foreign URLs and injection characters
	if got := sanitizeOfficialGitHubURL("https://github.com/other/repo/releases", UpdateGitHubURL); got != UpdateGitHubURL {
		t.Fatalf("foreign repo URL was not rejected: %q", got)
	}
	if got := sanitizeOfficialGitHubURL(UpdateGitHubURL+"/releases/tag/v2.0.3", UpdateGitHubURL); got != UpdateGitHubURL+"/releases/tag/v2.0.3" {
		t.Fatalf("official release URL was unexpectedly rejected: %q", got)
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

func TestSettingsDefaultEnglishAndValidation(t *testing.T) {
	setupTempAppData(t)
	svc := NewSettingsService()
	st := svc.GetSettings()
	if st.Language != "en" {
		t.Fatalf("expected default language 'en', got %q", st.Language)
	}

	// Impossible / invalid settings must be rejected without mutating disk
	badCases := []func(Settings) Settings{
		func(s Settings) Settings { s.Workers = 0; return s },
		func(s Settings) Settings { s.Workers = 999; return s },
		func(s Settings) Settings { s.DefaultDirectPort = 70000; return s },
		func(s Settings) Settings { s.DefaultDirectPort = 56004; s.DefaultRawPort = 56004; return s },
		func(s Settings) Settings { s.SocksAddr = "not-a-host-port"; return s },
		func(s Settings) Settings { s.SocksAuth = true; s.SocksUser = ""; s.SocksPass = ""; return s },
		func(s Settings) Settings { s.GoDNS = "http://insecure-doh.example"; return s },
		func(s Settings) Settings { s.CustomDNS = "999.999.1.1"; return s },
		func(s Settings) Settings { s.TurnPort = "99999"; return s },
	}
	for i, mutate := range badCases {
		invalid := mutate(st)
		if _, err := svc.SaveSettings(invalid); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
	if cur := svc.GetSettings(); cur.Workers != 18 || cur.AccountPerHash != 8 || cur.SocksAddr != "127.0.0.1:1080" {
		t.Fatalf("failed validation mutated stored settings: %+v", cur)
	}
}

func TestSettingsCorruptRecoveryAndBackup(t *testing.T) {
	setupTempAppData(t)

	// 1) Save valid non-default settings (creates settings.json, .sha256, and .bak)
	svc1 := NewSettingsService()
	st := svc1.GetSettings()
	st.Workers = 6
	st.Theme = "light"
	if _, err := svc1.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	svc1.MarkStartupHealthy()

	// 2) Corrupt settings.json with truncated invalid JSON -> should quarantine and restore from backup
	if err := os.WriteFile(settingsFilePath(), []byte(`{"theme":"dark","workers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	svc2 := NewSettingsService()
	recovered := svc2.GetSettings()
	if recovered.Workers != 6 || recovered.Theme != "light" {
		t.Fatalf("expected backup values restored (workers=6, theme=light), got %+v", recovered)
	}
	if warn := svc2.ConsumeRecoveryWarning(); warn == "" {
		t.Fatal("expected non-empty recovery warning after corrupt settings.json")
	}
	matches, _ := filepath.Glob(settingsFilePath() + ".corrupt.*")
	if len(matches) == 0 {
		t.Fatal("expected damaged settings.json to be quarantined")
	}

	// 3) Corrupt BOTH settings.json and .bak with impossible out-of-range values -> safe defaults & no crash
	badJSON := `{"language":"xx","workers":-500,"defaultDirectPort":99999,"defaultRawPort":99999,"socksAddr":"bad","socksAuth":true,"goDns":"???","customDns":"abc"}`
	_ = os.WriteFile(settingsFilePath(), []byte(badJSON), 0o600)
	_ = os.WriteFile(settingsBackupPath(), []byte("not json"), 0o600)
	_ = os.WriteFile(settingsChecksumPath(), []byte("deadbeef"), 0o600)

	svc3 := NewSettingsService()
	safe := svc3.GetSettings()
	if err := ValidateSettings(safe); err != nil {
		t.Fatalf("recovered defaults still failed validation: %v", err)
	}
	if safe.Language != "en" || safe.Workers != 18 || safe.AccountPerHash != 8 || safe.SocksAddr != "127.0.0.1:1080" || safe.SocksAuth {
		t.Fatalf("unexpected sanitized settings: %+v", safe)
	}
}

func TestSettingsCrashLoopDisablesAutoConnect(t *testing.T) {
	setupTempAppData(t)
	svc1 := NewSettingsService()
	st := svc1.GetSettings()
	st.AutoConnect = true
	if _, err := svc1.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	svc1.MarkStartupHealthy()

	// Simulate 2 crashed launches (never calling MarkStartupHealthy)
	_ = NewSettingsService().GetSettings()
	_ = NewSettingsService().GetSettings()

	// 3rd launch should detect pendingCount >= 2 and disable AutoConnect automatically
	svc3 := NewSettingsService()
	guarded := svc3.GetSettings()
	if guarded.AutoConnect {
		t.Fatal("expected AutoConnect to be disabled after repeated crashes")
	}
	if warn := svc3.ConsumeRecoveryWarning(); !strings.Contains(strings.ToLower(warn), "auto-connect") {
		t.Fatalf("expected crash-loop warning, got %q", warn)
	}
}

func TestDeviceIDImmutableAcrossResetCorruptionAndErrors(t *testing.T) {
	setupTempAppData(t)
	devPath := filepath.Join(ConfigDir(), "device_id")

	// 1. Concurrent GetOrCreateDeviceID calls must agree on a single created ID
	const workers = 16
	results := make(chan string, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			results <- GetOrCreateDeviceID()
		}()
	}
	wg.Wait()
	close(results)

	initialID := ""
	for got := range results {
		if got == "" || !strings.HasPrefix(got, "win-") {
			t.Fatalf("unexpected generated device_id: %q", got)
		}
		if initialID == "" {
			initialID = got
		} else if got != initialID {
			t.Fatalf("concurrent GetOrCreateDeviceID mismatch: got %q want %q", got, initialID)
		}
	}

	assertUnchanged := func(stage string) {
		t.Helper()
		raw, err := os.ReadFile(devPath)
		if err != nil {
			t.Fatalf("%s: device_id missing or unreadable: %v", stage, err)
		}
		if got := strings.TrimSpace(string(raw)); got != initialID {
			t.Fatalf("%s: device_id changed on disk: got %q want %q", stage, got, initialID)
		}
		if got := GetOrCreateDeviceID(); got != initialID {
			t.Fatalf("%s: GetOrCreateDeviceID returned %q want %q", stage, got, initialID)
		}
	}

	// 2. Settings modification & ResetSettings must never alter or remove device_id
	svc := NewSettingsService()
	st := svc.GetSettings()
	st.Workers = 4
	st.AutoConnect = true
	if _, err := svc.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if _, err := svc.ResetSettings(); err != nil {
		t.Fatalf("ResetSettings: %v", err)
	}
	if info := svc.GetAppInfo(); info.DeviceID != initialID {
		t.Fatalf("GetAppInfo.DeviceID mismatch after reset: got %q want %q", info.DeviceID, initialID)
	}
	assertUnchanged("after ResetSettings")

	// 3. Corrupt settings.json + backup + checksum + crash-loop recovery must not touch device_id
	svc.MarkStartupHealthy()
	_ = os.WriteFile(settingsFilePath(), []byte("{corrupt"), 0o600)
	_ = os.WriteFile(settingsBackupPath(), []byte("bad backup"), 0o600)
	_ = os.WriteFile(settingsChecksumPath(), []byte("badsum"), 0o600)
	_ = NewSettingsService().GetSettings()
	_ = NewSettingsService().GetSettings()
	_ = NewSettingsService().GetSettings()
	assertUnchanged("after settings corruption and crash-loop recovery")

	// 4. Clearing VK session data must not touch device_id
	auth := NewAuthService(svc)
	if err := auth.ClearVKSessionData(); err != nil {
		t.Fatalf("ClearVKSessionData: %v", err)
	}
	assertUnchanged("after ClearVKSessionData")

	// 5. Non-ErrNotExist read failure (e.g., AV lock / permission error) must NEVER overwrite existing device_id
	deviceIDMu.Lock()
	delete(deviceIDCache, filepath.Clean(devPath))
	deviceIDMu.Unlock()
	_ = getOrCreateDeviceIDAt(devPath, func(string) ([]byte, error) {
		return nil, os.ErrPermission
	})
	assertUnchanged("after transient read failure")

	// 6. Simulated race where O_EXCL sees existing file must preserve existing device_id on disk
	deviceIDMu.Lock()
	delete(deviceIDCache, filepath.Clean(devPath))
	deviceIDMu.Unlock()
	raceGot := getOrCreateDeviceIDAt(devPath, func(string) ([]byte, error) {
		return nil, os.ErrNotExist
	})
	if raceGot != initialID {
		t.Fatalf("O_EXCL race check returned %q want %q", raceGot, initialID)
	}
	assertUnchanged("after O_EXCL race")
}

func TestSubscriptionMetadataHashesAndBatchDeviceStatus(t *testing.T) {
	setupTempAppData(t)

	// Mock profile self-status API server (returning 10 of 13 devices bound)
	profileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/profile/challenge":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n-123"})
		case "/api/profile/status":
			_ = r.ParseForm()
			if r.FormValue("proof") == "" || r.FormValue("device_id") == "" {
				http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"max_devices":      13,
				"bound_devices":    10,
				"active_devices":   2,
				"is_current_bound": true,
				"expires_at":       1816191955,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer profileSrv.Close()
	profURL, _ := url.Parse(profileSrv.URL)

	// 1. Mock DarkBit/qWDTT JSON + Subscription-Userinfo headers feed
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Profile-Title", "base64:RGFya2JpdCBWUE4=")
		w.Header().Set("Profile-Update-Interval", "1")
		w.Header().Set("Subscription-Userinfo", "upload=0; download=264344179322; total=2313833653916; expire=1816191955")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subscriptionName": "DarkBit VPN",
			"description":      "Sub until 21.07.2027",
			"trafficLimitMb":   2206643.7,
			"trafficUsedMb":    252098.3,
			"profiles": []map[string]any{
				{
					"name":           "Germany",
					"peer":           profURL.Host,
					"password":       "subPass1",
					"hashes":         "vkhash111,vkhash222",
					"workersPerHash": 16,
					"diagKey":        "dk99",
				},
			},
		})
	}))
	defer subSrv.Close()

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)

	impRes, err := profiles.ImportSubscription(subSrv.URL+"/feed.json", "")
	if err != nil || impRes.Added != 1 {
		t.Fatalf("ImportSubscription failed: res=%+v err=%v", impRes, err)
	}
	subs := profiles.ListSubscriptions()
	if len(subs) != 1 {
		t.Fatalf("expected 1 subscription, got %d", len(subs))
	}
	sub := subs[0]
	if sub.Name != "DarkBit VPN" || sub.DownloadBytes != 264344179322 || sub.TotalBytes != 2313833653916 || sub.ExpireAt != 1816191955 || sub.UpdateIntervalHours != 1 {
		t.Fatalf("unexpected subscription metadata: %+v", sub)
	}
	if len(impRes.Profiles[0].Hashes) != 2 || impRes.Profiles[0].Hashes[0] != "vkhash111" || impRes.Profiles[0].Workers != 16 {
		t.Fatalf("expected JSON 'hashes' field & workersPerHash parsed, got %+v", impRes.Profiles[0])
	}

	// Verify concurrent batch device status lookup returns 10 of 13
	statuses := profiles.FetchProfileStatuses([]string{impRes.Profiles[0].ID})
	gotSt, ok := statuses[impRes.Profiles[0].ID]
	if !ok || !gotSt.Active || gotSt.BoundDevices != 10 || gotSt.MaxDevices != 13 || !gotSt.IsCurrentBound {
		t.Fatalf("unexpected batch profile device status: ok=%v st=%+v", ok, gotSt)
	}

	// 2. Fallback to Profile-Title header + JSON trafficUsedMb/trafficLimitMb when Subscription-Userinfo absent
	subFallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Profile-Title", "base64:RGFya2JpdCBWUE4=")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"trafficLimitMb": 2048.0,
			"trafficUsedMb":  512.0,
			"profiles": []map[string]any{
				{"name": "NL", "peer": "198.51.100.2:56000", "password": "pw2", "hashes": []string{"hA", "hB"}},
			},
		})
	}))
	defer subFallback.Close()

	imp2, err := profiles.ImportSubscription(subFallback.URL+"/alt.json", "")
	if err != nil || len(imp2.Profiles) != 1 || len(imp2.Profiles[0].Hashes) != 2 {
		t.Fatalf("fallback import failed: res=%+v err=%v", imp2, err)
	}
	subs2 := profiles.ListSubscriptions()
	if subs2[1].Name != "Darkbit VPN" || subs2[1].DownloadBytes != 512*1024*1024 || subs2[1].TotalBytes != 2048*1024*1024 {
		t.Fatalf("expected Profile-Title decode & MB fallback bytes, got %+v", subs2[1])
	}
}

func TestGoDNSPresetsValidationAndDescriptions(t *testing.T) {
	setupTempAppData(t)
	settings := NewSettingsService()
	base := settings.GetSettings()

	valid := []string{
		"operator", "system", "yandex", "cloudflare", "google", "adguard", "quad9",
		"doh-yandex", "doh-cloudflare", "doh-google", "doh-adguard", "doh-quad9",
		"custom:9.9.9.9, 1.1.1.1:5353",
		"doh:https://dns.google/dns-query",
		"https://cloudflare-dns.com/dns-query",
		"1.2.3.4",
	}
	for _, v := range valid {
		cand := base
		cand.GoDNS = v
		if _, err := settings.SaveSettings(cand); err != nil {
			t.Fatalf("expected valid GoDNS %q, got err=%v", v, err)
		}
	}

	invalid := []string{"", "unknown-preset", "custom:", "custom:not-an-ip", "doh:", "doh:http://insecure.example"}
	for _, v := range invalid {
		cand := base
		cand.GoDNS = v
		if _, err := settings.SaveSettings(cand); err == nil {
			t.Fatalf("expected validation error for invalid GoDNS %q", v)
		}
	}

	diag := NewDiagnosticsService(settings, nil)
	badProbe := diag.ProbeDNS("custom:", nil)
	if badProbe.Error == "" {
		t.Fatal("expected ProbeDNS error for empty custom: value")
	}
}

func TestTunnelDNSLeakPreventionAndCustomOverride(t *testing.T) {
	for _, leaked := range []string{"77.88.0.0/18", "8.8.8.0/24", "1.1.1.0/24"} {
		for _, cidr := range vkBaseExcludeCIDRs {
			if cidr == leaked {
				t.Fatalf("vkBaseExcludeCIDRs must not exclude %s globally (causes OS-wide tunnel DNS leak)", leaked)
			}
		}
	}

	if got := resolveTunnelDNSList("8.8.8.8, 1.1.1.1", ""); !reflect.DeepEqual(got, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("expected server DNS list preserved when customDns empty, got %v", got)
	}
	if got := resolveTunnelDNSList("8.8.8.8", "9.9.9.9, 149.112.112.112, 9.9.9.9"); !reflect.DeepEqual(got, []string{"9.9.9.9", "149.112.112.112"}) {
		t.Fatalf("expected deduplicated customDns override, got %v", got)
	}
	if got := resolveTunnelDNSList("", ""); !reflect.DeepEqual(got, []string{"1.1.1.1", "1.0.0.1"}) {
		t.Fatalf("expected default fallback DNS when both empty, got %v", got)
	}

	merged := mergeDNSLists([]string{"192.168.1.1", "77.88.8.8"}, []string{"77.88.8.8", "1.1.1.1", ""})
	if !reflect.DeepEqual(merged, []string{"192.168.1.1", "77.88.8.8", "1.1.1.1"}) {
		t.Fatalf("mergeDNSLists mismatch: %v", merged)
	}
}

func TestVerboseLogsAndAutoScrollPersistence(t *testing.T) {
	setupTempAppData(t)
	defer core.SetVerboseLogging(false)

	svc := NewSettingsService()
	initial := svc.GetSettings()
	if initial.VerboseLogs {
		t.Fatal("VerboseLogs must be false by default")
	}
	if !initial.LogsAutoScroll {
		t.Fatal("LogsAutoScroll must be true by default")
	}
	if core.IsVerboseLogging() {
		t.Fatal("core verbose logging should be false on default load")
	}

	// Legacy settings JSON without logsAutoScroll must still default LogsAutoScroll=true
	legacy, err := strictDecodeSettingsBytes([]byte(`{"theme":"dark","language":"en"}`))
	if err != nil {
		t.Fatalf("strictDecodeSettingsBytes failed: %v", err)
	}
	if !legacy.LogsAutoScroll || legacy.VerboseLogs {
		t.Fatalf("unexpected legacy defaults: logsAutoScroll=%v verboseLogs=%v", legacy.LogsAutoScroll, legacy.VerboseLogs)
	}

	// Update log preferences and confirm persistence across fresh service instance
	if _, err := svc.SetLogPreferences(true, false); err != nil {
		t.Fatalf("SetLogPreferences failed: %v", err)
	}
	if !core.IsVerboseLogging() {
		t.Fatal("expected core.IsVerboseLogging() to flip true immediately")
	}

	svc2 := NewSettingsService()
	reloaded := svc2.GetSettings()
	if !reloaded.VerboseLogs || reloaded.LogsAutoScroll {
		t.Fatalf("expected persisted verboseLogs=true, logsAutoScroll=false, got %+v", reloaded)
	}

	// TunnelService.AppendLog normalizes verbose traces strictly to INFO, WARNING, ERROR with zero [DEBUG] tags
	tun := NewTunnelService(svc2, nil, nil)
	core.SetVerboseLogSink(func(level, msg string) {
		tun.AppendLog(level, msg)
	})
	defer func() {
		core.SetVerboseLogSink(nil)
		SetAppLogSink(nil)
	}()

	tun.ClearLogs()
	core.DebugLogf("[DNS] trace detail")
	core.VerboseErrorf("[DNS] query timed out")
	_ = IsAutoStartEnabled()

	logs := tun.GetLogs()
	if len(logs) < 3 {
		t.Fatalf("expected at least 3 captured logs, got %+v", logs)
	}
	if logs[0].Level != "INFO" || strings.Contains(logs[0].Message, "[DEBUG]") {
		t.Fatalf("expected INFO level without [DEBUG] tag for DebugLogf trace, got %+v", logs[0])
	}
	if logs[1].Level != "ERROR" {
		t.Fatalf("expected ERROR level for VerboseErrorf so ERROR filter shows it, got %+v", logs[1])
	}
	if logs[2].Level == "ERROR" || strings.Contains(logs[2].Message, "cannot find the file") {
		t.Fatalf("IsAutoStartEnabled must not log missing scheduled task as ERROR, got %+v", logs[2])
	}

	// Reset restores VerboseLogs=false and LogsAutoScroll=true
	reset, err := svc2.ResetSettings()
	if err != nil {
		t.Fatalf("ResetSettings failed: %v", err)
	}
	if reset.VerboseLogs || !reset.LogsAutoScroll || core.IsVerboseLogging() {
		t.Fatalf("unexpected state after ResetSettings: %+v coreVerbose=%v", reset, core.IsVerboseLogging())
	}
}

func TestRAMOnlyLoggingAndDebugShutdownFlush(t *testing.T) {
	setupTempAppData(t)
	defer func() {
		core.SetVerboseLogging(false)
		core.SetVerboseLogSink(nil)
		SetAppLogSink(nil)
	}()

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	auth := NewAuthService(settings)
	tun := NewTunnelService(settings, profiles, auth)

	// 1. When Debug is OFF: logs live strictly in RAM and shutdown writes NOTHING to disk (SSD-safe).
	prof, err := profiles.SaveProfile(Profile{
		Name:       "DE-Test",
		ServerAddr: "127.0.0.1:56000",
		Password:   "supersecret",
		Hashes:     []string{"h1"},
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	if err := profiles.SetActiveProfile(prof.ID); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}
	st := settings.GetSettings()
	st.Language = "ru"
	if _, err := settings.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings language: %v", err)
	}

	ramLogs := tun.GetLogs()
	if len(ramLogs) < 3 {
		t.Fatalf("expected startup/profile/settings logs in RAM, got %d", len(ramLogs))
	}
	for _, entry := range ramLogs {
		if entry.Level != "INFO" && entry.Level != "WARNING" && entry.Level != "ERROR" {
			t.Fatalf("invalid log level %q in %+v (only INFO/WARNING/ERROR allowed)", entry.Level, entry)
		}
		if strings.Contains(entry.Message, "[DEBUG]") {
			t.Fatalf("unexpected [DEBUG] tag in log message: %q", entry.Message)
		}
	}

	logsDir := filepath.Join(ConfigDir(), "logs")
	if flushedPath, err := tun.FlushDebugLogsOnShutdown(); err != nil || flushedPath != "" {
		t.Fatalf("expected no log file flush when Debug is OFF, got path=%q err=%v", flushedPath, err)
	}
	if _, err := os.Stat(logsDir); !os.IsNotExist(err) {
		t.Fatalf("expected logs directory NOT to be created when Debug is OFF, stat err=%v", err)
	}

	// 2. When Debug is ON: logs STILL remain in RAM until shutdown, then flush synchronously on shutdown
	// to a file named with the write date/time (DD-MM-YYYY_HH-MM).
	if _, err := settings.SetLogPreferences(true, true); err != nil {
		t.Fatalf("SetLogPreferences(true, true): %v", err)
	}
	core.DebugLogf("[DNS] trace query login.vk.ru -> 1.2.3.4 pass=topsecret")

	if _, err := os.Stat(logsDir); !os.IsNotExist(err) {
		t.Fatalf("expected no log files written before shutdown even when Debug is ON, stat err=%v", err)
	}

	flushedPath, err := tun.FlushDebugLogsOnShutdown()
	if err != nil {
		t.Fatalf("FlushDebugLogsOnShutdown failed: %v", err)
	}
	if flushedPath == "" {
		t.Fatal("expected non-empty log file path when Debug is ON")
	}
	expectedPrefix := fmt.Sprintf("betterpwdtt-%s.log", time.Now().Format("02-01-2006_15-04"))
	if filepath.Base(flushedPath) != expectedPrefix {
		// Edge tolerance if minute rolled during test check
		altPrefix := fmt.Sprintf("betterpwdtt-%s.log", time.Now().Add(-time.Minute).Format("02-01-2006_15-04"))
		if filepath.Base(flushedPath) != altPrefix {
			t.Fatalf("unexpected log filename %q; want %q", filepath.Base(flushedPath), expectedPrefix)
		}
	}

	raw, err := os.ReadFile(flushedPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", flushedPath, err)
	}
	body := string(raw)
	if strings.Contains(body, "[DEBUG]") {
		t.Fatalf("flushed log file must not contain [DEBUG] tags: %s", body)
	}
	if strings.Contains(body, "topsecret") || strings.Contains(body, "supersecret") {
		t.Fatalf("flushed log file must redact secrets: %s", body)
	}
	if !strings.Contains(body, `language="en"->"ru"`) || !strings.Contains(body, `Selected server profile "DE-Test"`) {
		t.Fatalf("expected language switch and profile selection audit logs in flushed file, got:\n%s", body)
	}

	// Flushing again with no new logs is a clean no-op without duplicating lines.
	flushedAgain, err := tun.FlushDebugLogsOnShutdown()
	if err != nil || flushedAgain != "" {
		t.Fatalf("expected second flush with no new entries to be no-op, got path=%q err=%v", flushedAgain, err)
	}
}

func TestEnsureLogsDirCreatesDirectoryOnDemand(t *testing.T) {
	setupTempAppData(t)

	if _, err := EnsureAppDirs(); err != nil {
		t.Fatalf("EnsureAppDirs: %v", err)
	}
	wantDir := LogsDir()
	if _, err := os.Stat(wantDir); !os.IsNotExist(err) {
		t.Fatalf("expected logs dir %s not to exist until requested, stat err=%v", wantDir, err)
	}

	gotDir, err := EnsureLogsDir()
	if err != nil {
		t.Fatalf("EnsureLogsDir: %v", err)
	}
	if gotDir != wantDir {
		t.Fatalf("EnsureLogsDir = %q, want %q", gotDir, wantDir)
	}
	info, err := os.Stat(gotDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected created directory at %s, info=%v err=%v", gotDir, info, err)
	}
}

func TestResolveEffectiveProfileConfig(t *testing.T) {
	baseSt := DefaultSettings()
	if baseSt.Workers != 18 || baseSt.AccountPerHash != 8 {
		t.Fatalf("expected qWDTT defaults workers=18 accountPerHash=8, got workers=%d accountPerHash=%d", baseSt.Workers, baseSt.AccountPerHash)
	}

	// Profile overrides (mode, obfs, noDTLS) must enforce server instructions while keeping user threads
	st := baseSt
	st.Workers = 27
	st.Mode = "vpn"
	st.ObfsMode = "audio"
	st.NoDTLS = false
	prof := Profile{
		ModeOverride:   "rawtun",
		ObfsOverride:   "video",
		NoDTLSOverride: "true",
		Workers:        16,
		Hashes:         []string{"h1"},
	}
	mode, obfs, noDTLS, workers := resolveEffectiveProfileConfig(st, prof)
	if mode != "rawtun" || obfs != "video" || !noDTLS || workers != 27 {
		t.Fatalf("unexpected resolved config: mode=%s obfs=%s noDTLS=%v workers=%d", mode, obfs, noDTLS, workers)
	}

	// Account mode respects AccountPerHash (capped at 9 per call) across 1 or more hashes
	st.VkAuthMode = "account"
	st.AccountPerHash = 8
	_, _, _, accWorkers1 := resolveEffectiveProfileConfig(st, prof)
	if accWorkers1 != 8 {
		t.Fatalf("expected 8 workers for 1 call in account mode, got %d", accWorkers1)
	}

	st.AccountPerHash = 14
	_, _, _, accWorkersCap := resolveEffectiveProfileConfig(st, prof)
	if accWorkersCap != 9 {
		t.Fatalf("expected max 9 workers per call in account mode, got %d", accWorkersCap)
	}

	prof.Hashes = []string{"h1", "h2"}
	st.AccountPerHash = 8
	_, _, _, accWorkers2 := resolveEffectiveProfileConfig(st, prof)
	if accWorkers2 != 16 {
		t.Fatalf("expected 16 workers across 2 hashes in account mode, got %d", accWorkers2)
	}
}

func TestSettingsUnlockedWhileConnectedAndPendingReconnectTracking(t *testing.T) {
	setupTempAppData(t)
	t.Cleanup(func() { core.SetLogLanguage("en") })

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	defer profiles.StopAutoUpdate()
	tun := NewTunnelService(settings, profiles, nil)

	profA, err := profiles.SaveProfile(Profile{
		Name:       "Germany",
		GroupID:    "default",
		ServerAddr: "de.example.com:56000",
		Password:   "pw-de",
		Workers:    18,
	})
	if err != nil {
		t.Fatalf("SaveProfile A: %v", err)
	}
	profB, err := profiles.SaveProfile(Profile{
		Name:       "Finland",
		GroupID:    "default",
		ServerAddr: "fi.example.com:56000",
		Password:   "pw-fi",
		Workers:    18,
	})
	if err != nil {
		t.Fatalf("SaveProfile B: %v", err)
	}
	_ = settings.SetActiveSelection(profA.ID, profA.GroupID)
	baseSt := settings.GetSettings()

	// Simulate an active connected tunnel running on an immutable snapshot of profA + baseSt.
	tun.mu.Lock()
	tun.status = TunnelStatus{
		State:       "connected",
		ProfileID:   profA.ID,
		ProfileName: profA.Name,
		ServerAddr:  profA.ServerAddr,
		Mode:        baseSt.Mode,
	}
	tun.hasSessionSnapshot = true
	tun.runningProfile = cloneProfile(profA)
	tun.runningSettings = cloneSettings(baseSt)
	tun.mu.Unlock()

	// 1. Non-tunnel settings save immediately while connected and do NOT trigger PendingReconnect.
	nonTunnel := settings.GetSettings()
	nonTunnel.Theme = "light"
	nonTunnel.Language = "ru"
	nonTunnel.SubAutoUpdateIntervalHours = 6
	nonTunnel.AutoRecoverDeadTunnel = false
	if _, err := settings.SaveSettings(nonTunnel); err != nil {
		t.Fatalf("SaveSettings non-tunnel while connected failed: %v", err)
	}
	if _, err := settings.SetLogPreferences(true, false); err != nil {
		t.Fatalf("SetLogPreferences while connected failed: %v", err)
	}
	if st := tun.GetStatus(); st.PendingReconnect {
		t.Fatalf("non-tunnel settings should NOT set PendingReconnect=true, got %+v", st)
	}

	// 2. Tunnel / routing settings save immediately while connected, keep runningSettings snapshot untouched,
	//    and flag PendingReconnect=true so user knows changes apply on next reconnect.
	next := settings.GetSettings()
	next.TurnTransport = "udp"
	next.Workers = 27
	next.BypassMode = "exclude"
	next.BypassRuGeoIP = true
	saved, err := settings.SaveSettings(next)
	if err != nil {
		t.Fatalf("SaveSettings tunnel setting while connected failed: %v", err)
	}
	if saved.TurnTransport != "udp" || saved.Workers != 27 || !saved.BypassRuGeoIP {
		t.Fatalf("unexpected saved settings: %+v", saved)
	}
	tun.mu.Lock()
	snapTransport := tun.runningSettings.TurnTransport
	snapWorkers := tun.runningSettings.Workers
	tun.mu.Unlock()
	if snapTransport != "tcp" || snapWorkers != 18 {
		t.Fatalf("live tunnel snapshot was mutated! got transport=%q workers=%d", snapTransport, snapWorkers)
	}
	if st := tun.GetStatus(); !st.PendingReconnect {
		t.Fatalf("expected PendingReconnect=true after editing tunnel/routing settings while connected")
	}

	// 3. Reverting tunnel/routing settings back to the running snapshot clears PendingReconnect.
	revert := settings.GetSettings()
	revert.TurnTransport = baseSt.TurnTransport
	revert.Workers = baseSt.Workers
	revert.BypassMode = baseSt.BypassMode
	revert.BypassRuGeoIP = baseSt.BypassRuGeoIP
	if _, err := settings.SaveSettings(revert); err != nil {
		t.Fatalf("SaveSettings revert failed: %v", err)
	}
	if st := tun.GetStatus(); st.PendingReconnect {
		t.Fatalf("expected PendingReconnect=false after reverting tunnel settings to match running snapshot")
	}

	// 4. Switching active profile or removing the running profile while connected succeeds cleanly
	//    and flags PendingReconnect=true without altering the running tunnel's ProfileID/snapshot.
	if err := settings.SetActiveSelection(profB.ID, profB.GroupID); err != nil {
		t.Fatalf("SetActiveSelection while connected failed: %v", err)
	}
	if st := tun.GetStatus(); !st.PendingReconnect || st.ProfileID != profA.ID {
		t.Fatalf("expected PendingReconnect=true while still running profA, got %+v", st)
	}
	if err := profiles.DeleteProfile(profA.ID); err != nil {
		t.Fatalf("DeleteProfile running server while connected failed: %v", err)
	}
	tun.mu.Lock()
	stillRunningAddr := tun.runningProfile.ServerAddr
	tun.mu.Unlock()
	if stillRunningAddr != "de.example.com:56000" {
		t.Fatalf("deleting running profile corrupted live session snapshot: %q", stillRunningAddr)
	}
}

func TestDiagnosticsLockedWhileTunnelActiveAndHashCheckLocalization(t *testing.T) {
	setupTempAppData(t)

	settings := NewSettingsService()
	profiles := NewProfilesService(settings)
	p, err := profiles.SaveProfile(Profile{
		Name:       "DE-Diag",
		ServerAddr: "127.0.0.1:56000",
		Password:   "pw",
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	diag := NewDiagnosticsService(settings, profiles)
	tun := NewTunnelService(settings, profiles, nil)

	for _, activeState := range []string{"connecting", "connected"} {
		tun.mu.Lock()
		tun.status.State = activeState
		tun.mu.Unlock()

		if _, err := diag.PingProfile(p.ID); err != errDiagLockedWhileActive {
			t.Fatalf("PingProfile while %s: got %v, want %v", activeState, err, errDiagLockedWhileActive)
		}
		if _, err := diag.PingAllProfiles(); err != errDiagLockedWhileActive {
			t.Fatalf("PingAllProfiles while %s: got %v, want %v", activeState, err, errDiagLockedWhileActive)
		}
		if _, err := diag.CheckHashes("abc123", "anonymous", "vkcalls", "auto"); err != errDiagLockedWhileActive {
			t.Fatalf("CheckHashes while %s: got %v, want %v", activeState, err, errDiagLockedWhileActive)
		}
		if res := diag.ProbeDNS("yandex", nil); res.Error != errDiagLockedWhileActive.Error() {
			t.Fatalf("ProbeDNS while %s: got err=%q, want %q", activeState, res.Error, errDiagLockedWhileActive.Error())
		}
		if err := diag.StartDiagnostics(p.ID); err != errDiagLockedWhileActive {
			t.Fatalf("StartDiagnostics while %s: got %v, want %v", activeState, err, errDiagLockedWhileActive)
		}
	}

	tun.mu.Lock()
	tun.status.State = "disconnected"
	tun.mu.Unlock()

	authEn := localizeHashCheckResult(core.HashCheckResult{Hash: "h1", Status: "auth"}, "anonymous", "en")
	if !strings.Contains(authEn.Message, "Anonymous calls are disabled by VK") {
		t.Fatalf("unexpected EN auth hash message: %q", authEn.Message)
	}
	authRu := localizeHashCheckResult(core.HashCheckResult{Hash: "h1", Status: "auth"}, "anonymous", "ru")
	if !strings.Contains(authRu.Message, "VK отключил анонимный вход") {
		t.Fatalf("unexpected RU auth hash message: %q", authRu.Message)
	}
}

func TestTargetEndpointResolutionAndPortDefaults(t *testing.T) {
	setupTempAppData(t)

	// 1. DefaultSettings uses qWDTT server ports (Direct 56002 UDP, Raw 56003 UDP).
	def := DefaultSettings()
	if def.DefaultDirectPort != 56002 || def.DefaultRawPort != 56003 {
		t.Fatalf("expected qWDTT defaults direct=56002 raw=56003, got direct=%d raw=%d", def.DefaultDirectPort, def.DefaultRawPort)
	}

	// 2. Legacy settings.json with swapped pre-v2.0.11 defaults (56003/56004) migrates silently to 56002/56003.
	if err := os.MkdirAll(ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	legacySt := def
	legacySt.SchemaVersion = 0
	legacySt.DefaultDirectPort = 56003
	legacySt.DefaultRawPort = 56004
	legacyBytes, err := json.MarshalIndent(legacySt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsFilePath(), legacyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	svcMigrated := NewSettingsService()
	migrated := svcMigrated.GetSettings()
	if migrated.DefaultDirectPort != 56002 || migrated.DefaultRawPort != 56003 || migrated.SchemaVersion != settingsSchemaVersion {
		t.Fatalf("legacy default ports did not migrate cleanly: %+v", migrated)
	}
	if warn := svcMigrated.ConsumeRecoveryWarning(); warn != "" {
		t.Fatalf("expected silent schema migration with no recovery warning, got %q", warn)
	}

	// Explicit custom ports or v3 settings must NOT be overwritten on reload.
	migrated.DefaultDirectPort = 56003
	migrated.DefaultRawPort = 56004
	savedCustom, err := svcMigrated.SaveSettings(migrated)
	if err != nil {
		t.Fatalf("SaveSettings custom ports: %v", err)
	}
	if savedCustom.DefaultDirectPort != 56003 || savedCustom.DefaultRawPort != 56004 {
		t.Fatalf("explicit v3 custom ports mutated: %+v", savedCustom)
	}
	svcReloaded := NewSettingsService()
	if reloaded := svcReloaded.GetSettings(); reloaded.DefaultDirectPort != 56003 || reloaded.DefaultRawPort != 56004 {
		t.Fatalf("reloaded custom ports unexpectedly changed: %+v", reloaded)
	}

	// 3. Target endpoint resolution for subscription profiles without explicit DirectPort/RawPort.
	subProfile := Profile{
		Name:       "DE [SUB]",
		ServerAddr: "rtc-de.tehdom.info:56000",
		Password:   "pw",
		DirectPort: 0,
		RawPort:    0,
	}
	epDTLS := resolveTargetEndpoints(def, subProfile, "vpn", false)
	if epDTLS.PeerAddr != "rtc-de.tehdom.info:56000" || epDTLS.Listener != "dtls" {
		t.Fatalf("unexpected DTLS endpoint: %+v", epDTLS)
	}
	epDirect := resolveTargetEndpoints(def, subProfile, "vpn", true)
	if epDirect.PeerAddr != "rtc-de.tehdom.info:56002" || epDirect.Listener != "direct" || epDirect.PortSource != "settings" {
		t.Fatalf("unexpected Direct endpoint from defaults: %+v", epDirect)
	}
	epSocksDirect := resolveTargetEndpoints(def, subProfile, "socks", true)
	if epSocksDirect.PeerAddr != "rtc-de.tehdom.info:56002" || epSocksDirect.Listener != "direct" {
		t.Fatalf("unexpected SOCKS Direct endpoint: %+v", epSocksDirect)
	}
	epRaw := resolveTargetEndpoints(def, subProfile, "rawtun", false)
	if epRaw.PeerAddr != "rtc-de.tehdom.info:56003" || epRaw.Listener != "raw" || epRaw.PortSource != "settings" {
		t.Fatalf("unexpected Raw-IP endpoint from defaults: %+v", epRaw)
	}
	if ports := epRaw.diagPortsMap(); ports["dtls"] != 56000 || ports["direct"] != 56002 || ports["raw"] != 56003 {
		t.Fatalf("unexpected diagPortsMap: %+v", ports)
	}

	// Custom Settings override falls back when profile omits ports; profile override wins over Settings.
	customSt := def
	customSt.DefaultDirectPort = 56022
	customSt.DefaultRawPort = 56033
	if ep := resolveTargetEndpoints(customSt, subProfile, "vpn", true); ep.PeerAddr != "rtc-de.tehdom.info:56022" {
		t.Fatalf("expected Settings DefaultDirectPort 56022, got %+v", ep)
	}
	if ep := resolveTargetEndpoints(customSt, subProfile, "rawtun", true); ep.PeerAddr != "rtc-de.tehdom.info:56033" {
		t.Fatalf("expected Settings DefaultRawPort 56033, got %+v", ep)
	}
	overrideProf := subProfile
	overrideProf.DirectPort = 56112
	overrideProf.RawPort = 56113
	if ep := resolveTargetEndpoints(customSt, overrideProf, "vpn", true); ep.PeerAddr != "rtc-de.tehdom.info:56112" || ep.PortSource != "profile" {
		t.Fatalf("expected profile DirectPort 56112 to win, got %+v", ep)
	}
	if ep := resolveTargetEndpoints(customSt, overrideProf, "rawtun", false); ep.PeerAddr != "rtc-de.tehdom.info:56113" || ep.PortSource != "profile" {
		t.Fatalf("expected profile RawPort 56113 to win, got %+v", ep)
	}

	// IPv6 bracket handling
	v6Prof := subProfile
	v6Prof.ServerAddr = "[2001:db8::1]:56010"
	if ep := resolveTargetEndpoints(def, v6Prof, "rawtun", true); ep.PeerAddr != "[2001:db8::1]:56003" || ep.DTLSAddr != "[2001:db8::1]:56010" {
		t.Fatalf("unexpected IPv6 resolved endpoint: %+v", ep)
	}

	// 4. Subscription/JSON snake_case port parsing & preserving custom overrides on refresh.
	payload := `{
	  "subscriptionName": "CustomPortsSub",
	  "raw_port": 56203,
	  "profiles": [
	    {"name": "DE", "peer": "203.0.113.10", "dtls_port": 56010, "direct_port": 56202, "password": "pw1"},
	    {"name": "NL", "peer": "203.0.113.11:56000", "password": "pw2"}
	  ]
	}`
	parsed, err := ParseImportPayload(payload, "default")
	if err != nil || len(parsed) != 2 {
		t.Fatalf("ParseImportPayload failed: len=%d err=%v", len(parsed), err)
	}
	if parsed[0].ServerAddr != "203.0.113.10:56010" || parsed[0].DirectPort != 56202 || parsed[0].RawPort != 56203 {
		t.Fatalf("unexpected parsed[0] ports: %+v", parsed[0])
	}
	if parsed[1].RawPort != 56203 || parsed[1].DirectPort != 0 {
		t.Fatalf("expected parsed[1] to inherit root raw_port=56203 and directPort=0, got %+v", parsed[1])
	}

	profSvc := NewProfilesService(NewSettingsService())
	savedRes := profSvc.upsertImportedProfiles([]Profile{{
		Name:       "NL",
		GroupID:    "default",
		ServerAddr: "203.0.113.11:56000",
		Password:   "pw2",
	}}, "default", "sub-1")
	if len(savedRes.Profiles) != 1 {
		t.Fatalf("expected 1 imported profile, got %d", len(savedRes.Profiles))
	}
	edited := savedRes.Profiles[0]
	edited.DirectPort = 56442
	edited.RawPort = 56443
	edited.ModeOverride = "rawtun"
	if _, err := profSvc.SaveProfile(edited); err != nil {
		t.Fatal(err)
	}
	// Refresh subscription without explicit directPort/rawPort/modeOverride: must preserve user edits.
	refreshed := profSvc.upsertImportedProfiles([]Profile{{
		Name:       "NL",
		GroupID:    "default",
		ServerAddr: "203.0.113.11:56000",
		Password:   "pw2",
	}}, "default", "sub-1")
	if got := refreshed.Profiles[0]; got.DirectPort != 56442 || got.RawPort != 56443 || got.ModeOverride != "rawtun" {
		t.Fatalf("subscription refresh erased user-customized ports/overrides: %+v", got)
	}
}

func TestRedactSecretsPreservesBypassAll(t *testing.T) {
	in := "[TUNNEL] mode=vpn bypass=all socksPass=mysecret pass=secret123"
	got := redactSecrets(in)
	if !strings.Contains(got, "bypass=all") {
		t.Fatalf("redactSecrets corrupted bypass=all: %s", got)
	}
	if strings.Contains(got, "mysecret") || strings.Contains(got, "secret123") {
		t.Fatalf("redactSecrets leaked password: %s", got)
	}
}

func TestHeadlessCLIAndConfigResolution(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	_, _ = EnsureAppDirs()

	if !ShouldRunHeadless([]string{"--cmd", "--listen", "127.0.0.1:1080"}) {
		t.Fatal("expected --cmd to trigger headless mode")
	}
	if !ShouldRunHeadless([]string{"cmd", "--profile", "Test"}) {
		t.Fatal("expected cmd subcommand to trigger headless mode")
	}
	if ShouldRunHeadless([]string{"qwdtt://example"}) {
		t.Fatal("deep link URI must not trigger headless mode")
	}

	stSvc := NewSettingsService()
	profSvc := NewProfilesService(stSvc)
	saved, err := profSvc.SaveProfile(Profile{
		Name:       "CLI Test Server",
		ServerAddr: "198.51.100.42:56000",
		Password:   "cli-pass",
		DirectPort: 56202,
		RawPort:    56203,
		Workers:    9,
	})
	if err != nil {
		t.Fatal(err)
	}

	var listOut, listErr bytes.Buffer
	if code := RunHeadlessCLI([]string{"--list-profiles"}, &listOut, &listErr); code != 0 {
		t.Fatalf("--list-profiles failed (%d): %s", code, listErr.String())
	}
	if !strings.Contains(listOut.String(), "CLI Test Server") || strings.Contains(listOut.String(), "cli-pass") {
		t.Fatalf("unexpected --list-profiles output: %q", listOut.String())
	}

	opts, err := parseHeadlessArgs([]string{"--cmd", "--profile", "CLI Test Server", "--listen", "127.0.0.1:19080", "--no-dtls", "--workers", "18"}, &listErr)
	if err != nil {
		t.Fatalf("parseHeadlessArgs failed: %v", err)
	}
	sel, err := selectCLIProfile(profSvc, stSvc.GetSettings(), opts)
	if err != nil {
		t.Fatalf("selectCLIProfile failed: %v", err)
	}
	cfg, ep, _ := resolveHeadlessRunConfig(stSvc.GetSettings(), sel, opts)
	if cfg.Mode != "socks" || cfg.SocksAddr != "127.0.0.1:19080" || !cfg.NoDTLS || cfg.Workers != 18 {
		t.Fatalf("unexpected resolved CLI config: %+v", cfg)
	}
	if ep.PeerAddr != "198.51.100.42:56202" || ep.Listener != "direct" {
		t.Fatalf("expected no-dtls directPort=56202 from profile %s, got %+v", saved.ID, ep)
	}
}

func TestDeployScriptSelectionLanguageAndFallback(t *testing.T) {
	enScript := string(deployassets.DeployScriptForLanguage("en"))
	ruScript := string(deployassets.DeployScriptForLanguage("ru"))
	fallbackEmpty := string(deployassets.DeployScriptForLanguage(""))
	fallbackOther := string(deployassets.DeployScriptForLanguage("fr"))

	if !strings.Contains(enScript, "Installing base dependencies") || !strings.Contains(enScript, "WDTT_DEPLOY_OK") {
		t.Fatal("expected English deploy script markers")
	}
	for _, r := range enScript {
		if r >= 0x0400 && r <= 0x04FF {
			t.Fatalf("unexpected Cyrillic character %q in English deploy script", r)
		}
	}
	if !strings.Contains(ruScript, "Установка базовых зависимостей") || !strings.Contains(ruScript, "WDTT_DEPLOY_OK") {
		t.Fatal("expected Russian deploy script markers")
	}
	if fallbackEmpty != enScript || fallbackOther != enScript {
		t.Fatal("expected empty/unknown language to fall back to English deploy script")
	}

	t.Setenv("APPDATA", t.TempDir())
	_, _ = EnsureAppDirs()
	stSvc := NewSettingsService()
	profSvc := NewProfilesService(stSvc)
	srvSvc := NewServersService(stSvc, profSvc)
	if got := srvSvc.deployLanguage(); got != "en" {
		t.Fatalf("expected default deployLanguage=en, got %q", got)
	}
	st := stSvc.GetSettings()
	st.Language = "ru"
	if _, err := stSvc.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	if got := srvSvc.deployLanguage(); got != "ru" {
		t.Fatalf("expected deployLanguage=ru after setting Language=ru, got %q", got)
	}
}

func TestConnectTimeoutSettingsAndAutoDisconnect(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	_, _ = EnsureAppDirs()

	if !DefaultSettings().ConnectTimeoutEnabled {
		t.Fatal("expected ConnectTimeoutEnabled to default to true")
	}

	// Legacy settings.json without connectTimeoutEnabled must keep true.
	legacyJSON := []byte(`{"language":"en","mode":"vpn","workers":16}`)
	if err := AtomicWrite(settingsFilePath(), legacyJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	stSvc := NewSettingsService()
	loaded := stSvc.GetSettings()
	if !loaded.ConnectTimeoutEnabled {
		t.Fatal("expected legacy settings without connectTimeoutEnabled to preserve default true")
	}

	// Test auto-disconnect when tunnel stays stuck in "connecting" state.
	profSvc := NewProfilesService(stSvc)
	tun := NewTunnelService(stSvc, profSvc, nil)
	tun.connectTimeout = 50 * time.Millisecond
	tun.mu.Lock()
	tun.connectAttemptID = 42
	tun.status = TunnelStatus{
		State:       "connecting",
		ProfileName: "StuckWGNoDTLS",
		Mode:        "vpn",
		ServerAddr:  "203.0.113.99:56002",
	}
	tun.connectTimer = time.AfterFunc(tun.connectTimeout, func() {
		tun.handleConnectTimeout(42, tun.connectTimeout)
	})
	tun.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := tun.GetStatus()
		if st.State == "error" {
			if !strings.Contains(st.Error, "timed out") {
				t.Fatalf("expected timeout error message, got %q", st.Error)
			}
			// Also verify markConnected stops a pending timer cleanly.
			tun.mu.Lock()
			tun.connectAttemptID = 43
			tun.status = TunnelStatus{State: "connecting", ProfileName: "Healthy", Mode: "vpn", ServerAddr: "203.0.113.99:56000"}
			tun.connectTimer = time.AfterFunc(100*time.Millisecond, func() {
				tun.handleConnectTimeout(43, 100*time.Millisecond)
			})
			tun.mu.Unlock()
			tun.markConnected()
			time.Sleep(140 * time.Millisecond)
			if final := tun.GetStatus(); final.State != "connected" {
				t.Fatalf("expected markConnected to cancel timeout timer and stay connected, got %+v", final)
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for auto-disconnect; final state=%+v", tun.GetStatus())
}

func TestRefreshAllSubscriptionsSequentialAndPartialFailure(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	_, _ = EnsureAppDirs()
	stSvc := NewSettingsService()
	profSvc := NewProfilesService(stSvc)

	emptyRes, err := profSvc.RefreshAllSubscriptions()
	if err != nil || emptyRes.Added != 0 || emptyRes.Updated != 0 {
		t.Fatalf("expected clean empty result with 0 subs, got (%+v, %v)", emptyRes, err)
	}

	var mode atomicInt32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/fail") && mode.Load() == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		name := "Good-1"
		port := 56000
		if strings.HasPrefix(r.URL.Path, "/fail") {
			name = "Sub2-Node"
			port = 56010
		}
		payload, _ := json.Marshal([]map[string]any{{
			"name":     name,
			"peer":     fmt.Sprintf("198.51.100.10:%d", port),
			"password": "sub-pass",
		}})
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	if _, err := profSvc.ImportSubscription(srv.URL+"/ok.json", "Sub OK"); err != nil {
		t.Fatal(err)
	}
	if _, err := profSvc.ImportSubscription(srv.URL+"/fail.json", "Sub Flaky"); err != nil {
		t.Fatal(err)
	}

	resAll, err := profSvc.RefreshAllSubscriptions()
	if err != nil {
		t.Fatalf("expected both subscriptions to refresh cleanly, got %v", err)
	}
	if resAll.Updated < 2 {
		t.Fatalf("expected >= 2 updated profiles across both feeds, got %+v", resAll)
	}

	// Partial failure still aggregates working feeds and returns descriptive error.
	mode.Store(1)
	resPartial, errPartial := profSvc.RefreshAllSubscriptions()
	if errPartial == nil {
		t.Fatal("expected aggregate error when one subscription returns HTTP 500")
	}
	if resPartial.Updated < 1 || resPartial.Error == "" {
		t.Fatalf("expected working feed updates to be preserved alongside error, got %+v", resPartial)
	}
}

type atomicInt32 struct {
	mu  sync.Mutex
	val int32
}

func (a *atomicInt32) Load() int32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.val
}

func (a *atomicInt32) Store(v int32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.val = v
}

func TestSSHDeploySanitizationRunnerScriptAndErrorSummary(t *testing.T) {
	if got := sanitizeDeployDNS("1.1.1.1, 8.8.8.8", "9.9.9.9"); got != "1.1.1.1,8.8.8.8,9.9.9.9" {
		t.Fatalf("unexpected sanitized DNS: %q", got)
	}
	if got := sanitizeDeployDNS("", " "); got != "1.1.1.1,1.0.0.1" {
		t.Fatalf("expected default DNS fallback, got %q", got)
	}
	if got := string(normalizeUnixLF([]byte("a\r\nb\r\n"))); got != "a\nb\n" {
		t.Fatalf("expected CRLF stripped to LF, got %q", got)
	}

	if got := sshRootScriptFileCommand("root", "/tmp/wdtt-stage-abc/run.sh"); got != "bash /tmp/wdtt-stage-abc/run.sh" {
		t.Fatalf("root script cmd should have zero nested quotes, got %q", got)
	}
	if got := sshRootScriptFileCommand(" ubuntu ", "/tmp/wdtt-stage-abc/run.sh"); got != "sudo -S -p '' bash /tmp/wdtt-stage-abc/run.sh" {
		t.Fatalf("non-root script cmd mismatch: %q", got)
	}

	mKey := ManagedServer{SSHUseKey: true, SSHKeyPassphrase: "sudo-secret"}
	if mKey.effectiveSudoPass() != "sudo-secret" {
		t.Fatalf("expected key passphrase fallback for sudo, got %q", mKey.effectiveSudoPass())
	}

	runner := string(buildDeployRunnerScript("/tmp/wdtt-stage-test", "", true, [][2]string{
		{"WDTT_DNS_SERVERS", "1.1.1.1,8.8.8.8"},
		{"WDTT_DTLS_PORT", "56000"},
	}))
	if strings.Contains(runner, "\r") {
		t.Fatal("runner script must not contain CR bytes")
	}
	for _, want := range []string{
		`#!/usr/bin/env bash`,
		`export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"`,
		`mv -f "$STAGE/deploy.sh" /tmp/deploy.sh`,
		`export WDTT_DNS_SERVERS='1.1.1.1,8.8.8.8'`,
		`bash /tmp/deploy.sh`,
	} {
		if !strings.Contains(runner, want) {
			t.Fatalf("runner script missing %q:\n%s", want, runner)
		}
	}

	core.SetLogLanguage("en")
	dnsErr := formatSSHDialError("ex3.alexhost31.ru", fmt.Errorf("dial tcp: lookup ex3.alexhost31.ru: i/o timeout"))
	if !strings.Contains(dnsErr.Error(), "DNS lookup failed") || !strings.Contains(dnsErr.Error(), "IPv4") {
		t.Fatalf("expected friendly DNS dial hint for hostname, got %q", dnsErr.Error())
	}
	ipErr := formatSSHDialError("203.0.113.10", fmt.Errorf("dial tcp 203.0.113.10:22: connectex: timeout"))
	if !strings.Contains(ipErr.Error(), "connectex") {
		t.Fatalf("expected raw IP dial error preserved, got %q", ipErr.Error())
	}

	tunErrMsg := summarizeDeployFailure("iptables ok\noperation not permitted", nil)
	if !strings.Contains(tunErrMsg, "TUN/TAP") {
		t.Fatalf("expected TUN/TAP diagnostic hint, got %q", tunErrMsg)
	}
	status2Msg := summarizeDeployFailure("[►] Checking...\n[✗] Unsupported distribution: alpine", fmt.Errorf("Process exited with status 2"))
	if !strings.Contains(status2Msg, "Unsupported distribution: alpine") {
		t.Fatalf("expected error detail preserved alongside exit status, got %q", status2Msg)
	}

	var logged []string
	SetAppLogSink(func(level, msg string) {
		logged = append(logged, level+":"+msg)
	})
	defer SetAppLogSink(nil)
	srvSvc := NewServersService(nil, nil)
	srvSvc.emitDeployLog("srv-1", "OS: Ubuntu 24.04")
	if len(logged) != 1 || !strings.Contains(logged[0], "[SERVERS] [DEPLOY:srv-1] OS: Ubuntu 24.04") {
		t.Fatalf("expected deploy line mirrored into AppLog, got %v", logged)
	}
}

func TestSubscriptionRefreshPrunesRemovedServersUpdatesAndFixesActiveProfile(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)

	manual, err := profSvc.SaveProfile(Profile{
		Name:       "Manual-Local",
		GroupID:    "default",
		ServerAddr: "198.51.100.10:56000",
		Password:   "pw-manual",
		Hashes:     []string{"manualhash"},
		Workers:    8,
	})
	if err != nil {
		t.Fatalf("SaveProfile manual: %v", err)
	}

	var mu sync.Mutex
	httpStatus := http.StatusOK
	feedBody := `{
		"subscriptionName": "DarkBit VPN",
		"version": 1,
		"profiles": [
			{"name":"Germany","peer":"rtc-de.example.com:56000","password":"pw-de","hashes":["h1"],"workersPerHash":16},
			{"name":"Netherlands","peer":"rtc-nl.example.com:56000","password":"pw-nl","hashes":["h1"],"workersPerHash":16},
			{"name":"Finland","peer":"rtc-fi.example.com:56000","password":"pw-fi","hashes":["h1"],"workersPerHash":16}
		]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := httpStatus
		body := feedBody
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	res1, err := profSvc.ImportSubscription(srv.URL+"/sub_wdtt.json", "")
	if err != nil {
		t.Fatalf("ImportSubscription phase1: %v", err)
	}
	if res1.Added != 3 || res1.Updated != 0 || res1.Removed != 0 || len(res1.Profiles) != 3 {
		t.Fatalf("unexpected phase1 import result: %+v", res1)
	}

	var nlID, fiID string
	for _, p := range profSvc.ListProfiles() {
		switch p.ServerAddr {
		case "rtc-nl.example.com:56000":
			nlID = p.ID
		case "rtc-fi.example.com:56000":
			fiID = p.ID
		}
	}
	if nlID == "" || fiID == "" {
		t.Fatalf("missing initial imported profiles: %+v", profSvc.ListProfiles())
	}
	if err := settingsSvc.SetActiveSelection(nlID, res1.GroupID); err != nil {
		t.Fatalf("SetActiveSelection nlID: %v", err)
	}

	// Update feed: remove Germany + old Netherlands, rotate Finland's password/settings, add Netherlands 1 + Latvia 1.
	mu.Lock()
	feedBody = `{
		"subscriptionName": "DarkBit VPN v2",
		"version": 1,
		"profiles": [
			{"name":"Finland Updated","peer":"rtc-fi.example.com:56000","password":"pw-fi-v2","hashes":["h1","h2"],"workersPerHash":24},
			{"name":"Netherlands 1","peer":"rtc-nl1.example.com:56000","password":"pw-nl1","hashes":["h1"],"workersPerHash":16},
			{"name":"Latvia 1","peer":"rtc-lv1.example.com:56000","password":"pw-lv1","hashes":["h1"],"workersPerHash":16}
		]
	}`
	mu.Unlock()

	res2, err := profSvc.RefreshAllSubscriptions()
	if err != nil {
		t.Fatalf("RefreshAllSubscriptions phase2: %v", err)
	}
	if res2.Added != 2 || res2.Updated != 1 || res2.Removed != 2 || len(res2.Profiles) != 3 {
		t.Fatalf("unexpected phase2 refresh result: %+v", res2)
	}

	all := profSvc.ListProfiles()
	if len(all) != 4 {
		t.Fatalf("expected 4 total profiles (1 manual + 3 synced), got %d: %+v", len(all), all)
	}

	var manualKept bool
	var subOrder []string
	var fiUpdated Profile
	for _, p := range all {
		if p.ID == manual.ID {
			manualKept = true
			continue
		}
		if p.ServerAddr == "rtc-de.example.com:56000" || p.ServerAddr == "rtc-nl.example.com:56000" {
			t.Fatalf("stale removed subscription server still present: %+v", p)
		}
		if p.GroupID != res1.GroupID {
			t.Fatalf("unexpected group profile found: %+v", p)
		}
		subOrder = append(subOrder, p.ServerAddr)
		if p.ServerAddr == "rtc-fi.example.com:56000" {
			fiUpdated = p
		}
	}
	if !manualKept {
		t.Fatal("manual default-group profile was unexpectedly removed")
	}
	wantOrder := []string{"rtc-fi.example.com:56000", "rtc-nl1.example.com:56000", "rtc-lv1.example.com:56000"}
	if !reflect.DeepEqual(subOrder, wantOrder) {
		t.Fatalf("subscription order mismatch: got %v want %v", subOrder, wantOrder)
	}
	if fiUpdated.ID != fiID || fiUpdated.Name != "Finland Updated" || fiUpdated.Password != "pw-fi-v2" || fiUpdated.Workers != 24 || len(fiUpdated.Hashes) != 2 {
		t.Fatalf("updated subscription profile did not retain ID or apply new settings: %+v (want id=%s)", fiUpdated, fiID)
	}

	// Active selection pointed to deleted NL; must move to surviving first subscription server.
	curActive := settingsSvc.GetSettings().ActiveProfileID
	if curActive == "" || curActive == nlID || curActive != fiID {
		t.Fatalf("expected active profile fallback away from deleted %q to %q, got %q", nlID, fiID, curActive)
	}

	// Group title should follow updated subscriptionName when user did not customize it.
	var groupName string
	for _, g := range profSvc.ListGroups() {
		if g.ID == res1.GroupID {
			groupName = g.Name
		}
	}
	if groupName != "DarkBit VPN v2" {
		t.Fatalf("expected synced group title DarkBit VPN v2, got %q", groupName)
	}

	// Failed HTTP response during refresh must never prune existing servers.
	mu.Lock()
	httpStatus = http.StatusInternalServerError
	mu.Unlock()
	subs := profSvc.ListSubscriptions()
	if len(subs) != 1 {
		t.Fatalf("expected 1 subscription, got %d", len(subs))
	}
	if _, err := profSvc.RefreshSubscription(subs[0].ID); err == nil {
		t.Fatal("expected HTTP 500 refresh to return error")
	}
	if got := len(profSvc.ListProfiles()); got != 4 {
		t.Fatalf("failed refresh must preserve existing profiles, got %d", got)
	}
}

func TestGeoIPRUOfflineDatasetAndSafety(t *testing.T) {
	info := GetGeoIPRUInfo()
	if info.Country != "RU" || info.PrefixCount < 5000 || info.UpdatedAt == "" {
		t.Fatalf("unexpected offline RU GeoIP metadata: %+v", info)
	}
	cidrs := GeoIPRUCIDRs()
	if len(cidrs) != info.PrefixCount {
		t.Fatalf("prefix count mismatch: len=%d info=%d", len(cidrs), info.PrefixCount)
	}

	var parsed []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil || !p.Addr().Is4() {
			t.Fatalf("invalid IPv4 prefix in offline RU GeoIP: %q (%v)", c, err)
		}
		parsed = append(parsed, p)
	}
	containsIP := func(ipStr string) bool {
		a := netip.MustParseAddr(ipStr)
		for _, p := range parsed {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	// Major Russian ranges (Yandex, VK, Rostelecom) must be included.
	for _, ruIP := range []string{"77.88.55.242", "87.240.132.72", "95.167.13.1"} {
		if !containsIP(ruIP) {
			t.Fatalf("expected Russian IP %s to be covered by offline RU GeoIP", ruIP)
		}
	}
	// Global DNS resolvers, foreign IPs, and RFC1918 LAN ranges must NEVER be included.
	for _, excludedIP := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "192.168.1.1", "10.0.0.1", "127.0.0.1"} {
		if containsIP(excludedIP) {
			t.Fatalf("unsafe IP %s must not be present in offline RU GeoIP list", excludedIP)
		}
	}

	preset := BlockedSitesWhitelistPreset()
	for _, dom := range []string{"youtube.com", "facebook.com", "x.com", "bsky.app", "discord.com", "whatsapp.com"} {
		if !strings.Contains(preset, dom) {
			t.Fatalf("BlockedSitesWhitelistPreset missing %q", dom)
		}
	}
}

func TestSettingsSanitizeBypassRuGeoIPAndBlockOutsideDNS(t *testing.T) {
	setupTempAppData(t)
	svc := NewSettingsService()

	st := svc.GetSettings()
	if st.BypassMode != "all" || st.BypassRuGeoIP || st.BlockOutsideDNS {
		t.Fatalf("expected safe defaults (all, bypassRuGeoIp=false, blockOutsideDns=false), got %+v", st)
	}

	st.BypassMode = "exclude"
	st.BypassRuGeoIP = true
	st.BlockOutsideDNS = true
	saved, err := svc.SaveSettings(st)
	if err != nil {
		t.Fatalf("SaveSettings exclude+ruGeoIP+blockOutsideDNS: %v", err)
	}
	if !saved.BypassRuGeoIP || !saved.BlockOutsideDNS {
		t.Fatalf("expected BypassRuGeoIP and BlockOutsideDNS persisted, got %+v", saved)
	}

	// Switching back to "all" must clear BypassRuGeoIP cleanly.
	saved.BypassMode = "all"
	saved2, err := svc.SaveSettings(saved)
	if err != nil {
		t.Fatalf("SaveSettings all: %v", err)
	}
	if saved2.BypassRuGeoIP {
		t.Fatal("expected BypassRuGeoIP cleared when BypassMode != exclude")
	}
	if !saved2.BlockOutsideDNS {
		t.Fatal("expected BlockOutsideDNS preserved across BypassMode changes")
	}
}

func TestServerPreflightDetectsDNSInterceptionAndBlockedIP(t *testing.T) {
	setupTempAppData(t)
	core.SetLogLanguage("en")
	settingsSvc := NewSettingsService()
	srvSvc := NewServersService(settingsSvc, nil)

	origSys := lookupSystemHostIPv4Fn
	origDoH := lookupDoHHostIPv4Fn
	origTCP := dialTCPProbeFn
	defer func() {
		lookupSystemHostIPv4Fn = origSys
		lookupDoHHostIPv4Fn = origDoH
		dialTCPProbeFn = origTCP
	}()

	// 1. System DNS returns NXDOMAIN while encrypted DoH resolves to real IPv4 and TCP port 22 is reachable.
	lookupSystemHostIPv4Fn = func(_ context.Context, host string) ([]string, error) {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	lookupDoHHostIPv4Fn = func(_ context.Context, host, _ string) ([]string, string, error) {
		return []string{"185.10.20.30"}, "Quad9 DoH", nil
	}
	dialTCPProbeFn = func(_ context.Context, addr string) (int64, error) {
		if addr != "185.10.20.30:22" {
			t.Fatalf("expected TCP probe against DoH IP 185.10.20.30:22, got %q", addr)
		}
		return 42, nil
	}
	r1 := srvSvc.PreflightServerHost("vps-de.example.com", "22")
	if r1.Diagnosis != "dns_blocked" || !r1.DNSIntercepted || r1.SuggestedIP != "185.10.20.30" || !r1.TCPReachable {
		t.Fatalf("unexpected dns_blocked preflight result: %+v", r1)
	}

	// 2. Both System DNS and DoH fail -> dns_not_found.
	lookupDoHHostIPv4Fn = func(_ context.Context, host, _ string) ([]string, string, error) {
		return nil, "", fmt.Errorf("NXDOMAIN for %s", host)
	}
	r2 := srvSvc.PreflightServerHost("nonexistent.invalid", "22")
	if r2.Diagnosis != "dns_not_found" || r2.SuggestedIP != "" {
		t.Fatalf("unexpected dns_not_found preflight result: %+v", r2)
	}

	// 3. Direct IP times out -> ip_blocked_or_timeout.
	dialTCPProbeFn = func(_ context.Context, _ string) (int64, error) {
		return 0, fmt.Errorf("dial tcp4 203.0.113.10:22: i/o timeout")
	}
	r3 := srvSvc.PreflightServerHost("203.0.113.10", "22")
	if r3.Diagnosis != "ip_blocked_or_timeout" || !strings.Contains(r3.Warning, "blocked") {
		t.Fatalf("unexpected ip_blocked_or_timeout preflight result: %+v", r3)
	}

	// 4. Direct IP refuses port -> port_refused.
	dialTCPProbeFn = func(_ context.Context, _ string) (int64, error) {
		return 0, fmt.Errorf("dial tcp4 203.0.113.10:2222: connectex: connection refused")
	}
	r4 := srvSvc.PreflightServerHost("203.0.113.10", "2222")
	if r4.Diagnosis != "port_refused" || !strings.Contains(r4.Warning, "refused") {
		t.Fatalf("unexpected port_refused preflight result: %+v", r4)
	}

	// 5. Connection reset by firewall/ISP -> connection_reset.
	dialTCPProbeFn = func(_ context.Context, _ string) (int64, error) {
		return 0, fmt.Errorf("read tcp: connection reset by peer")
	}
	r5 := srvSvc.PreflightServerHost("203.0.113.10", "22")
	if r5.Diagnosis != "connection_reset" || !strings.Contains(r5.Warning, "reset") {
		t.Fatalf("unexpected connection_reset preflight result: %+v", r5)
	}
}

func TestDefaultTurnTCPAndSeparateRoutingListsAndHighRuleCap(t *testing.T) {
	setupTempAppData(t)

	// 1. Default TURN transport is TCP, while explicit UDP is preserved by sanitizeSettings.
	def := DefaultSettings()
	if def.TurnTransport != "tcp" {
		t.Fatalf("expected default TurnTransport=tcp, got %q", def.TurnTransport)
	}
	bad := def
	bad.TurnTransport = "invalid"
	cleaned, _ := sanitizeSettings(bad)
	if cleaned.TurnTransport != "tcp" {
		t.Fatalf("expected invalid TurnTransport sanitized to tcp, got %q", cleaned.TurnTransport)
	}
	udpExplicit := def
	udpExplicit.TurnTransport = "udp"
	cleanedUDP, _ := sanitizeSettings(udpExplicit)
	if cleanedUDP.TurnTransport != "udp" {
		t.Fatalf("expected explicit udp preserved, got %q", cleanedUDP.TurnTransport)
	}

	// 2. ActiveRoutingRules cleanly isolates bypassRules vs whitelistRules and returns empty in "all" mode.
	st := DefaultSettings()
	st.BypassRules = "192.168.1.0/24\nmybank.ru"
	st.WhitelistRules = "youtube.com\ndiscord.com"
	st.BypassMode = "all"
	if got := st.ActiveRoutingRules(); got != "" {
		t.Fatalf("expected empty ActiveRoutingRules in all mode, got %q", got)
	}
	st.BypassMode = "exclude"
	if got := st.ActiveRoutingRules(); got != st.BypassRules {
		t.Fatalf("expected bypassRules in exclude mode, got %q", got)
	}
	st.BypassMode = "whitelist"
	if got := st.ActiveRoutingRules(); got != st.WhitelistRules {
		t.Fatalf("expected whitelistRules in whitelist mode, got %q", got)
	}

	// 3. Legacy JSON migration moves whitelist rules out of bypassRules AND heals poisoned starter preset in Russia Mode.
	legacyWL := `{"bypassMode":"whitelist","bypassRules":"youtube.com\nx.com","turnTransport":"tcp"}`
	decWL, err := strictDecodeSettingsBytes([]byte(legacyWL))
	if err != nil {
		t.Fatalf("strictDecodeSettingsBytes legacy whitelist: %v", err)
	}
	if decWL.BypassRules != "" || decWL.WhitelistRules != "youtube.com\nx.com" {
		t.Fatalf("expected legacy whitelist moved out of bypassRules, got bypass=%q whitelist=%q", decWL.BypassRules, decWL.WhitelistRules)
	}

	poisonedPreset, _ := json.Marshal(map[string]any{
		"bypassMode":    "exclude",
		"bypassRuGeoIp": true,
		"bypassRules":   BlockedSitesWhitelistPreset(),
		"turnTransport": "tcp",
	})
	decHeal, err := strictDecodeSettingsBytes(poisonedPreset)
	if err != nil {
		t.Fatalf("strictDecodeSettingsBytes poisoned preset: %v", err)
	}
	if decHeal.BypassRules != "" || decHeal.WhitelistRules == "" {
		t.Fatalf("expected poisoned blocked-sites starter preset healed into whitelistRules, got bypass=%q whitelist_len=%d", decHeal.BypassRules, len(decHeal.WhitelistRules))
	}

	// 4. High rule cap supports well over 300 rules (test 1,500 static IPv4 entries).
	var sb strings.Builder
	for i := 0; i < 1500; i++ {
		sb.WriteString(fmt.Sprintf("10.%d.%d.1/32\n", i/250, i%250))
	}
	largeRules := sb.String()
	parsed := ParseBypassRules(largeRules)
	if len(parsed) != 1500 {
		t.Fatalf("expected 1500 parsed rules (MaxBypassRules=%d), got %d", MaxBypassRules, len(parsed))
	}
	built := BuildBypassCIDRs(context.Background(), largeRules, nil)
	if len(built.CIDRs) != 1500 || built.Truncated {
		t.Fatalf("expected 1500 resolved CIDRs without truncation, got len=%d truncated=%v", len(built.CIDRs), built.Truncated)
	}
	stLarge := DefaultSettings()
	stLarge.BypassMode = "exclude"
	stLarge.BypassRules = largeRules
	if err := ValidateSettings(stLarge); err != nil {
		t.Fatalf("expected 1500 rules to pass ValidateSettings, got %v", err)
	}
}
