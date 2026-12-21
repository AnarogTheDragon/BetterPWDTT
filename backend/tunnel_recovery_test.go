package backend

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"betterpwdtt/core"
)

func TestDeadTunnelRecoverySelectCandidatePriority(t *testing.T) {
	orig := Profile{
		ID:             "p1",
		Name:           "Finland",
		SubscriptionID: "sub-1",
		ServerAddr:     "fi.example.com:56000",
		Password:       "old-pass",
	}
	sib := Profile{
		ID:             "p2",
		Name:           "Netherlands",
		SubscriptionID: "sub-1",
		ServerAddr:     "nl.example.com:56000",
		Password:       "nl-pass",
	}

	// 1. Updated same server (password/port rotated) takes priority #1.
	origUpdated := orig
	origUpdated.Password = "new-pass"
	cand, reason, ok := selectRecoveryCandidate(orig, []Profile{origUpdated, sib}, nil)
	if !ok || cand.ID != "p1" || reason != "updated_same_server" {
		t.Fatalf("expected updated_same_server p1, got id=%q reason=%q ok=%v", cand.ID, reason, ok)
	}

	// 2. Unchanged dead server with siblings fails over to next untried sibling.
	cand2, reason2, ok2 := selectRecoveryCandidate(orig, []Profile{orig, sib}, nil)
	if !ok2 || cand2.ID != "p2" || reason2 != "subscription_failover" {
		t.Fatalf("expected subscription_failover p2, got id=%q reason=%q ok=%v", cand2.ID, reason2, ok2)
	}

	// 3. Removed dead server fails over to surviving sibling.
	cand3, reason3, ok3 := selectRecoveryCandidate(orig, []Profile{sib}, nil)
	if !ok3 || cand3.ID != "p2" || reason3 != "subscription_failover" {
		t.Fatalf("expected failover to surviving p2, got id=%q reason=%q ok=%v", cand3.ID, reason3, ok3)
	}

	// 4. Manual profile retries once then exhausts.
	manual := Profile{ID: "m1", Name: "Manual", ServerAddr: "1.2.3.4:56000", Password: "pw"}
	cand4, reason4, ok4 := selectRecoveryCandidate(manual, []Profile{manual}, nil)
	if !ok4 || cand4.ID != "m1" || reason4 != "retry_same_server" {
		t.Fatalf("expected manual retry_same_server, got id=%q reason=%q ok=%v", cand4.ID, reason4, ok4)
	}
	_, _, ok5 := selectRecoveryCandidate(manual, []Profile{manual}, map[string]bool{"m1": true})
	if ok5 {
		t.Fatal("expected no candidate after manual profile was already tried")
	}
}

func TestDeadTunnelRecoveryUpdatesSubscriptionAndReconnectsUpdatedServer(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()
	tunSvc := NewTunnelService(settingsSvc, profSvc, nil)

	var bodyMu sync.Mutex
	feed := `{"subscriptionName":"SubRec","version":1,"profiles":[
		{"name":"Finland","peer":"fi.example.com:56000","password":"pw-v1","hashes":["h1"],"workersPerHash":16},
		{"name":"Netherlands","peer":"nl.example.com:56000","password":"pw-nl","hashes":["h1"],"workersPerHash":16}
	]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		bodyMu.Lock()
		b := feed
		bodyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()

	res, err := profSvc.ImportSubscription(srv.URL+"/sub.json", "")
	if err != nil || len(res.Profiles) != 2 {
		t.Fatalf("initial import failed: %v (%+v)", err, res)
	}
	origFI := res.Profiles[0]

	// Server rotates Finland's password in subscription feed.
	bodyMu.Lock()
	feed = `{"subscriptionName":"SubRec","version":1,"profiles":[
		{"name":"Finland","peer":"fi.example.com:56000","password":"pw-v2","hashes":["h1"],"workersPerHash":16},
		{"name":"Netherlands","peer":"nl.example.com:56000","password":"pw-nl","hashes":["h1"],"workersPerHash":16}
	]}`
	bodyMu.Unlock()

	var connectedID string
	tunSvc.recoverySettleDelay = 10 * time.Millisecond
	tunSvc.recoveryConnectFn = func(profileID string) error {
		connectedID = profileID
		return nil
	}

	tunSvc.triggerDeadTunnelRecovery(origFI, "dead_workers_timeout")

	if connectedID != origFI.ID {
		t.Fatalf("expected recovery to reconnect to updated same server %q, got %q", origFI.ID, connectedID)
	}
	updated, ok := profSvc.GetProfile(origFI.ID)
	if !ok || updated.Password != "pw-v2" {
		t.Fatalf("expected subscription refresh to update password to pw-v2, got %+v (ok=%v)", updated, ok)
	}
}

func TestDeadTunnelRecoveryFailoverAndHardCapAtTwoAttempts(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()
	tunSvc := NewTunnelService(settingsSvc, profSvc, nil)

	var bodyMu sync.Mutex
	feed := `{"subscriptionName":"SubCap","version":1,"profiles":[
		{"name":"Germany","peer":"de.example.com:56000","password":"pw-de","hashes":["h1"],"workersPerHash":16},
		{"name":"Netherlands","peer":"nl.example.com:56000","password":"pw-nl","hashes":["h1"],"workersPerHash":16},
		{"name":"Latvia","peer":"lv.example.com:56000","password":"pw-lv","hashes":["h1"],"workersPerHash":16}
	]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		bodyMu.Lock()
		b := feed
		bodyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()

	res, err := profSvc.ImportSubscription(srv.URL+"/sub.json", "")
	if err != nil || len(res.Profiles) != 3 {
		t.Fatalf("initial import failed: %v", err)
	}
	deadDE := res.Profiles[0]

	// Subscription removes dead Germany; NL and LV remain, and all reconnects fail.
	bodyMu.Lock()
	feed = `{"subscriptionName":"SubCap","version":1,"profiles":[
		{"name":"Netherlands","peer":"nl.example.com:56000","password":"pw-nl","hashes":["h1"],"workersPerHash":16},
		{"name":"Latvia","peer":"lv.example.com:56000","password":"pw-lv","hashes":["h1"],"workersPerHash":16}
	]}`
	bodyMu.Unlock()

	var triedMu sync.Mutex
	var triedNames []string
	tunSvc.recoverySettleDelay = 10 * time.Millisecond
	tunSvc.recoveryConnectFn = func(profileID string) error {
		if p, ok := profSvc.GetProfile(profileID); ok {
			triedMu.Lock()
			triedNames = append(triedNames, p.Name)
			triedMu.Unlock()
		}
		return errors.New("simulated connect error")
	}

	tunSvc.triggerDeadTunnelRecovery(deadDE, "dead_workers_timeout")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := tunSvc.GetStatus()
		if st.State == "error" && strings.Contains(st.Error, "Automatic recovery") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	triedMu.Lock()
	gotTried := append([]string(nil), triedNames...)
	triedMu.Unlock()

	if len(gotTried) != 2 || gotTried[0] != "Netherlands" || gotTried[1] != "Latvia" {
		t.Fatalf("expected exactly 2 failover attempts [Netherlands Latvia], got %v", gotTried)
	}
	finalSt := tunSvc.GetStatus()
	if finalSt.State != "error" || !strings.Contains(finalSt.Error, "internet is now unlocked") {
		t.Fatalf("expected clean stopped error state with unlocked internet notice, got %+v", finalSt)
	}
}

func TestDeadTunnelWatchdogFiresAfterGraceAndOnNetDiagVerdict(t *testing.T) {
	setupTempAppData(t)
	settingsSvc := NewSettingsService()
	profSvc := NewProfilesService(settingsSvc)
	defer profSvc.StopAutoUpdate()
	tunSvc := NewTunnelService(settingsSvc, profSvc, nil)

	prof, err := profSvc.SaveProfile(Profile{
		Name:       "ManualWatch",
		GroupID:    "default",
		ServerAddr: "198.51.100.10:56000",
		Password:   "pw",
		Hashes:     []string{"h1"},
		Workers:    8,
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	// Subtest 1: Fires after 0-workers grace duration elapses.
	recoveredCh := make(chan string, 2)
	tunSvc.deadTunnelGrace = 120 * time.Millisecond
	tunSvc.recoverySettleDelay = 10 * time.Millisecond
	tunSvc.recoveryConnectFn = func(profileID string) error {
		recoveredCh <- profileID
		return nil
	}

	eventsCh := make(chan core.Event, 8)
	tunSvc.mu.Lock()
	tunSvc.status.State = "connected"
	tunSvc.status.ProfileID = prof.ID
	tunSvc.mu.Unlock()

	st := settingsSvc.GetSettings()
	donePump := make(chan struct{})
	go func() {
		tunSvc.eventPumpLoop(nil, eventsCh, prof, st, nil, false)
		close(donePump)
	}()

	eventsCh <- core.Event{Type: core.EventStats, Active: 4, BytesDown: 100}
	time.Sleep(20 * time.Millisecond)
	eventsCh <- core.Event{Type: core.EventStats, Active: 0, BytesDown: 100}

	select {
	case id := <-recoveredCh:
		if id != prof.ID {
			t.Fatalf("expected recovery reconnect for %q, got %q", prof.ID, id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dead-tunnel watchdog did not trigger recovery after grace window")
	}
	close(eventsCh)
	<-donePump

	// Subtest 2: Fires immediately on server-dead NetDiag verdict even with a long grace window.
	tunSvc.resetRecoveryBudget()
	tunSvc.deadTunnelGrace = 30 * time.Second
	eventsCh2 := make(chan core.Event, 8)
	tunSvc.mu.Lock()
	tunSvc.status.State = "connected"
	tunSvc.status.ProfileID = prof.ID
	tunSvc.mu.Unlock()

	donePump2 := make(chan struct{})
	go func() {
		tunSvc.eventPumpLoop(nil, eventsCh2, prof, st, nil, false)
		close(donePump2)
	}()

	eventsCh2 <- core.Event{Type: core.EventStats, Active: 4, BytesDown: 100}
	eventsCh2 <- core.Event{Type: core.EventStats, Active: 0, BytesDown: 100}
	eventsCh2 <- core.Event{
		Type: core.EventDiag,
		Diag: &core.DiagEvent{Ev: "verdict", Code: "port_closed", Title: "Port closed"},
	}

	select {
	case id := <-recoveredCh:
		if id != prof.ID {
			t.Fatalf("expected NetDiag verdict recovery for %q, got %q", prof.ID, id)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("expected NetDiag server-dead verdict to trigger early recovery")
	}
	close(eventsCh2)
	<-donePump2
}
