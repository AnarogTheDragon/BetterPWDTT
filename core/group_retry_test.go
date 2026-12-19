package core

import (
	"context"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerRetryDelay(t *testing.T) {
	cases := []struct {
		attempt int
		base    time.Duration
	}{
		{0, 500 * time.Millisecond},
		{1, 500 * time.Millisecond},
		{2, time.Second},
		{3, 2 * time.Second},
		{5, 8 * time.Second},
		{50, 8 * time.Second},
	}
	for _, c := range cases {
		for i := 0; i < 20; i++ {
			d := workerRetryDelay(c.attempt)
			if d < c.base || d >= c.base+500*time.Millisecond {
				t.Fatalf("attempt %d: delay %v, want [%v, %v)", c.attempt, d, c.base, c.base+500*time.Millisecond)
			}
		}
	}
}

func TestQuotaRetryDelay(t *testing.T) {
	cases := []struct {
		streak int
		base   time.Duration
	}{
		{0, 2 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 30 * time.Second},
		{20, 30 * time.Second},
	}
	for _, c := range cases {
		for i := 0; i < 20; i++ {
			d := quotaRetryDelay(c.streak)
			if d < c.base || d >= c.base+time.Second {
				t.Fatalf("streak %d: delay %v, want [%v, %v)", c.streak, d, c.base, c.base+time.Second)
			}
		}
	}
}

func TestConfigCoordinatorFailoverAndSiblingRelease(t *testing.T) {
	coord := newConfigCoordinator(true)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Healthy worker claims the config role first.
	get1, err := coord.acquireRole(ctx)
	if err != nil || !get1 {
		t.Fatalf("first claimant expected (true, nil), got (%v, %v)", get1, err)
	}

	// Second connected worker blocks while claimant is fetching config.
	type roleRes struct {
		get bool
		err error
	}
	sibling1Ch := make(chan roleRes, 1)
	go func() {
		g, e := coord.acquireRole(ctx)
		sibling1Ch <- roleRes{get: g, err: e}
	}()

	select {
	case r := <-sibling1Ch:
		t.Fatalf("sibling should wait while config request is in flight, got %+v", r)
	case <-time.After(40 * time.Millisecond):
	}

	// First claimant fails and releases without delivering -> waiting sibling immediately takes over!
	coord.complete(false)
	var sib1 roleRes
	select {
	case sib1 = <-sibling1Ch:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("waiting sibling did not wake after failed config lease release")
	}
	if sib1.err != nil || !sib1.get {
		t.Fatalf("waiting sibling expected (true, nil) after failed claimant, got %+v", sib1)
	}

	// Another sibling arrives while claimant #2 is active -> waits, then gets (false, nil) to send AUTH!
	sibling2Ch := make(chan roleRes, 1)
	go func() {
		g, e := coord.acquireRole(ctx)
		sibling2Ch <- roleRes{get: g, err: e}
	}()
	time.Sleep(30 * time.Millisecond)
	coord.complete(true)

	var sib2 roleRes
	select {
	case sib2 = <-sibling2Ch:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("sibling #2 did not wake after config delivery")
	}
	if sib2.err != nil || sib2.get {
		t.Fatalf("sibling #2 expected (false, nil) to send AUTH after delivery, got %+v", sib2)
	}
	if !coord.isDone() {
		t.Fatal("expected coordinator to mark done after delivery")
	}

	// Subsequent workers immediately get (false, nil).
	getAfter, err := coord.acquireRole(ctx)
	if err != nil || getAfter {
		t.Fatalf("post-delivery acquireRole expected (false, nil), got (%v, %v)", getAfter, err)
	}
}

func TestRequestConfigDirectRetransmitsAndBoundsTimeout(t *testing.T) {
	// Simulated lossy packet connection: drops the first request, replies on the second.
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc2: %v", err)
	}
	defer pc2.Close()

	var seen atomic.Int32
	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc2.ReadFrom(buf)
			if rErr != nil {
				return
			}
			msg := string(buf[:n])
			if !strings.HasPrefix(msg, "GETCONF_RAW:") {
				continue
			}
			if seen.Add(1) == 1 {
				// Drop first UDP datagram intentionally.
				continue
			}
			_, _ = pc2.WriteTo([]byte("RAWCONF:10.77.0.2|1.1.1.1|1380"), addr)
			return
		}
	}()

	dialConn, err := net.DialUDP("udp", nil, pc2.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer dialConn.Close()

	ip, dns, mtu, err := RequestRawConfigDirect(dialConn, "dev-123", "secret")
	if err != nil {
		t.Fatalf("RequestRawConfigDirect failed: %v", err)
	}
	if ip != "10.77.0.2" || dns != "1.1.1.1" || mtu != 1380 {
		t.Fatalf("unexpected RAWCONF parsed values: ip=%q dns=%q mtu=%d", ip, dns, mtu)
	}
	if seen.Load() < 2 {
		t.Fatalf("expected at least 2 retransmitted requests, saw %d", seen.Load())
	}
	<-doneSrv

	// Bounded timeout check: silent UDP socket must fail with CONFIG_TIMEOUT much faster than 45s.
	silentConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen silent: %v", err)
	}
	defer silentConn.Close()
	// Dial silent peer (closed/blackholed UDP port) for connected read deadline test.
	deadPeer, err := net.DialUDP("udp", nil, silentConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial dead peer: %v", err)
	}
	defer deadPeer.Close()

	started := time.Now()
	_, _, _, timeoutErr := requestRawConfigWithOptions(deadPeer, "dev-123", "secret", 450*time.Millisecond, 120*time.Millisecond)
	elapsed := time.Since(started)
	if timeoutErr == nil || !strings.Contains(timeoutErr.Error(), "CONFIG_TIMEOUT") {
		t.Fatalf("expected CONFIG_TIMEOUT error, got %v", timeoutErr)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("bounded timeout took too long: %v", elapsed)
	}
}

func TestTurnRelayRotationOnRetryOffset(t *testing.T) {
	tp := &TurnParams{Transport: "udp"}
	urls := []string{"turn:91.231.135.180:19302?transport=udp", "turn:193.203.43.48:19302?transport=udp"}

	t0, err := selectTurnTarget(tp, urls, 1+0)
	if err != nil {
		t.Fatalf("selectTurnTarget attempt 0: %v", err)
	}
	t1, err := selectTurnTarget(tp, urls, 1+1)
	if err != nil {
		t.Fatalf("selectTurnTarget attempt 1: %v", err)
	}
	if t0.Addr == t1.Addr {
		t.Fatalf("expected attempt increment to rotate relay, got same %s twice", t0.Addr)
	}
}

func TestCoreLogLanguageSwitchAndClassify(t *testing.T) {
	prevRU := IsLogLanguageRU()
	defer func() {
		if prevRU {
			SetLogLanguage("ru")
		} else {
			SetLogLanguage("en")
		}
	}()

	SetLogLanguage("en")
	if IsLogLanguageRU() || tr("Hello", "Привет") != "Hello" {
		t.Fatal("expected en language mode")
	}
	SetLogLanguage("de")
	if IsLogLanguageRU() || tr("Hello", "Привет") != "Hello" {
		t.Fatal("expected unrecognized language to fall back to English")
	}
	SetLogLanguage("RU")
	if !IsLogLanguageRU() || tr("Hello", "Привет") != "Привет" {
		t.Fatal("expected RU language mode")
	}

	if lvl := ClassifyLogLevel("[STATS] up=1.0MB down=2.0MB"); lvl != "INFO" {
		t.Fatalf("expected INFO for [STATS], got %s", lvl)
	}
	if lvl := ClassifyLogLevel("TURN quota reached: timed out"); lvl != "WARNING" {
		t.Fatalf("expected WARNING for timed out, got %s", lvl)
	}
	if lvl := ClassifyLogLevel("FATAL_AUTH: invalid password"); lvl != "ERROR" {
		t.Fatalf("expected ERROR for FATAL_AUTH, got %s", lvl)
	}
}

func TestRunPingWithDeviceNoGoroutineLeakOnCancel(t *testing.T) {
	silentRelay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen relay: %v", err)
	}
	defer silentRelay.Close()

	silentServer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer silentServer.Close()

	wrapKey, err := deriveWrapKey("ping-secret")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}

	// Warm up runtime baseline before measuring goroutine delta.
	runtime.GC()
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	tp := &TurnParams{
		Transport: "udp",
		NoDTLS:    true,
		RawMode:   true,
		ObfsMode:  "audio",
		WrapKey:   wrapKey,
	}
	creds := &Credentials{
		User:     "u",
		Pass:     "p",
		TurnURLs: []string{"turn:" + silentRelay.LocalAddr().String() + "?transport=udp"},
	}

	_, pingErr := RunPingWithDevice(ctx, tp, silentServer.LocalAddr().(*net.UDPAddr), creds, "dev-test", "ping-secret")
	if pingErr == nil {
		t.Fatal("expected ping against silent relay to fail")
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		runtime.Gosched()
		if runtime.NumGoroutine() <= before {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutine leak after RunPingWithDevice cancellation: before=%d after=%d", before, after)
	}
}
