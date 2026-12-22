package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config holds all parameters to run a tunnel session.
type Config struct {
	PeerAddr       string
	Password       string
	Hashes         []string
	DeviceID       string
	Workers        int
	AccountPerHash int
	Mode           string // "vpn" | "rawtun" | "socks"
	NoDTLS         bool
	ObfsMode       string // "audio" | "video" | "unified"
	TurnTransport  string // "udp" | "tcp"
	TurnHosts      []string
	TurnPort       string
	VkAuthMode     string // "teams" | "anonymous" | "account"
	VkAnonPath     string // "vkcalls" | "legacy"
	CaptchaMode    string // "auto" | "rjs" | "wv"
	GoDNS          string
	DNSFallback    []string
	TunnelDNS      string
	TeamsCachePath string
	ProfileDir     string
	DiagKey        string
	DiagPorts      map[string]int
	DiagAuto       bool
	LocalListen    string
	SocksAddr      string
	SocksAuth      bool
	SocksUser      string
	SocksPass      string
}

// Core manages one active tunnel session lifecycle.
type Core struct {
	cfg Config

	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	events     chan Event
	closed     atomic.Bool
	pauseFlag  int32
	disp       *Dispatcher
	localConn  net.PacketConn
	stats      *Stats
	turnIPsMu  sync.Mutex
	turnIPsSet map[string]struct{}

	prevLogOut io.Writer
	prevHooks  RuntimeHooks
	wg         sync.WaitGroup
}

// New creates a new Core instance with the given config.
func New(cfg Config) *Core {
	return &Core{
		cfg:        cfg,
		turnIPsSet: make(map[string]struct{}),
	}
}

func (c *Core) emit(ev Event) {
	if c.closed.Load() {
		return
	}
	defer func() { _ = recover() }()
	select {
	case c.events <- ev:
	default:
		select {
		case <-c.events:
		default:
		}
		select {
		case c.events <- ev:
		default:
		}
	}
}

func (c *Core) recordTurnURLs(urls []string) {
	var added []string
	c.turnIPsMu.Lock()
	for _, raw := range urls {
		for _, addr := range turnURLsToAddresses([]string{raw}) {
			h, _, err := splitHostPortDefault(addr, defaultTURNPort)
			if err != nil || h == "" {
				continue
			}
			if ip := net.ParseIP(h); ip != nil {
				s := ip.String()
				if _, ok := c.turnIPsSet[s]; !ok {
					c.turnIPsSet[s] = struct{}{}
					added = append(added, s)
				}
			}
		}
	}
	for _, h := range c.cfg.TurnHosts {
		host, _, err := splitHostPortDefault(h, "")
		if err != nil || host == "" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			s := ip.String()
			if _, ok := c.turnIPsSet[s]; !ok {
				c.turnIPsSet[s] = struct{}{}
				added = append(added, s)
			}
		}
	}
	c.turnIPsMu.Unlock()
	if len(added) > 0 {
		c.emit(Event{
			Type:    EventEvent,
			Name:    "turn_ips",
			TurnIPs: added,
		})
	}
}

func (c *Core) snapshotTurnIPs() []string {
	c.turnIPsMu.Lock()
	defer c.turnIPsMu.Unlock()
	out := make([]string, 0, len(c.turnIPsSet))
	for ip := range c.turnIPsSet {
		out = append(out, ip)
	}
	return out
}

// Start launches the tunnel worker groups, dispatcher, and optional SOCKS5 server.
func (c *Core) Start() (<-chan Event, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.events != nil {
		return nil, errors.New("core already started")
	}
	if strings.TrimSpace(c.cfg.PeerAddr) == "" {
		return nil, errors.New("peer address is required")
	}
	if strings.TrimSpace(c.cfg.Password) == "" {
		return nil, errors.New("connection password is required")
	}

	mode := strings.ToLower(strings.TrimSpace(c.cfg.Mode))
	if mode != "rawtun" && mode != "socks" {
		mode = "vpn"
	}
	c.cfg.Mode = mode

	if mode == "socks" {
		if strings.TrimSpace(c.cfg.SocksAddr) == "" {
			c.cfg.SocksAddr = "127.0.0.1:1080"
		}
		if c.cfg.SocksAuth && (c.cfg.SocksUser == "" || c.cfg.SocksPass == "") {
			return nil, errors.New("SOCKS5 auth requires username and password")
		}
	}

	c.events = make(chan Event, 512)
	c.prevLogOut = log.Writer()
	coreLogWriterActive.Store(true)
	cLog := &coreLogWriter{core: c}
	log.SetOutput(cLog)
	startSucceeded := false
	defer func() {
		if !startSucceeded {
			coreLogWriterActive.Store(false)
			log.SetOutput(c.prevLogOut)
			c.closed.Store(true)
			close(c.events)
			verboseSinkMu.RLock()
			sink := verboseSink
			verboseSinkMu.RUnlock()
			for ev := range c.events {
				if ev.Type == EventLog {
					if sink != nil {
						sink(ev.Level, ev.Message)
					} else if c.prevLogOut != nil {
						_, _ = fmt.Fprintln(c.prevLogOut, ev.Message)
					}
				}
			}
			c.events = nil
		}
	}()

	if strings.TrimSpace(c.cfg.ProfileDir) != "" {
		SetCaptchaProfileDir(c.cfg.ProfileDir)
	}
	if strings.TrimSpace(c.cfg.GoDNS) == "" {
		c.cfg.GoDNS = "yandex"
	}
	setupGlobalResolver(c.cfg.GoDNS, c.cfg.DNSFallback)

	setCaptchaMode(c.cfg.CaptchaMode)
	activeVkAuth := setVkAuthMode(c.cfg.VkAuthMode)
	setVkAnonPath(c.cfg.VkAnonPath)
	resetVkAnonDisabled()
	serverAnswersKeepalive.Store(false)
	diagCredsReadyAt.Store(0)
	diagCredsFailedAt.Store(0)
	diagLastDownlink.Store(0)

	hashes := ParseHashes(strings.Join(c.cfg.Hashes, ","))
	if activeVkAuth == vkAuthModeTeams {
		if strings.TrimSpace(c.cfg.TeamsCachePath) != "" {
			_ = os.MkdirAll(filepath.Dir(c.cfg.TeamsCachePath), 0700)
			setTeamsCacheFile(c.cfg.TeamsCachePath)
		}
		setTeamsUseTracking(true)
		hashes = []string{teamsLinkPlaceholder}
	} else {
		setTeamsUseTracking(false)
	}
	if len(hashes) == 0 {
		return nil, errors.New("no VK call hashes provided")
	}

	peer, err := net.ResolveUDPAddr("udp", c.cfg.PeerAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve peer %q: %w", c.cfg.PeerAddr, err)
	}
	if peer.String() != c.cfg.PeerAddr {
		log.Printf(tr("[CLIENT] Server resolved: %s -> %s", "[КЛИЕНТ] Резолв сервера: %s → %s"), c.cfg.PeerAddr, peer.String())
	} else {
		log.Printf(tr("[CLIENT] Server endpoint: %s", "[КЛИЕНТ] Адрес сервера: %s"), peer.String())
	}

	wrapKey, err := deriveWrapKey(c.cfg.Password)
	if err != nil {
		return nil, fmt.Errorf("derive wrap key: %w", err)
	}

	if mode != "rawtun" {
		if strings.TrimSpace(c.cfg.LocalListen) == "" {
			c.cfg.LocalListen = "127.0.0.1:9000"
		}
		localConn, err := listenUDP(c.cfg.LocalListen)
		if err != nil {
			VerboseErrorf("[PORT] local UDP listen %s failed: %v", c.cfg.LocalListen, err)
			return nil, fmt.Errorf("local UDP listen %s: %w", c.cfg.LocalListen, err)
		}
		log.Printf(tr("[CLIENT] Local WireGuard UDP port: %s", "[КЛИЕНТ] Локальный WireGuard UDP порт: %s"), localConn.LocalAddr())
		if uc, ok := localConn.(*net.UDPConn); ok {
			_ = uc.SetReadBuffer(socketBufSize)
			_ = uc.SetWriteBuffer(socketBufSize)
		}
		c.localConn = localConn
	} else {
		log.Print(tr("[CLIENT] Raw-IP mode: waiting for RAWCONF and Wintun bridge", "[КЛИЕНТ] Режим Raw-IP: ожидание RAWCONF и Wintun моста"))
	}

	c.ctx, c.cancel = context.WithCancel(context.Background())
	startSucceeded = true

	c.prevHooks = getRuntimeHooks()
	SetRuntimeHooks(RuntimeHooks{
		OnCaptchaSolve: func(mode, redirectURI, sessionToken string) {
			payload, _ := json.Marshal(map[string]string{
				"mode":          mode,
				"redirect_uri":  redirectURI,
				"session_token": sessionToken,
			})
			c.emit(Event{Type: EventEvent, Name: "captcha_required", Data: string(payload)})
		},
		OnVkAuthRequired: func(link string) {
			c.emit(Event{Type: EventEvent, Name: "vk_auth_required", Data: link})
		},
		OnVkAnonDisabled: func() {
			c.emit(Event{Type: EventEvent, Name: "vk_anon_disabled"})
		},
		OnDiagEvent: func(ev DiagEvent) {
			evCopy := ev
			c.emit(Event{Type: EventDiag, Diag: &evCopy})
		},
	})

	workers := c.cfg.Workers
	if workers <= 0 {
		workers = 9
	}
	const maxWorkers = 162
	if workers > maxWorkers {
		workers = maxWorkers
	}
	groupSize := workersPerGroup
	if activeVkAuth == "account" {
		workers, groupSize = accountWorkerPlan(workers, c.cfg.AccountPerHash, len(hashes))
	} else {
		if workers < workersPerGroup {
			workers = workersPerGroup
		}
		workers = (workers / workersPerGroup) * workersPerGroup
	}

	deviceID := strings.TrimSpace(c.cfg.DeviceID)
	if deviceID == "" {
		deviceID = "unknown"
	}

	tp := &TurnParams{
		Hosts:      c.cfg.TurnHosts,
		Port:       c.cfg.TurnPort,
		Hashes:     hashes,
		WrapKey:    wrapKey,
		ObfsMode:   normalizeObfsMode(c.cfg.ObfsMode),
		NoDTLS:     c.cfg.NoDTLS || mode == "rawtun",
		RawMode:    mode == "rawtun",
		Transport:  normalizeTurnTransport(c.cfg.TurnTransport),
		OnTurnURLs: c.recordTurnURLs,
	}
	c.recordTurnURLs(nil) // seed custom TurnHosts if provided

	localPort := "9000"
	if c.localConn != nil {
		if _, p, err := net.SplitHostPort(c.localConn.LocalAddr().String()); err == nil && p != "" {
			localPort = p
		}
	}

	c.stats = NewStats()
	if mode == "rawtun" {
		c.disp = NewDispatcherPendingTUN(c.ctx, c.stats)
	} else {
		c.disp = NewDispatcher(c.ctx, c.localConn, c.stats)
	}

	diagCfg := &diagConfig{
		TP:              tp,
		Peer:            peer,
		Listener:        diagTargetListener(tp),
		Ports:           c.cfg.DiagPorts,
		Password:        c.cfg.Password,
		DeviceID:        deviceID,
		TunnelReceiving: tunnelReceivingRecently,
		Creds: func(ctx context.Context, fresh bool) (*Credentials, error) {
			stream := 100
			if fresh {
				stream = 990
				getStreamCache(stream).invalidate(stream)
			}
			u, p, urls, err := GetCreds(ctx, hashes[0], stream)
			if err != nil {
				return nil, err
			}
			return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: stream}, nil
		},
	}
	if secret, err := parseDiagToken(c.cfg.DiagKey); err == nil && secret != nil {
		if key, err := deriveDiagKey(secret); err == nil {
			diagCfg.DiagKey = key
		}
	}

	c.emit(Event{Type: EventState, Status: "connecting"})
	log.Printf(tr("[CLIENT] Start: mode=%s, auth=%s, workers=%d (group %d), transport=%s, obfs=%s, noDTLS=%v",
		"[КЛИЕНТ] Старт: режим=%s, auth=%s, потоков=%d (группа %d), transport=%s, obfs=%s, noDTLS=%v"),
		mode, activeVkAuth, workers, groupSize, strings.ToUpper(tp.Transport), tp.ObfsMode, tp.NoDTLS)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.runMain(peer, tp, diagCfg, localPort, workers, groupSize, hashes, deviceID)
	}()

	return c.events, nil
}

func (c *Core) runMain(
	peer *net.UDPAddr,
	tp *TurnParams,
	diagCfg *diagConfig,
	localPort string,
	workers, groupSize int,
	hashes []string,
	deviceID string,
) {
	defer func() {
		if c.disp != nil {
			c.disp.Shutdown()
		}
		if c.localConn != nil {
			_ = c.localConn.Close()
		}
		coreLogWriterActive.Store(false)
		log.SetOutput(c.prevLogOut)
		SetRuntimeHooks(c.prevHooks)
		c.closed.Store(true)
		close(c.events)
	}()

	shutdownCh := make(chan struct{})
	go func() {
		<-c.ctx.Done()
		close(shutdownCh)
	}()

	// Periodic stats emitter (1s for responsive desktop UI)
	go func() {
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-shutdownCh:
				return
			case <-t.C:
				c.emit(Event{
					Type:      EventStats,
					Active:    c.stats.ActiveConnections.Load(),
					BytesUp:   c.stats.TotalBytesUp.Load(),
					BytesDown: c.stats.TotalBytesDown.Load(),
				})
			}
		}
	}()

	go c.stats.RunLoop(shutdownCh)
	go diagWatchdog(c.ctx, diagCfg, c.stats, &c.pauseFlag, c.cfg.DiagAuto, "")

	configCh := make(chan string, 1)
	configDone := make(chan struct{})
	go func() {
		defer close(configDone)
		select {
		case rawConf, ok := <-configCh:
			if !ok || rawConf == "" {
				return
			}
			turnIPs := c.snapshotTurnIPs()
			if strings.HasPrefix(rawConf, "RAWCONF:") {
				log.Printf(tr("[CLIENT] Received RAWCONF (%d TURN IP(s) for bypass); starting Wintun Raw-IP", "[КЛИЕНТ] Получен RAWCONF (%d TURN IP для исключений), поднимаем Wintun Raw-IP"), len(turnIPs))
				c.emit(Event{
					Type:    EventEvent,
					Name:    "raw_config",
					Data:    rawConf,
					TurnIPs: turnIPs,
				})
				return
			}
			finalConf := patchMTU(rawConf)
			if c.cfg.Mode == "socks" {
				log.Printf(tr("[CLIENT] Received WireGuard config -> starting userspace netstack + SOCKS5 (%s)", "[КЛИЕНТ] Получен WireGuard конфиг → запускаем userspace netstack + SOCKS5 (%s)"), c.cfg.SocksAddr)
				dev, tnet, err := startUserspaceWireGuard(finalConf, c.cfg.TunnelDNS)
				if err != nil {
					log.Printf(tr("[CLIENT] Failed to start SOCKS5 WireGuard: %v", "[КЛИЕНТ] Ошибка запуска SOCKS5 WireGuard: %v"), err)
					c.emit(Event{Type: EventError, Message: fmt.Sprintf("SOCKS WireGuard failed: %v", err)})
					c.cancel()
					return
				}
				c.emit(Event{
					Type:    EventEvent,
					Name:    "socks_ready",
					Data:    c.cfg.SocksAddr,
					TurnIPs: turnIPs,
				})
				err = runSocks5Server(c.ctx, c.cfg.SocksAddr, tnet, c.cfg.SocksAuth, c.cfg.SocksUser, c.cfg.SocksPass)
				dev.Close()
				if err != nil {
					log.Printf(tr("[CLIENT] SOCKS5 server error: %v", "[КЛИЕНТ] Ошибка SOCKS5 сервера: %v"), err)
					c.emit(Event{Type: EventError, Message: fmt.Sprintf("SOCKS5 server failed: %v", err)})
				}
				return
			}
			log.Printf(tr("[CLIENT] Received WireGuard config (%d TURN IP(s) for bypass) -> starting Windows Wintun", "[КЛИЕНТ] Получен WireGuard конфиг (%d TURN IP для исключений) → поднимаем Windows Wintun"), len(turnIPs))
			c.emit(Event{
				Type:    EventEvent,
				Name:    "wg_config",
				Data:    finalConf,
				TurnIPs: turnIPs,
			})
		case <-c.ctx.Done():
		}
	}()

	numGroups := (workers + groupSize - 1) / groupSize
	var wg sync.WaitGroup
	workerIDCounter := 1
	var prevWaitReady <-chan struct{}

	for g := 0; g < numGroups; g++ {
		isFirst := g == 0
		var myWaitReady <-chan struct{}
		var mySignalReady chan<- struct{}
		if g > 0 {
			myWaitReady = prevWaitReady
		}
		if g < numGroups-1 {
			ch := make(chan struct{})
			mySignalReady = ch
			prevWaitReady = ch
		}
		startIdx := g * groupSize
		endIdx := startIdx + groupSize
		if endIdx > workers {
			endIdx = workers
		}
		thisGroupSize := endIdx - startIdx
		if thisGroupSize <= 0 {
			continue
		}
		ids := make([]int, thisGroupSize)
		for i := range ids {
			ids[i] = workerIDCounter
			workerIDCounter++
		}
		gID := g + 1
		var cc chan<- string
		if isFirst {
			cc = configCh
		}
		wg.Add(1)
		go func(groupID int, isFirstGroup bool, configChan chan<- string, workerIDs []int, startHashIndex int, waitR <-chan struct{}, sigR chan<- struct{}) {
			defer wg.Done()
			WorkerGroup(c.ctx, groupID, startHashIndex, tp, peer, c.disp, localPort,
				isFirstGroup, configChan, workerIDs, &c.pauseFlag, deviceID, c.cfg.Password, c.stats, waitR, sigR)
		}(gID, isFirst, cc, ids, g, myWaitReady, mySignalReady)
	}

	wg.Wait()
	close(configCh)
	<-configDone
	log.Println(tr("[CLIENT] All workers finished", "[КЛИЕНТ] Все воркеры завершены"))
}

// AttachRawIO attaches the Windows Wintun RawPacketIO once the TUN interface is up.
func (c *Core) AttachRawIO(io RawPacketIO) {
	if c.disp != nil && io != nil {
		c.disp.AttachRawIO(io)
	}
}

// SolveCaptcha passes a solved captcha token from the UI/WebView to core.
func (c *Core) SolveCaptcha(token string) {
	SubmitCaptchaResult(token)
}

// InjectTurnCreds delivers VK Account TURN credentials to waiting workers.
func (c *Core) InjectTurnCreds(link, user, pass string, urls []string) {
	InjectAccountTurnCreds(link, user, pass, urls)
}

// Stop cancels the session and waits for workers to exit.
func (c *Core) Stop() {
	c.beginStop()
	c.wg.Wait()
}

// StopTimeout cancels the session and waits up to timeout for all core goroutines to finish.
// Returns true if everything exited cleanly before timeout.
func (c *Core) StopTimeout(timeout time.Duration) bool {
	c.beginStop()
	if timeout <= 0 {
		c.wg.Wait()
		return true
	}
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		VerboseErrorf("[CORE] shutdown timed out after %s waiting for workers to exit", timeout)
		return false
	}
}

func (c *Core) beginStop() {
	c.mu.Lock()
	cancel := c.cancel
	localConn := c.localConn
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if localConn != nil {
		_ = localConn.Close()
	}
}

func patchMTU(conf string) string {
	if strings.Contains(conf, "MTU =") {
		return conf
	}
	lines := strings.Split(conf, "\n")
	out := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		out = append(out, line)
		if strings.TrimSpace(line) == "[Interface]" {
			out = append(out, "MTU = 1280")
		}
	}
	return strings.Join(out, "\n")
}

type coreLogWriter struct {
	core *Core
}

func (lw *coreLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\r\n")
	if msg == "" {
		return len(p), nil
	}
	level := ClassifyLogLevel(msg)
	lw.core.emit(Event{Type: EventLog, Level: level, Message: msg})
	return len(p), nil
}

// ClassifyLogLevel maps a raw core/tunnel log line strictly to ERROR, WARNING, or INFO.
func ClassifyLogLevel(msg string) string {
	low := strings.ToLower(strings.TrimSpace(msg))
	switch {
	case strings.Contains(low, "[error]") || strings.HasPrefix(low, "error:"):
		return "ERROR"
	case strings.Contains(low, "[warning]") || strings.Contains(low, "[warn]") || strings.HasPrefix(low, "warn:"):
		return "WARNING"
	case strings.Contains(low, "fatal") || strings.Contains(low, "ошибка") || strings.Contains(low, "error") || strings.Contains(low, "denied") || strings.Contains(low, "failed"):
		return "ERROR"
	case strings.Contains(low, "warn") || strings.Contains(low, "не удалось") || strings.Contains(low, "retry") ||
		strings.Contains(low, "квота") || strings.Contains(low, "quota") || strings.Contains(low, "молчит") ||
		strings.Contains(low, "silent") || strings.Contains(low, "переподключ") || strings.Contains(low, "reconnect") ||
		strings.Contains(low, "предупрежден") || strings.Contains(low, "timed out") || strings.Contains(low, "timeout") ||
		strings.Contains(low, "unreachable") || strings.Contains(low, "не отвечает"):
		return "WARNING"
	default:
		return "INFO"
	}
}

// ─── Standalone Operations: Ping, Hash Check, Diagnostics, DNS ───

var pingSetupMu sync.Mutex

// PingConfig configures a standalone TURN->server latency test.
type PingConfig struct {
	PeerAddr       string
	Password       string
	Hashes         []string
	TurnTransport  string
	TurnHosts      []string
	TurnPort       string
	ObfsMode       string
	NoDTLS         bool
	RawMode        bool
	DeviceID       string
	StreamID       int
	VkAuthMode     string
	VkAnonPath     string
	GoDNS          string
	DNSFallback    []string
	TunnelDNS      string
	TeamsCachePath string
	ProfileDir     string
}

// Ping runs a standalone TURN + RTP-obfs + (DTLS or Direct/Raw) latency test against the server.
func Ping(ctx context.Context, cfg PingConfig) (int64, error) {
	pingSetupMu.Lock()
	if cfg.ProfileDir != "" {
		SetCaptchaProfileDir(cfg.ProfileDir)
	}
	if cfg.GoDNS != "" {
		setupGlobalResolver(cfg.GoDNS, cfg.DNSFallback)
	}
	authMode := setVkAuthMode(cfg.VkAuthMode)
	setVkAnonPath(cfg.VkAnonPath)
	setTeamsUseTracking(false)
	if authMode == vkAuthModeTeams && cfg.TeamsCachePath != "" {
		setTeamsCacheFile(cfg.TeamsCachePath)
	}
	pingSetupMu.Unlock()

	peer, err := net.ResolveUDPAddr("udp", cfg.PeerAddr)
	if err != nil {
		return 0, fmt.Errorf("resolve peer: %w", err)
	}
	wrapKey, err := deriveWrapKey(cfg.Password)
	if err != nil {
		return 0, err
	}

	hashes := ParseHashes(strings.Join(cfg.Hashes, ","))
	if authMode == vkAuthModeTeams {
		hashes = []string{teamsLinkPlaceholder}
	}
	if len(hashes) == 0 {
		return 0, errors.New("no VK hashes available")
	}

	streamID := cfg.StreamID
	if streamID <= 0 {
		streamID = 999
	}

	tp := &TurnParams{
		Hosts:     cfg.TurnHosts,
		Port:      cfg.TurnPort,
		Hashes:    hashes,
		WrapKey:   wrapKey,
		ObfsMode:  normalizeObfsMode(cfg.ObfsMode),
		NoDTLS:    cfg.NoDTLS || cfg.RawMode,
		RawMode:   cfg.RawMode,
		Transport: normalizeTurnTransport(cfg.TurnTransport),
	}

	var lastErr error
	for _, hash := range hashes {
		for credTry := 0; credTry < 2; credTry++ {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			u, p, urls, credErr := GetCreds(ctx, hash, streamID)
			if credErr != nil {
				lastErr = credErr
				break
			}
			creds := &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: streamID}
			rtt, pingErr := RunPingWithDevice(ctx, tp, peer, creds, cfg.DeviceID, cfg.Password)
			if pingErr == nil {
				return rtt, nil
			}
			lastErr = pingErr
			if strings.Contains(pingErr.Error(), "FATAL_AUTH") {
				return 0, pingErr
			}
			// Cached TURN credentials failed across all relays -> invalidate and mint once cleanly.
			if credTry == 0 {
				getStreamCache(streamID).invalidate(streamID)
				if authMode == vkAuthModeTeams {
					dropTeamsStored(getCacheID(streamID))
				}
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("ping failed")
	}
	return 0, lastErr
}

// HashCheckResult represents the status of one VK call hash.
type HashCheckResult struct {
	Index   int    `json:"index"`
	Hash    string `json:"hash"`
	Status  string `json:"status"` // ok, dead, captcha, auth, limited, network, error
	Message string `json:"message"`
}

// HashCheckConfig configures standalone hash verification.
type HashCheckConfig struct {
	Hashes      []string
	CaptchaMode string
	VkAuthMode  string
	VkAnonPath  string
	GoDNS       string
	DNSFallback []string
	ProfileDir  string
}

// CheckHashes validates VK call hashes without starting a tunnel.
func CheckHashes(ctx context.Context, cfg HashCheckConfig, onProgress func(HashCheckResult)) ([]HashCheckResult, error) {
	if cfg.ProfileDir != "" {
		SetCaptchaProfileDir(cfg.ProfileDir)
	}
	if cfg.GoDNS != "" {
		setupGlobalResolver(cfg.GoDNS, cfg.DNSFallback)
	}
	setCaptchaMode(cfg.CaptchaMode)
	checkAuthMode := strings.ToLower(strings.TrimSpace(cfg.VkAuthMode))
	if checkAuthMode == "" || checkAuthMode == vkAuthModeTeams {
		// VK Teams ignores call hashes; validate actual call hashes via Account or Anonymous mode.
		checkAuthMode = "anonymous"
	}
	setVkAuthMode(checkAuthMode)
	setVkAnonPath(cfg.VkAnonPath)
	setTeamsUseTracking(false)

	hashes := ParseHashes(strings.Join(cfg.Hashes, ","))
	results := make([]HashCheckResult, 0, len(hashes))
	for i, h := range hashes {
		checkCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		_, _, urls, err := GetCreds(checkCtx, h, 9000+i)
		cancel()

		status, msg := classifyHashCheckError(err)
		if err == nil {
			status = "ok"
			msg = fmt.Sprintf("TURN доступен (%d адресов)", len(urls))
		}
		res := HashCheckResult{
			Index:   i,
			Hash:    h,
			Status:  status,
			Message: sanitizeHashCheckMessage(msg),
		}
		results = append(results, res)
		if onProgress != nil {
			onProgress(res)
		}
	}
	return results, nil
}

func classifyHashCheckError(err error) (string, string) {
	if err == nil {
		return "ok", ""
	}
	text := strings.ToLower(err.Error())
	switch {
	case isVkAnonDisabledError(err):
		return "auth", "VK отключил анонимный вход: нужен вход через аккаунт VK"
	case strings.Contains(text, "captcha_required") || strings.Contains(text, "captcha_wait_required"):
		return "captcha", "VK просит капчу"
	case strings.Contains(text, "call not found") ||
		strings.Contains(text, "call ended") ||
		strings.Contains(text, "not found") ||
		strings.Contains(text, "finished") ||
		strings.Contains(text, "ended") ||
		strings.Contains(text, "joinconversationbylink") ||
		strings.Contains(text, "missing turn_server") ||
		strings.Contains(text, "951") ||
		strings.Contains(text, "954") ||
		strings.Contains(text, "9000") ||
		strings.Contains(text, "9001") ||
		strings.Contains(text, "9002") ||
		strings.Contains(text, "9003") ||
		strings.Contains(text, "9004") ||
		strings.Contains(text, "callunavailable"):
		return "dead", "Звонок не найден или закрыт"
	case strings.Contains(text, "flood") || strings.Contains(text, "rate limit") || strings.Contains(text, "error_code:29"):
		return "limited", "VK временно ограничил запросы"
	case strings.Contains(text, "timeout") || strings.Contains(text, "deadline") || strings.Contains(text, "lookup") || strings.Contains(text, "network"):
		return "network", "Сетевая ошибка"
	default:
		return "error", err.Error()
	}
}

func sanitizeHashCheckMessage(message string) string {
	message = strings.ReplaceAll(message, "\n", " ")
	message = strings.ReplaceAll(message, "\r", " ")
	message = strings.ReplaceAll(message, "|", "/")
	if len(message) > 180 {
		return message[:180]
	}
	return message
}

// DiagRunConfig configures a standalone multi-step connection diagnostic run.
type DiagRunConfig struct {
	PeerAddr       string
	Password       string
	DeviceID       string
	Hashes         []string
	Mode           string // "vpn" | "rawtun" | "socks"
	NoDTLS         bool
	ObfsMode       string
	TurnTransport  string
	TurnHosts      []string
	TurnPort       string
	VkAuthMode     string
	VkAnonPath     string
	GoDNS          string
	DNSFallback    []string
	TunnelDNS      string
	TeamsCachePath string
	ProfileDir     string
	DiagKey        string
	DiagPorts      map[string]int
	StreamID       int
	LegacyTimeout  time.Duration
	Quiet          bool
}

// RunDiagnostics runs the full qWDTT path probe and streams DiagEvent updates.
func RunDiagnostics(ctx context.Context, cfg DiagRunConfig, onEvent func(DiagEvent)) DiagEvent {
	pingSetupMu.Lock()
	if cfg.ProfileDir != "" {
		SetCaptchaProfileDir(cfg.ProfileDir)
	}
	if cfg.GoDNS != "" {
		setupGlobalResolver(cfg.GoDNS, cfg.DNSFallback)
	}
	authMode := setVkAuthMode(cfg.VkAuthMode)
	setVkAnonPath(cfg.VkAnonPath)
	setTeamsUseTracking(false)
	if authMode == vkAuthModeTeams && cfg.TeamsCachePath != "" {
		setTeamsCacheFile(cfg.TeamsCachePath)
	}
	pingSetupMu.Unlock()

	var lastVerdict DiagEvent
	eventSink := func(ev DiagEvent) {
		if ev.Ev == "verdict" {
			lastVerdict = ev
		}
		if onEvent != nil {
			onEvent(ev)
		}
	}

	peer, err := net.ResolveUDPAddr("udp", cfg.PeerAddr)
	if err != nil {
		v := DiagEvent{
			Ev:    "verdict",
			Code:  "config",
			Sev:   "error",
			Title: tr("Invalid server address", "Некорректный адрес сервера"),
			Text:  err.Error(),
		}
		if onEvent != nil {
			onEvent(v)
		}
		return v
	}
	wrapKey, err := deriveWrapKey(cfg.Password)
	if err != nil {
		v := DiagEvent{
			Ev:    "verdict",
			Code:  "config",
			Sev:   "error",
			Title: tr("Missing profile password", "Не указан пароль профиля"),
			Text:  err.Error(),
		}
		if onEvent != nil {
			onEvent(v)
		}
		return v
	}

	hashes := ParseHashes(strings.Join(cfg.Hashes, ","))
	if authMode == vkAuthModeTeams {
		hashes = []string{teamsLinkPlaceholder}
	}
	if len(hashes) == 0 {
		v := DiagEvent{
			Ev:    "verdict",
			Code:  "config",
			Sev:   "error",
			Title: tr("Missing VK hashes", "Нет VK-хешей"),
			Text:  tr("Provide a call link/hash or enable VK Teams mode.", "Укажите хеш звонка или включите режим VK Teams."),
		}
		if onEvent != nil {
			onEvent(v)
		}
		return v
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	tp := &TurnParams{
		Hosts:     cfg.TurnHosts,
		Port:      cfg.TurnPort,
		Hashes:    hashes,
		WrapKey:   wrapKey,
		ObfsMode:  normalizeObfsMode(cfg.ObfsMode),
		NoDTLS:    cfg.NoDTLS || mode == "rawtun",
		RawMode:   mode == "rawtun",
		Transport: normalizeTurnTransport(cfg.TurnTransport),
	}

	baseStream := cfg.StreamID
	if baseStream <= 0 {
		baseStream = 100
	}
	freshStream := 990
	if cfg.StreamID > 0 {
		freshStream = cfg.StreamID + 50
	}

	dcfg := &diagConfig{
		TP:            tp,
		Peer:          peer,
		Listener:      diagTargetListener(tp),
		Ports:         cfg.DiagPorts,
		Password:      cfg.Password,
		DeviceID:      cfg.DeviceID,
		OnEvent:       eventSink,
		LegacyTimeout: cfg.LegacyTimeout,
		Quiet:         cfg.Quiet,
		Creds: func(ctx context.Context, fresh bool) (*Credentials, error) {
			stream := baseStream
			if fresh {
				stream = freshStream
				getStreamCache(stream).invalidate(stream)
			}
			u, p, urls, err := GetCreds(ctx, hashes[0], stream)
			if err != nil {
				return nil, err
			}
			return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: stream}, nil
		},
	}
	if secret, err := parseDiagToken(cfg.DiagKey); err == nil && secret != nil {
		if key, err := deriveDiagKey(secret); err == nil {
			dcfg.DiagKey = key
		}
	}

	runDiagnostics(ctx, dcfg, "manual")
	return lastVerdict
}

// DescribeGoDNS returns the human-readable provider label and formatted upstream summary.
func DescribeGoDNS(goDNSArg string, fallback []string) (label string, upstreams []string) {
	if strings.TrimSpace(goDNSArg) == "" {
		goDNSArg = "yandex"
	}
	ups := buildDNSUpstreams(goDNSArg, fallback)
	out := make([]string, 0, len(ups))
	for _, u := range ups {
		if u.backup {
			continue
		}
		out = append(out, u.String())
	}
	if len(out) == 0 && len(ups) > 0 {
		out = append(out, ups[0].String())
	}
	return goDNSLabel(goDNSArg), out
}

// ProbeGoDNS configures the Go resolver with the given preset/URL and resolves login.vk.ru.
func ProbeGoDNS(ctx context.Context, goDNSArg string, fallback []string) (addrs []string, durationMs int64, err error) {
	if strings.TrimSpace(goDNSArg) == "" {
		goDNSArg = "yandex"
	}
	ups := buildDNSUpstreams(goDNSArg, fallback)
	if len(ups) == 0 {
		return nil, 0, errors.New("no DNS servers available")
	}
	chain := newDNSChain("probe", ups)
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return &chainConn{chain: chain, ctx: dctx}, nil
		},
	}
	t0 := time.Now()
	resolved, err := r.LookupHost(ctx, "login.vk.ru")
	return resolved, time.Since(t0).Milliseconds(), err
}

// IsGoDNSDoH reports whether goDNSArg specifies an encrypted DNS-over-HTTPS provider or URL.
func IsGoDNSDoH(goDNSArg string) bool {
	return goDNSIsDoH(goDNSArg)
}

// NewGoDNSResolver builds an isolated Go net.Resolver backed by the configured GoDNS/DoH chain
// without modifying net.DefaultResolver.
func NewGoDNSResolver(goDNSArg string, fallback []string) *net.Resolver {
	if strings.TrimSpace(goDNSArg) == "" {
		goDNSArg = "yandex"
	}
	ups := buildDNSUpstreams(goDNSArg, fallback)
	if len(ups) == 0 {
		return net.DefaultResolver
	}
	chain := newDNSChain(goDNSLabel(goDNSArg), ups)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return &chainConn{chain: chain, ctx: dctx}, nil
		},
	}
}

// ResolveHostViaDoH resolves IPv4 addresses for host strictly over encrypted DNS-over-HTTPS (HTTPS/443),
// avoiding plain UDP port 53 interception. It tries preferredGoDNS first when it is a DoH preset/URL,
// then Quad9 DoH, Cloudflare DoH, and Yandex DoH.
func ResolveHostViaDoH(ctx context.Context, host string, preferredGoDNS string) ([]string, string, error) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil, "", errors.New("empty hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return []string{v4.String()}, "direct-ip", nil
		}
		return nil, "", fmt.Errorf("%q is not an IPv4 address", host)
	}

	candidates := make([]string, 0, 4)
	seenCand := map[string]bool{}
	addCand := func(v string) {
		v = strings.TrimSpace(v)
		low := strings.ToLower(v)
		if v == "" || seenCand[low] || !goDNSIsDoH(v) {
			return
		}
		seenCand[low] = true
		candidates = append(candidates, v)
	}
	addCand(preferredGoDNS)
	addCand("doh-quad9")
	addCand("doh-cloudflare")
	addCand("doh-yandex")

	var lastErr error
	for _, cand := range candidates {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		eps := goDoHEndpointsForArg(cand)
		ups := make([]dnsUpstream, 0, len(eps))
		for _, ep := range eps {
			ups = append(ups, dnsUpstream{kind: "doh", addr: ep})
		}
		if len(ups) == 0 {
			continue
		}
		label := goDNSLabel(cand)
		chain := newDNSChain(label, ups)
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return &chainConn{chain: chain, ctx: dctx}, nil
			},
		}
		lctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
		addrs, err := r.LookupIPAddr(lctx, host)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		seenIP := map[string]bool{}
		var ips []string
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil {
				s := v4.String()
				if !seenIP[s] {
					seenIP[s] = true
					ips = append(ips, s)
				}
			}
		}
		if len(ips) > 0 {
			return ips, label, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no IPv4 A records found for %s via DoH", host)
	}
	return nil, "", lastErr
}

// ParseTurnHosts parses comma/space-separated custom TURN host entries.
func ParseTurnHosts(s string) []string {
	return parseTurnHosts(s)
}
