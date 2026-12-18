package backend

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"betterpwdtt/core"
)

// ShouldRunHeadless reports whether command-line flags request no-GUI SOCKS5 / CMD mode.
func ShouldRunHeadless(args []string) bool {
	for i, raw := range args {
		a := strings.ToLower(strings.TrimSpace(raw))
		if i == 0 && a == "cmd" {
			return true
		}
		if a == "--" {
			break
		}
		trimmed := strings.TrimLeft(a, "-")
		if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		switch trimmed {
		case "cmd", "headless", "socks", "cmd-help", "list-profiles":
			return true
		}
	}
	return false
}

type headlessOptions struct {
	cmdMode        bool
	headlessMode   bool
	socksFlag      bool
	cmdHelp        bool
	listProfiles   bool
	profileRef     string
	serverAddr     string
	password       string
	hashesRaw      string
	dtlsPort       int
	directPort     int
	rawPort        int
	listenAddr     string
	localListen    string
	socksAuth      bool
	socksUser      string
	socksPass      string
	vkAuthMode     string
	obfsMode       string
	turnTransport  string
	noDTLS         bool
	workers        int
	accountPerHash int
	goDNS          string
	dnsFallbackRaw string
	tunnelDNS      string
	customTurn     string
	customTurnPort string
	deviceID       string
	debugLogs      bool
	statsInterval  time.Duration
	duration       time.Duration
	waitReady      time.Duration
	logFile        string

	explicitFlags map[string]bool
}

func normalizeHeadlessArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i, raw := range args {
		if i == 0 && strings.EqualFold(strings.TrimSpace(raw), "cmd") {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func parseHeadlessArgs(args []string, errOut io.Writer) (*headlessOptions, error) {
	opts := &headlessOptions{
		explicitFlags: map[string]bool{},
		statsInterval: 5 * time.Second,
	}
	fs := flag.NewFlagSet("betterpwdtt-cmd", flag.ContinueOnError)
	fs.SetOutput(errOut)

	fs.BoolVar(&opts.cmdMode, "cmd", false, "Run headless no-GUI SOCKS5 CMD mode")
	fs.BoolVar(&opts.headlessMode, "headless", false, "Alias for --cmd")
	fs.BoolVar(&opts.socksFlag, "socks", false, "Alias for --cmd")
	fs.BoolVar(&opts.cmdHelp, "cmd-help", false, "Print headless CLI usage")
	fs.BoolVar(&opts.listProfiles, "list-profiles", false, "List saved server profiles (no secrets) and exit")

	fs.StringVar(&opts.profileRef, "profile", "", "Saved profile ID or name (defaults to active profile if --server is omitted)")
	fs.StringVar(&opts.serverAddr, "server", "", "Override server host or host:port (e.g. vpn.example.com:56000)")
	fs.StringVar(&opts.password, "password", "", "Override connection password")
	fs.StringVar(&opts.hashesRaw, "hashes", "", "Override VK call hashes/URLs (comma-separated)")
	fs.IntVar(&opts.dtlsPort, "dtls-port", 0, "Override server DTLS port")
	fs.IntVar(&opts.directPort, "direct-port", 0, "Override server Direct No-DTLS port")
	fs.IntVar(&opts.rawPort, "raw-port", 0, "Override server Raw-IP port")

	fs.StringVar(&opts.listenAddr, "listen", "", "SOCKS5 listen address (default from settings or 127.0.0.1:1080)")
	fs.StringVar(&opts.localListen, "local-listen", "127.0.0.1:0", "Local WireGuard UDP bind address (default ephemeral loopback)")
	fs.BoolVar(&opts.socksAuth, "socks-auth", false, "Enable SOCKS5 username/password auth")
	fs.StringVar(&opts.socksUser, "socks-user", "", "SOCKS5 username")
	fs.StringVar(&opts.socksPass, "socks-pass", "", "SOCKS5 password")

	fs.StringVar(&opts.vkAuthMode, "vk-auth", "", "VK auth mode: teams | anonymous | account")
	fs.StringVar(&opts.obfsMode, "obfs", "", "RTP obfuscation: audio | video | unified")
	fs.StringVar(&opts.turnTransport, "turn-transport", "", "TURN transport: udp | tcp")
	fs.BoolVar(&opts.noDTLS, "no-dtls", false, "Use Direct No-DTLS RTP-obfs UDP listener")
	fs.IntVar(&opts.workers, "workers", 0, "Number of workers/streams")
	fs.IntVar(&opts.accountPerHash, "account-per-hash", 0, "Workers per call in account mode (1..10)")

	fs.StringVar(&opts.goDNS, "go-dns", "", "Go DNS resolver for VK discovery (yandex, cloudflare, google, adguard, quad9, system, or DoH URL)")
	fs.StringVar(&opts.dnsFallbackRaw, "dns-fallback", "", "Fallback DNS servers (comma-separated)")
	fs.StringVar(&opts.tunnelDNS, "tunnel-dns", "", "Custom DNS inside VPN netstack (comma-separated IPv4)")
	fs.StringVar(&opts.customTurn, "custom-turn", "", "Custom TURN hosts (comma/space-separated)")
	fs.StringVar(&opts.customTurnPort, "custom-turn-port", "", "Custom TURN port")
	fs.StringVar(&opts.deviceID, "device-id", "", "Override device ID (default persistent device_id)")

	fs.BoolVar(&opts.debugLogs, "debug", false, "Enable verbose debug logging for this CLI run")
	fs.DurationVar(&opts.statsInterval, "stats-interval", 5*time.Second, "Print stats summary every interval (0 disables)")
	fs.DurationVar(&opts.duration, "duration", 0, "Optional runtime duration before clean shutdown (e.g. 30s)")
	fs.DurationVar(&opts.waitReady, "wait-ready", 0, "Fail cleanly if SOCKS5 does not become ready within duration")
	fs.StringVar(&opts.logFile, "log-file", "", "Optional file path to save redacted console logs")

	fs.Usage = func() {
		fmt.Fprintf(errOut, "BetterPWDTT Headless SOCKS5 CMD Mode (v%s)\n\n", AppVersion)
		fmt.Fprintln(errOut, "Usage:")
		fmt.Fprintln(errOut, "  BetterPWDTT.exe --cmd [options]")
		fmt.Fprintln(errOut, "  betterpwdtt-cmd [options]")
		fmt.Fprintln(errOut, "\nOptions:")
		fs.PrintDefaults()
	}

	if err := fs.Parse(normalizeHeadlessArgs(args)); err != nil {
		return nil, err
	}
	fs.Visit(func(f *flag.Flag) {
		opts.explicitFlags[f.Name] = true
	})
	if opts.cmdHelp {
		fs.Usage()
	}
	return opts, nil
}

func selectCLIProfile(profiles *ProfilesService, st Settings, opts *headlessOptions) (Profile, error) {
	var base Profile
	all := profiles.ListProfiles()

	ref := strings.TrimSpace(opts.profileRef)
	switch {
	case ref != "":
		if p, ok := profiles.GetProfile(ref); ok {
			base = p
		} else {
			var matches []Profile
			for _, candidate := range all {
				if strings.EqualFold(strings.TrimSpace(candidate.Name), ref) {
					matches = append(matches, candidate)
				}
			}
			if len(matches) == 0 {
				lowRef := strings.ToLower(ref)
				for _, candidate := range all {
					if strings.Contains(strings.ToLower(candidate.Name), lowRef) {
						matches = append(matches, candidate)
					}
				}
			}
			if len(matches) == 0 {
				return Profile{}, fmt.Errorf("profile %q not found", ref)
			}
			if len(matches) > 1 {
				return Profile{}, fmt.Errorf("profile %q matched multiple profiles (%d)", ref, len(matches))
			}
			base = matches[0]
		}
	case strings.TrimSpace(opts.serverAddr) == "" && strings.TrimSpace(st.ActiveProfileID) != "":
		if p, ok := profiles.GetProfile(st.ActiveProfileID); ok {
			base = p
		}
	}

	if strings.TrimSpace(base.Name) == "" {
		base.Name = "CLI Session"
	}
	if strings.TrimSpace(opts.serverAddr) != "" {
		base.ServerAddr = strings.TrimSpace(opts.serverAddr)
	}
	if opts.dtlsPort > 0 && strings.TrimSpace(base.ServerAddr) != "" {
		host, _ := splitServerHostAndPort(base.ServerAddr, opts.dtlsPort)
		if host != "" {
			base.ServerAddr = net.JoinHostPort(host, strconv.Itoa(opts.dtlsPort))
		}
	}
	if opts.directPort > 0 {
		base.DirectPort = opts.directPort
	}
	if opts.rawPort > 0 {
		base.RawPort = opts.rawPort
	}
	if strings.TrimSpace(opts.password) != "" {
		base.Password = strings.TrimSpace(opts.password)
	}
	if strings.TrimSpace(opts.hashesRaw) != "" {
		base.Hashes = parseOverrideStrings(opts.hashesRaw)
	}
	if opts.workers > 0 {
		base.Workers = opts.workers
	}
	if strings.TrimSpace(opts.obfsMode) != "" {
		base.ObfsOverride = strings.TrimSpace(opts.obfsMode)
	}
	if opts.explicitFlags["no-dtls"] {
		if opts.noDTLS {
			base.NoDTLSOverride = "true"
		} else {
			base.NoDTLSOverride = "false"
		}
	}
	return base, nil
}

func resolveHeadlessRunConfig(st Settings, prof Profile, opts *headlessOptions) (core.Config, resolvedTargetEndpoints, Profile) {
	runSettings := st
	// Headless CLI mode runs userspace WireGuard SOCKS5 exclusively so host routes and Wintun stay untouched.
	runSettings.Mode = "socks"
	prof.ModeOverride = "socks"

	if strings.TrimSpace(opts.vkAuthMode) != "" {
		runSettings.VkAuthMode = normalizeVkAuthModeValue(opts.vkAuthMode)
	}
	if strings.TrimSpace(opts.turnTransport) != "" {
		runSettings.TurnTransport = normalizeTurnTransportValue(opts.turnTransport)
	}
	if strings.TrimSpace(opts.obfsMode) != "" {
		runSettings.ObfsMode = normalizeObfsModeValue(opts.obfsMode)
	}
	if opts.workers > 0 {
		runSettings.Workers = opts.workers
	}
	if opts.accountPerHash > 0 {
		runSettings.AccountPerHash = opts.accountPerHash
	}
	if strings.TrimSpace(opts.goDNS) != "" {
		runSettings.GoDNS = strings.TrimSpace(opts.goDNS)
	}
	if strings.TrimSpace(opts.dnsFallbackRaw) != "" {
		runSettings.DNSFallback = parseOverrideStrings(opts.dnsFallbackRaw)
	}
	if strings.TrimSpace(opts.tunnelDNS) != "" {
		runSettings.CustomDNS = strings.TrimSpace(opts.tunnelDNS)
	}
	if strings.TrimSpace(opts.customTurn) != "" {
		runSettings.TurnHosts = strings.TrimSpace(opts.customTurn)
	}
	if strings.TrimSpace(opts.customTurnPort) != "" {
		runSettings.TurnPort = strings.TrimSpace(opts.customTurnPort)
	}
	if strings.TrimSpace(opts.listenAddr) != "" {
		runSettings.SocksAddr = strings.TrimSpace(opts.listenAddr)
	}
	if strings.TrimSpace(runSettings.SocksAddr) == "" {
		runSettings.SocksAddr = "127.0.0.1:1080"
	}
	if opts.explicitFlags["socks-auth"] {
		runSettings.SocksAuth = opts.socksAuth
	}
	if strings.TrimSpace(opts.socksUser) != "" {
		runSettings.SocksUser = opts.socksUser
	}
	if strings.TrimSpace(opts.socksPass) != "" {
		runSettings.SocksPass = opts.socksPass
	}

	mode, obfs, noDTLS, workers := resolveEffectiveProfileConfig(runSettings, prof)
	ep := resolveTargetEndpoints(runSettings, prof, mode, noDTLS)

	devID := strings.TrimSpace(opts.deviceID)
	if devID == "" {
		devID = GetOrCreateDeviceID()
	}
	localListen := strings.TrimSpace(opts.localListen)
	if localListen == "" {
		localListen = "127.0.0.1:0"
	}

	cfg := core.Config{
		PeerAddr:       ep.PeerAddr,
		Password:       prof.Password,
		Hashes:         prof.Hashes,
		DeviceID:       devID,
		Workers:        workers,
		AccountPerHash: runSettings.AccountPerHash,
		Mode:           "socks",
		NoDTLS:         noDTLS,
		ObfsMode:       obfs,
		TurnTransport:  runSettings.TurnTransport,
		TurnHosts:      core.ParseTurnHosts(runSettings.TurnHosts),
		TurnPort:       runSettings.TurnPort,
		VkAuthMode:     runSettings.VkAuthMode,
		VkAnonPath:     runSettings.VkAnonPath,
		CaptchaMode:    runSettings.CaptchaMode,
		GoDNS:          runSettings.GoDNS,
		DNSFallback:    effectiveDNSFallback(runSettings.DNSFallback),
		TunnelDNS:      runSettings.CustomDNS,
		TeamsCachePath: ConfigDir() + `\teams_creds.json`,
		ProfileDir:     ConfigDir(),
		DiagKey:        prof.DiagKey,
		DiagPorts:      ep.diagPortsMap(),
		DiagAuto:       false,
		LocalListen:    localListen,
		SocksAddr:      runSettings.SocksAddr,
		SocksAuth:      runSettings.SocksAuth,
		SocksUser:      runSettings.SocksUser,
		SocksPass:      runSettings.SocksPass,
	}
	return cfg, ep, prof
}

func parseOverrideStrings(csv string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(csv, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t'
	}) {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeVkAuthModeValue(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "account":
		return "account"
	case "anonymous", "links":
		return "anonymous"
	default:
		return "teams"
	}
}

func normalizeTurnTransportValue(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), "tcp") {
		return "tcp"
	}
	return "udp"
}

func normalizeObfsModeValue(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "video":
		return "video"
	case "unified":
		return "unified"
	default:
		return "audio"
	}
}

// RunHeadlessCLI runs BetterPWDTT in no-GUI SOCKS5 CMD mode with live redacted console logging.
func RunHeadlessCLI(args []string, stdout, stderr io.Writer) int {
	opts, err := parseHeadlessArgs(args, stderr)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if opts.cmdHelp {
		return 0
	}

	_, _ = EnsureAppDirs()
	settingsSvc := NewSettingsService()
	profilesSvc := NewProfilesService(settingsSvc)

	if opts.listProfiles {
		all := profilesSvc.ListProfiles()
		activeID := settingsSvc.GetSettings().ActiveProfileID
		if len(all) == 0 {
			fmt.Fprintln(stdout, "No saved profiles found.")
			return 0
		}
		for _, p := range all {
			mark := " "
			if p.ID == activeID {
				mark = "*"
			}
			fmt.Fprintf(stdout, "%s id=%s name=%q server=%s workers=%d directPort=%d rawPort=%d noDtlsOverride=%q\n",
				mark, p.ID, p.Name, p.ServerAddr, p.Workers, p.DirectPort, p.RawPort, p.NoDTLSOverride)
		}
		return 0
	}

	st := settingsSvc.GetSettings()
	prof, err := selectCLIProfile(profilesSvc, st, opts)
	if err != nil {
		fmt.Fprintf(stderr, "[CMD] ERROR: %v\n", err)
		return 1
	}

	if strings.TrimSpace(prof.ServerAddr) == "" || strings.TrimSpace(prof.Password) == "" {
		fmt.Fprintln(stderr, "[CMD] ERROR: server address and password are required (pass --profile or both --server and --password).")
		return 2
	}

	cfg, ep, resolvedProf := resolveHeadlessRunConfig(st, prof, opts)
	if opts.explicitFlags["debug"] {
		prevVerbose := core.IsVerboseLogging()
		core.SetVerboseLogging(opts.debugLogs)
		defer core.SetVerboseLogging(prevVerbose)
	} else {
		core.SetVerboseLogging(st.VerboseLogs)
	}

	var logFileHandle *os.File
	if strings.TrimSpace(opts.logFile) != "" {
		f, fErr := os.OpenFile(strings.TrimSpace(opts.logFile), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if fErr != nil {
			fmt.Fprintf(stderr, "[CMD] ERROR: open log file: %v\n", fErr)
			return 1
		}
		logFileHandle = f
		defer f.Close()
	}

	var outMu sync.Mutex
	emitLine := func(level, msg string) {
		normLevel, normMsg := normalizeLogLevelAndMsg(level, msg)
		if normMsg == "" {
			return
		}
		line := fmt.Sprintf("[%s] [%s] %s\n", time.Now().Format("15:04:05.000"), normLevel, redactSecrets(normMsg))
		outMu.Lock()
		_, _ = io.WriteString(stdout, line)
		if logFileHandle != nil {
			_, _ = io.WriteString(logFileHandle, line)
		}
		outMu.Unlock()
	}

	core.SetVerboseLogSink(emitLine)
	SetAppLogSink(emitLine)
	defer core.SetVerboseLogSink(nil)
	defer SetAppLogSink(nil)

	emitLine("INFO", fmt.Sprintf("[CMD] BetterPWDTT v%s Headless SOCKS5 starting profile=%q target=%s listener=%s portSrc=%s ports=[dtls=%d direct=%d raw=%d] vkAuth=%s obfs=%s turn=%s noDTLS=%v goDns=%s workers=%d socks=%s auth=%v debug=%v",
		AppVersion, resolvedProf.Name, ep.PeerAddr, ep.Listener, ep.PortSource, ep.DTLSPort, ep.DirectPort, ep.RawPort,
		cfg.VkAuthMode, cfg.ObfsMode, cfg.TurnTransport, cfg.NoDTLS, cfg.GoDNS, cfg.Workers, cfg.SocksAddr, cfg.SocksAuth, core.IsVerboseLogging()))

	coreInst := core.New(cfg)
	eventsCh, err := coreInst.Start()
	if err != nil {
		emitLine("ERROR", fmt.Sprintf("[CMD] Core start failed: %v", err))
		return 1
	}

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	var durTimer *time.Timer
	var durCh <-chan time.Time
	if opts.duration > 0 {
		durTimer = time.NewTimer(opts.duration)
		durCh = durTimer.C
		defer durTimer.Stop()
	}

	var readyTimer *time.Timer
	var readyCh <-chan time.Time
	if opts.waitReady > 0 {
		readyTimer = time.NewTimer(opts.waitReady)
		readyCh = readyTimer.C
		defer readyTimer.Stop()
	}

	socksReady := false
	exitCode := 0
	var lastStatsAt time.Time

	stopCore := func(reason string) {
		emitLine("INFO", fmt.Sprintf("[CMD] Shutting down (%s)...", reason))
		if !coreInst.StopTimeout(5 * time.Second) {
			emitLine("WARNING", "[CMD] Core workers did not stop within 5s timeout")
		}
	}

loop:
	for {
		select {
		case <-sigCtx.Done():
			stopCore("signal")
			break loop
		case <-durCh:
			stopCore("duration_elapsed")
			break loop
		case <-readyCh:
			if !socksReady {
				emitLine("ERROR", fmt.Sprintf("[CMD] Timed out waiting %s for SOCKS5 readiness", opts.waitReady))
				exitCode = 3
				stopCore("wait_ready_timeout")
				break loop
			}
			readyCh = nil
		case ev, ok := <-eventsCh:
			if !ok {
				break loop
			}
			switch ev.Type {
			case core.EventLog:
				emitLine(ev.Level, ev.Message)
			case core.EventError:
				emitLine("ERROR", ev.Message)
			case core.EventEvent:
				switch ev.Name {
				case "socks_ready":
					socksReady = true
					readyCh = nil
					if readyTimer != nil {
						readyTimer.Stop()
					}
					emitLine("INFO", fmt.Sprintf("[CMD] SOCKS5 READY listening=%s (ctrl+c to stop)", ev.Data))
				case "vk_anon_disabled":
					emitLine("WARNING", "[CMD] VK anonymous calls disabled on VK side")
				case "vk_auth_required":
					emitLine("WARNING", "[CMD] VK account authorization required (cannot open interactive webview in headless mode): "+ev.Data)
				}
			case core.EventStats:
				if opts.statsInterval > 0 && time.Since(lastStatsAt) >= opts.statsInterval {
					lastStatsAt = time.Now()
					emitLine("INFO", fmt.Sprintf("[CMD/STATS] ready=%v activeWorkers=%d up=%d down=%d",
						socksReady, ev.Active, ev.BytesUp, ev.BytesDown))
				}
			}
		}
	}

	// Drain any remaining log events emitted during shutdown.
	for ev := range eventsCh {
		if ev.Type == core.EventLog {
			emitLine(ev.Level, ev.Message)
		} else if ev.Type == core.EventError {
			emitLine("ERROR", ev.Message)
		}
	}
	emitLine("INFO", "[CMD] Stopped cleanly")
	return exitCode
}
