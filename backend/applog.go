package backend

import (
	"fmt"
	"strings"
	"sync"

	"betterpwdtt/core"
)

var (
	appLogSinkMu sync.RWMutex
	appLogSink   func(level, msg string)
)

// SetAppLogSink registers the active in-memory application log collector.
func SetAppLogSink(fn func(level, msg string)) {
	appLogSinkMu.Lock()
	appLogSink = fn
	appLogSinkMu.Unlock()
}

// AppLog emits an application-level log entry routed strictly as INFO, WARNING, or ERROR.
func AppLog(level, msg string) {
	appLogSinkMu.RLock()
	sink := appLogSink
	appLogSinkMu.RUnlock()
	if sink != nil {
		sink(level, msg)
	}
}

// AppLogf formats and emits an application-level log entry.
func AppLogf(level, format string, args ...any) {
	AppLog(level, fmt.Sprintf(format, args...))
}

func appTr(en, ru string) string {
	if core.IsLogLanguageRU() {
		return ru
	}
	return en
}

func appTrf(enFmt, ruFmt string, args ...any) string {
	if core.IsLogLanguageRU() {
		return fmt.Sprintf(ruFmt, args...)
	}
	return fmt.Sprintf(enFmt, args...)
}

var explicitAppLogPrefixes = []string{
	"[APP]",
	"[TRAY]",
	"[SETTINGS]",
	"[PROFILES]",
	"[SUBSCRIPTION]",
	"[SERVERS]",
	"[DIAG]",
	"[AUTH]",
	"[TUNNEL]",
}

func isExplicitAppAuditLog(msg string) bool {
	for _, pfx := range explicitAppLogPrefixes {
		if strings.HasPrefix(msg, pfx) {
			return true
		}
	}
	return false
}

// normalizeLogLevelAndMsg strips any [DEBUG]/[VERBOSE] prefix tags and normalizes levels strictly
// to INFO, WARNING, or ERROR.
func normalizeLogLevelAndMsg(level, msg string) (string, string) {
	msg = strings.TrimSpace(msg)
	for {
		trimmed := msg
		for _, pfx := range []string{"[DEBUG] ", "[debug] ", "[VERBOSE] [ERROR] ", "[VERBOSE] [WARN] ", "[VERBOSE] [WARNING] ", "[VERBOSE] "} {
			if strings.HasPrefix(trimmed, pfx) {
				trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, pfx))
			}
		}
		if trimmed == msg {
			break
		}
		msg = trimmed
	}
	if msg == "" {
		return "INFO", ""
	}

	up := strings.ToUpper(strings.TrimSpace(level))
	switch up {
	case "ERROR":
		return "ERROR", msg
	case "WARN", "WARNING":
		return "WARNING", msg
	case "INFO":
		if isExplicitAppAuditLog(msg) {
			return "INFO", msg
		}
	}

	inferred := strings.ToUpper(strings.TrimSpace(core.ClassifyLogLevel(msg)))
	switch inferred {
	case "ERROR":
		return "ERROR", msg
	case "WARN", "WARNING":
		return "WARNING", msg
	default:
		return "INFO", msg
	}
}

func summarizeSettingsDiff(prev, next Settings) string {
	var changes []string
	addStr := func(name, oldV, newV string) {
		if oldV != newV {
			changes = append(changes, fmt.Sprintf("%s=%q->%q", name, oldV, newV))
		}
	}
	addBool := func(name string, oldV, newV bool) {
		if oldV != newV {
			changes = append(changes, fmt.Sprintf("%s=%v->%v", name, oldV, newV))
		}
	}
	addInt := func(name string, oldV, newV int) {
		if oldV != newV {
			changes = append(changes, fmt.Sprintf("%s=%d->%d", name, oldV, newV))
		}
	}

	addStr("theme", prev.Theme, next.Theme)
	addStr("language", prev.Language, next.Language)
	addBool("minimizeToTray", prev.MinimizeToTray, next.MinimizeToTray)
	addBool("startMinimized", prev.StartMinimized, next.StartMinimized)
	addBool("autoStart", prev.AutoStart, next.AutoStart)
	addBool("autoConnect", prev.AutoConnect, next.AutoConnect)
	addBool("connectTimeoutEnabled", prev.ConnectTimeoutEnabled, next.ConnectTimeoutEnabled)
	addBool("autoRecoverDeadTunnel", prev.AutoRecoverDeadTunnel, next.AutoRecoverDeadTunnel)
	addBool("debugMode", prev.VerboseLogs, next.VerboseLogs)
	addBool("logsAutoScroll", prev.LogsAutoScroll, next.LogsAutoScroll)
	addStr("activeProfileId", prev.ActiveProfileID, next.ActiveProfileID)
	addStr("activeGroupId", prev.ActiveGroupID, next.ActiveGroupID)
	addStr("mode", prev.Mode, next.Mode)
	addBool("noDtls", prev.NoDTLS, next.NoDTLS)
	addStr("obfsMode", prev.ObfsMode, next.ObfsMode)
	addStr("turnTransport", prev.TurnTransport, next.TurnTransport)
	addStr("turnHosts", prev.TurnHosts, next.TurnHosts)
	addStr("turnPort", prev.TurnPort, next.TurnPort)
	addStr("vkAuthMode", prev.VkAuthMode, next.VkAuthMode)
	addStr("vkAnonPath", prev.VkAnonPath, next.VkAnonPath)
	addStr("captchaMode", prev.CaptchaMode, next.CaptchaMode)
	addInt("workers", prev.Workers, next.Workers)
	addInt("accountPerHash", prev.AccountPerHash, next.AccountPerHash)
	addStr("goDns", prev.GoDNS, next.GoDNS)
	if strings.Join(prev.DNSFallback, ",") != strings.Join(next.DNSFallback, ",") {
		changes = append(changes, fmt.Sprintf("dnsFallback=%v->%v", prev.DNSFallback, next.DNSFallback))
	}
	addStr("customDns", prev.CustomDNS, next.CustomDNS)
	addBool("blockOutsideDns", prev.BlockOutsideDNS, next.BlockOutsideDNS)
	addStr("socksAddr", prev.SocksAddr, next.SocksAddr)
	addBool("socksAuth", prev.SocksAuth, next.SocksAuth)
	addStr("socksUser", prev.SocksUser, next.SocksUser)
	if prev.SocksPass != next.SocksPass {
		changes = append(changes, "socksPass=[CHANGED]")
	}
	addBool("setSystemProxy", prev.SetSystemProxy, next.SetSystemProxy)
	addBool("diagAuto", prev.DiagAuto, next.DiagAuto)
	addInt("defaultDirectPort", prev.DefaultDirectPort, next.DefaultDirectPort)
	addInt("defaultRawPort", prev.DefaultRawPort, next.DefaultRawPort)
	addStr("bypassMode", prev.BypassMode, next.BypassMode)
	addBool("bypassRuGeoIp", prev.BypassRuGeoIP, next.BypassRuGeoIP)
	if prev.BypassRules != next.BypassRules {
		changes = append(changes, fmt.Sprintf("bypassRules=%d->%d_rules", len(ParseBypassRules(prev.BypassRules)), len(ParseBypassRules(next.BypassRules))))
	}
	if prev.WhitelistRules != next.WhitelistRules {
		changes = append(changes, fmt.Sprintf("whitelistRules=%d->%d_rules", len(ParseBypassRules(prev.WhitelistRules)), len(ParseBypassRules(next.WhitelistRules))))
	}
	addInt("subAutoUpdateIntervalHours", prev.SubAutoUpdateIntervalHours, next.SubAutoUpdateIntervalHours)
	addBool("subAutoUpdateOnStartup", prev.SubAutoUpdateOnStartup, next.SubAutoUpdateOnStartup)
	addBool("updateCheckEnabled", prev.UpdateCheckEnabled, next.UpdateCheckEnabled)

	return strings.Join(changes, ", ")
}
