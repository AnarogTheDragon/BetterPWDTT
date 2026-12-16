//go:build windows

package backend

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"betterpwdtt/core"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	autoStartTaskName   = "BetterPWDTT_AutoStart"
	createNoWindowFlags = 0x08000000
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindowFlags,
	}
}

func execHiddenCmd(logErrors bool, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	hideWindow(cmd)
	rawOut, err := cmd.CombinedOutput()
	out := strings.TrimSpace(string(rawOut))
	if core.IsVerboseLogging() {
		if err != nil && logErrors {
			core.VerboseErrorf("[PROC] %s %s failed (%v): %q", name, strings.Join(args, " "), err, out)
		} else if err == nil {
			core.DebugLogf("[PROC] %s %s ok", name, strings.Join(args, " "))
		}
	}
	return out, err
}

func runHiddenCmd(name string, args ...string) (string, error) {
	return execHiddenCmd(true, name, args...)
}

func runHiddenCmdQuiet(name string, args ...string) (string, error) {
	return execHiddenCmd(false, name, args...)
}

// SetAutoStart creates or removes a UAC-free elevated logon scheduled task for BetterPWDTT.
func SetAutoStart(enabled bool) error {
	if !enabled {
		out, err := runHiddenCmdQuiet("schtasks", "/delete", "/tn", autoStartTaskName, "/f")
		if err != nil && !strings.Contains(strings.ToLower(out), "cannot find") && !strings.Contains(out, "не удается найти") {
			core.VerboseErrorf("[PROC] schtasks /delete %s failed (%v): %q", autoStartTaskName, err, out)
			return fmt.Errorf("schtasks delete: %w (%s)", err, out)
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	out, err := runHiddenCmd(
		"schtasks", "/create",
		"/tn", autoStartTaskName,
		"/tr", fmt.Sprintf(`"%s" --autostart`, exe),
		"/sc", "onlogon",
		"/rl", "HIGHEST",
		"/f",
	)
	if err != nil {
		return fmt.Errorf("schtasks create: %w (%s)", err, out)
	}
	return nil
}

// IsAutoStartEnabled checks whether the Windows logon scheduled task exists.
func IsAutoStartEnabled() bool {
	_, err := runHiddenCmdQuiet("schtasks", "/query", "/tn", autoStartTaskName)
	core.DebugLogf("[PROC] autostart task %s present=%v", autoStartTaskName, err == nil)
	return err == nil
}

// RegisterURIHandlers registers qwdtt:// and wdtt:// protocol handlers under HKCU\Software\Classes.
func RegisterURIHandlers() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	command := fmt.Sprintf(`"%s" "%%1"`, exe)
	for _, scheme := range []struct {
		name  string
		title string
	}{
		{name: "qwdtt", title: "URL:qWDTT Config Protocol"},
		{name: "wdtt", title: "URL:PWDTT Config Protocol"},
	} {
		baseKey, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+scheme.name, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("create HKCU class %s: %w", scheme.name, err)
		}
		_ = baseKey.SetStringValue("", scheme.title)
		_ = baseKey.SetStringValue("URL Protocol", "")
		_ = baseKey.Close()

		iconKey, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+scheme.name+`\DefaultIcon`, registry.SET_VALUE)
		if err == nil {
			_ = iconKey.SetStringValue("", fmt.Sprintf(`"%s",0`, exe))
			_ = iconKey.Close()
		}

		cmdKey, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+scheme.name+`\shell\open\command`, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("create command key %s: %w", scheme.name, err)
		}
		err = cmdKey.SetStringValue("", command)
		_ = cmdKey.Close()
		if err != nil {
			return fmt.Errorf("write command value %s: %w", scheme.name, err)
		}
	}
	return nil
}

// AreURIHandlersRegistered checks if both qwdtt:// and wdtt:// point to the current executable.
func AreURIHandlersRegistered() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	wantPrefix := strings.ToLower(fmt.Sprintf(`"%s"`, exe))
	for _, scheme := range []string{"qwdtt", "wdtt"} {
		k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\`+scheme+`\shell\open\command`, registry.QUERY_VALUE)
		if err != nil {
			return false
		}
		val, _, err := k.GetStringValue("")
		_ = k.Close()
		if err != nil || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(val)), wantPrefix) {
			return false
		}
	}
	return true
}

type sysProxyBackup struct {
	WasEnabled  uint32 `json:"wasEnabled"`
	PrevServer  string `json:"prevServer"`
	WasModified bool   `json:"wasModified"`
}

func sysProxyStatePath() string {
	return filepath.Join(ConfigDir(), "sysproxy_state.json")
}

// SetWindowsSystemProxy enables or restores Windows user SOCKS5 system proxy settings.
func SetWindowsSystemProxy(enable bool, socksAddr string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer k.Close()

	statePath := sysProxyStatePath()
	if enable {
		if _, err := os.Stat(statePath); os.IsNotExist(err) {
			prevEnable, _, _ := k.GetIntegerValue("ProxyEnable")
			prevServer, _, _ := k.GetStringValue("ProxyServer")
			raw, _ := json.Marshal(sysProxyBackup{
				WasEnabled:  uint32(prevEnable),
				PrevServer:  prevServer,
				WasModified: true,
			})
			_ = AtomicWrite(statePath, raw, 0o600)
		}
		if err := k.SetStringValue("ProxyServer", "socks="+socksAddr); err != nil {
			return err
		}
		if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
		return nil
	}

	raw, err := os.ReadFile(statePath)
	if err != nil {
		return nil
	}
	var b sysProxyBackup
	if json.Unmarshal(raw, &b) == nil && b.WasModified {
		_ = k.SetDWordValue("ProxyEnable", b.WasEnabled)
		if b.PrevServer == "" {
			_ = k.DeleteValue("ProxyServer")
		} else {
			_ = k.SetStringValue("ProxyServer", b.PrevServer)
		}
	}
	_ = os.Remove(statePath)
	return nil
}

// CleanupStaleSystemProxy restores Windows proxy settings if BetterPWDTT crashed while SOCKS proxy was active.
func CleanupStaleSystemProxy() {
	if _, err := os.Stat(sysProxyStatePath()); err == nil {
		_ = SetWindowsSystemProxy(false, "")
	}
}

// DiscoverWindowsDNSAndGateway uses Windows GetAdaptersAddresses to find the active
// physical IPv4 gateway and non-tunnel DNS servers without locale-dependent CLI parsing.
func DiscoverWindowsDNSAndGateway() (gateway string, dnsServers []string) {
	const flags = windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_INCLUDE_GATEWAYS
	size := uint32(15000)
	buf := make([]byte, size)
	for i := 0; i < 3; i++ {
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err == windows.ERROR_BUFFER_OVERFLOW {
			buf = make([]byte, size)
			continue
		}
		return defaultGatewayFallback(), nil
	}

	seenDNS := map[string]bool{}
	bestMetric := uint32(0xFFFFFFFF)

	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		if cur.OperStatus != windows.IfOperStatusUp {
			continue
		}
		if cur.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		friendly := strings.ToLower(windows.UTF16PtrToString(cur.FriendlyName))
		desc := strings.ToLower(windows.UTF16PtrToString(cur.Description))
		if strings.Contains(friendly, "betterpwdtt") || strings.Contains(friendly, "pwdtt") || strings.Contains(desc, "wintun") {
			continue
		}

		// Collect physical gateway (pick lowest IPv4 interface metric)
		for gw := cur.FirstGatewayAddress; gw != nil; gw = gw.Next {
			if ip := sockaddrToIPv4(gw.Address.Sockaddr); ip != "" {
				if gateway == "" || cur.Ipv4Metric < bestMetric {
					gateway = ip
					bestMetric = cur.Ipv4Metric
				}
			}
		}

		// Collect non-loopback IPv4 DNS servers
		for d := cur.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := sockaddrToIPv4(d.Address.Sockaddr); ip != "" {
				parsed := net.ParseIP(ip)
				if parsed != nil && !parsed.IsLoopback() && !parsed.IsUnspecified() && !seenDNS[ip] {
					seenDNS[ip] = true
					dnsServers = append(dnsServers, ip)
				}
			}
		}
	}

	if gateway == "" {
		gateway = defaultGatewayFallback()
	}
	return gateway, dnsServers
}

func mergeDNSLists(primary, secondary []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(primary)+len(secondary))
	for _, list := range [][]string{primary, secondary} {
		for _, item := range list {
			s := strings.TrimSpace(item)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func effectiveDNSFallback(configured []string) []string {
	_, physDNS := DiscoverWindowsDNSAndGateway()
	return mergeDNSLists(physDNS, configured)
}

func sockaddrToIPv4(sa *syscall.RawSockaddrAny) string {
	if sa == nil || sa.Addr.Family != windows.AF_INET {
		return ""
	}
	in4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
	ip := net.IPv4(in4.Addr[0], in4.Addr[1], in4.Addr[2], in4.Addr[3])
	if ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// IsProcessElevated returns true if the current process runs with administrator privileges.
func IsProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func defaultGatewayFallback() string {
	out, err := runHiddenCmd("cmd", "/c", "route print 0.0.0.0")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			return fields[2]
		}
	}
	return ""
}
