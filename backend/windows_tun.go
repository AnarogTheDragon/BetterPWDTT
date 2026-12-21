//go:build windows

package backend

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"betterpwdtt/core"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	wintunAdapterName = "BetterPWDTT"
	wintunStaticGUID  = "{59B518DA-F85C-4DF7-BEE7-4B29E3063C43}"
	defaultTunMTU     = 1280
)

var (
	wintunDLLData []byte
	wintunOnce    sync.Once
)

// InitWintun registers the embedded wintun.dll payload.
func InitWintun(dll []byte) {
	wintunDLLData = dll
}

func ensureWintunDLL() error {
	if len(wintunDLLData) == 0 {
		return errors.New("wintun.dll not embedded")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dst := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if existing, err := os.ReadFile(dst); err == nil && bytes.Equal(existing, wintunDLLData) {
		return nil
	}
	return os.WriteFile(dst, wintunDLLData, 0o644)
}

// NOTE: Never exclude public DNS resolvers (e.g. 1.1.1.0/24, 8.8.8.0/24, 77.88.0.0/18) here:
// OS-wide exclude routes would leak all browser/system tunnel DNS outside Wintun in plaintext.
// BetterPWDTT's own GoDNS sockets bind directly to the physical NIC via core.DialDNSContext.
var vkBaseExcludeCIDRs = []string{
	"87.240.128.0/18", "87.240.192.0/19", "90.156.0.0/16",
	"93.186.224.0/21", "95.142.192.0/21", "95.163.0.0/16",
	"95.213.0.0/18", "155.212.192.0/20", "185.16.28.0/22",
	"194.67.64.0/18", "195.82.146.0/23", "213.180.193.0/24",
	// RFC1918 LAN safety so local router/LAN shares remain reachable
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
}

type persistedRoutesState struct {
	Iface           string   `json:"iface"`
	Gateway         string   `json:"gateway"`
	ExcludeCIDRs    []string `json:"excludeCidrs"`
	TunnelCIDRs     []string `json:"tunnelCidrs"`
	RuGeoIPExcluded bool     `json:"ruGeoIpExcluded,omitempty"`
}

// TunApplyOptions controls DNS, split routing, offline GeoIP bypass, and WFP DNS leak guard behavior.
type TunApplyOptions struct {
	CustomDNS       string
	Whitelist       bool
	ExcludeRuGeoIP  bool
	BlockOutsideDNS bool
}

func routesStatePath() string {
	return filepath.Join(ConfigDir(), "routes_state.json")
}

func readPersistedRoutesState() (*persistedRoutesState, bool) {
	b, err := os.ReadFile(routesStatePath())
	if err != nil {
		return nil, false
	}
	var st persistedRoutesState
	if err := json.Unmarshal(b, &st); err != nil {
		return &persistedRoutesState{}, true
	}
	return &st, true
}

// WintunRawBridge adapts Wintun tun.Device for core.Dispatcher raw-IP mode.
type WintunRawBridge struct {
	dev     tun.Device
	readMu  sync.Mutex
	writeMu sync.Mutex
	closeMu sync.Mutex

	batchSize int
	bufs      [][]byte
	sizes     []int
	pending   int
	cursor    int
	closed    bool
}

func (b *WintunRawBridge) isClosed() bool {
	b.closeMu.Lock()
	c := b.closed
	b.closeMu.Unlock()
	return c
}

func newWintunRawBridge(dev tun.Device) *WintunRawBridge {
	bs := dev.BatchSize()
	if bs < 1 {
		bs = 1
	}
	bufs := make([][]byte, bs)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	return &WintunRawBridge{
		dev:       dev,
		batchSize: bs,
		bufs:      bufs,
		sizes:     make([]int, bs),
	}
}

func (b *WintunRawBridge) Desc() string { return "wintun-raw:" + wintunAdapterName }

func (b *WintunRawBridge) ReadPacket(dst []byte) (int, error) {
	if b.isClosed() {
		return 0, os.ErrClosed
	}
	b.readMu.Lock()
	defer b.readMu.Unlock()
	if b.isClosed() {
		return 0, os.ErrClosed
	}
	for b.cursor >= b.pending {
		if b.isClosed() {
			return 0, os.ErrClosed
		}
		n, err := b.dev.Read(b.bufs, b.sizes, 0)
		if err != nil {
			return 0, err
		}
		b.pending = n
		b.cursor = 0
	}
	sz := b.sizes[b.cursor]
	if sz > len(dst) {
		sz = len(dst)
	}
	copy(dst, b.bufs[b.cursor][:sz])
	b.cursor++
	return sz, nil
}

func (b *WintunRawBridge) WritePacket(pkt []byte) error {
	if b.isClosed() {
		return os.ErrClosed
	}
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if b.isClosed() {
		return os.ErrClosed
	}
	_, err := b.dev.Write([][]byte{pkt}, 0)
	return err
}

func (b *WintunRawBridge) Close() {
	b.closeMu.Lock()
	b.closed = true
	b.closeMu.Unlock()
}

// WindowsTunManager manages Wintun interface, wireguard-go, and Windows routes for VPN & RawTUN modes.
type WindowsTunManager struct {
	mu                 sync.Mutex
	activeTun          tun.Device
	activeWG           *device.Device
	activeRaw          *WintunRawBridge
	physGW             string
	physLUID           uint64
	physIfIndex        uint32
	ruGeoIPExcluded    bool
	activeExcludeCIDRs []string
	activeTunnelCIDRs  []string
	excludeSet         map[string]bool
	dnsGuard           *wfpDNSLeakGuard
}

func NewWindowsTunManager() *WindowsTunManager {
	return &WindowsTunManager{
		excludeSet: map[string]bool{},
		dnsGuard:   &wfpDNSLeakGuard{},
	}
}

// ApplyWG brings up Wintun + wireguard-go and installs split-default + bypass routes.
func (m *WindowsTunManager) ApplyWG(conf string, turnIPs, bypassCIDRs []string, opts TunApplyOptions, logf func(string)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.teardownLocked()

	if err := ensureWintunDLL(); err != nil {
		return fmt.Errorf("extract wintun.dll: %w", err)
	}

	addr, dnsCSV, mtuVal, wgConf := parseWGQuickConfig(conf)
	if addr == "" {
		return errors.New("Address missing in WireGuard config")
	}
	if mtuVal <= 0 {
		mtuVal = defaultTunMTU
	}

	guid, _ := windows.GUIDFromString(wintunStaticGUID)
	logf(appTrf("Creating Wintun adapter %q (MTU %d)...", "Создание Wintun адаптера %q (MTU %d)...", wintunAdapterName, mtuVal))
	tunDev, err := tun.CreateTUNWithRequestedGUID(wintunAdapterName, &guid, mtuVal)
	if err != nil {
		return fmt.Errorf("create Wintun TUN: %w", err)
	}
	m.activeTun = tunDev

	logger := &device.Logger{
		Verbosef: func(format string, args ...interface{}) {
			if core.IsVerboseLogging() {
				logf("[WG] " + fmt.Sprintf(format, args...))
			}
		},
		Errorf: func(format string, args ...interface{}) {
			logf("[ERROR] [WG] " + fmt.Sprintf(format, args...))
		},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	m.activeWG = dev

	if err := dev.IpcSetOperation(strings.NewReader(wgConfToUAPI(wgConf))); err != nil {
		m.teardownLocked()
		return fmt.Errorf("WireGuard IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		m.teardownLocked()
		return fmt.Errorf("WireGuard Up: %w", err)
	}

	if err := m.configureInterfaceAndRoutesLocked(addr, dnsCSV, mtuVal, turnIPs, bypassCIDRs, opts, logf); err != nil {
		m.teardownLocked()
		return err
	}
	logf(appTr("WireGuard tunnel is up", "WireGuard туннель поднят"))
	return nil
}

// ApplyRaw brings up Wintun without WireGuard and returns a RawPacketIO bridge for core.Dispatcher.
func (m *WindowsTunManager) ApplyRaw(rawConf string, turnIPs, bypassCIDRs []string, opts TunApplyOptions, logf func(string)) (core.RawPacketIO, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.teardownLocked()

	if err := ensureWintunDLL(); err != nil {
		return nil, fmt.Errorf("extract wintun.dll: %w", err)
	}

	trimmed := strings.TrimPrefix(strings.TrimSpace(rawConf), "RAWCONF:")
	parts := strings.Split(trimmed, "|")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid RAWCONF: %q", rawConf)
	}
	ipAddr := strings.TrimSpace(parts[0])
	dnsCSV := strings.TrimSpace(parts[1])
	mtuVal, err := strconv.Atoi(strings.TrimSpace(parts[2]))
	if err != nil || mtuVal <= 0 {
		mtuVal = defaultTunMTU
	}

	guid, _ := windows.GUIDFromString(wintunStaticGUID)
	logf(appTrf("Creating Raw Wintun adapter %q (%s, MTU %d)...", "Создание Raw Wintun адаптера %q (%s, MTU %d)...", wintunAdapterName, ipAddr, mtuVal))
	tunDev, err := tun.CreateTUNWithRequestedGUID(wintunAdapterName, &guid, mtuVal)
	if err != nil {
		return nil, fmt.Errorf("create Wintun TUN: %w", err)
	}
	m.activeTun = tunDev

	if err := m.configureInterfaceAndRoutesLocked(ipAddr+"/16", dnsCSV, mtuVal, turnIPs, bypassCIDRs, opts, logf); err != nil {
		m.teardownLocked()
		return nil, err
	}

	bridge := newWintunRawBridge(tunDev)
	m.activeRaw = bridge
	logf(appTrf("Raw-IP tunnel is active (IP %s)", "Raw-IP туннель активен (IP %s)", ipAddr))
	return bridge, nil
}

func (m *WindowsTunManager) configureInterfaceAndRoutesLocked(
	cidrAddr, dnsCSV string,
	mtuVal int,
	turnIPs, userBypassCIDRs []string,
	opts TunApplyOptions,
	logf func(string),
) error {
	host, mask, err := parseCIDRMask(cidrAddr)
	if err != nil || host == "" {
		return fmt.Errorf("invalid tunnel IP %q", cidrAddr)
	}

	// Discover physical gateway + interface LUID before touching tunnel routes.
	gw, physLUID, physIdx := discoverPhysicalRouteTarget()
	m.physGW = gw
	m.physLUID = physLUID
	m.physIfIndex = physIdx
	if gw != "" {
		logf(appTrf("Physical gateway: %s", "Физический шлюз: %s", gw))
	}

	logf(appTrf("[TUN] Configuring interface %q: IP=%s/%s MTU=%d metric=5", "[TUN] Настройка интерфейса %q: IP=%s/%s MTU=%d metric=5", wintunAdapterName, host, mask, mtuVal))
	if out, err := runHiddenCmd("netsh", "interface", "ip", "set", "address",
		"name="+wintunAdapterName, "source=static", host, mask, "store=active"); err != nil {
		return fmt.Errorf("set interface IP: %w (%s)", err, out)
	}
	_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "subinterface",
		wintunAdapterName, fmt.Sprintf("mtu=%d", mtuVal), "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ip", "set", "interface",
		"interface="+wintunAdapterName, "metric=5", "store=active")

	// Apply DNS servers on Wintun adapter (user customDns overrides server-pushed DNS).
	dnsList := resolveTunnelDNSList(dnsCSV, opts.CustomDNS)
	if len(dnsList) > 0 {
		logf(appTrf("Tunnel DNS: %s", "DNS туннеля: %s", strings.Join(dnsList, ", ")))
		_, _ = runHiddenCmd("netsh", "interface", "ip", "set", "dnsservers",
			"name="+wintunAdapterName, "source=static", "address="+dnsList[0], "register=none", "validate=no")
		for i := 1; i < len(dnsList); i++ {
			_, _ = runHiddenCmd("netsh", "interface", "ip", "add", "dnsservers",
				"name="+wintunAdapterName, "address="+dnsList[i], fmt.Sprintf("index=%d", i+1), "validate=no")
		}
	}

	// Install physical-gateway bypass routes for TURN relays, VK CIDRs, user bypasses, and optional offline RU GeoIP.
	m.excludeSet = map[string]bool{}
	m.ruGeoIPExcluded = false
	var smallExcludes []string
	var geoIPAdded int
	if gw != "" {
		baseCandidates := make([]string, 0, len(turnIPs)+len(vkBaseExcludeCIDRs)+len(userBypassCIDRs))
		for _, ip := range turnIPs {
			if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil && parsed.To4() != nil {
				baseCandidates = append(baseCandidates, parsed.String()+"/32")
			}
		}
		baseCandidates = append(baseCandidates, vkBaseExcludeCIDRs...)
		if !opts.Whitelist {
			baseCandidates = append(baseCandidates, userBypassCIDRs...)
		}

		if physLUID != 0 || physIdx != 0 {
			added, _, failed := addIPv4RoutesViaIPHelper(physLUID, physIdx, gw, 1, baseCandidates)
			for _, c := range added {
				m.excludeSet[c] = true
				smallExcludes = append(smallExcludes, c)
			}
			if failed > 0 {
				core.VerboseWarnf("[ROUTE] %d base exclude route(s) failed via IP Helper", failed)
			}
		} else {
			for _, c := range baseCandidates {
				c = strings.TrimSpace(c)
				if c == "" || m.excludeSet[c] {
					continue
				}
				rIP, rMask, rErr := parseCIDRMask(c)
				if rErr != nil {
					continue
				}
				if _, err := runHiddenCmd("route", "add", rIP, "mask", rMask, gw); err == nil {
					m.excludeSet[c] = true
					smallExcludes = append(smallExcludes, c)
				} else {
					core.VerboseErrorf("[ROUTE] exclude route add %s/%s via %s failed: %v", rIP, rMask, gw, err)
				}
			}
		}

		if !opts.Whitelist && opts.ExcludeRuGeoIP {
			ruCIDRs := GeoIPRUCIDRs()
			if len(ruCIDRs) > 0 && (physLUID != 0 || physIdx != 0) {
				addedGeo, _, failedGeo := addIPv4RoutesViaIPHelper(physLUID, physIdx, gw, 1, ruCIDRs)
				geoIPAdded = len(addedGeo)
				m.ruGeoIPExcluded = true
				logf(appTrf(
					"[TUN] Russia Mode (offline GeoIP RU): added %d direct bypass route(s) via %s (skipped/failed=%d)",
					"[TUN] Режим России (офлайн GeoIP RU): добавлено %d прямых маршрутов через %s (пропущено/ошибок=%d)",
					geoIPAdded, gw, failedGeo,
				))
			} else if len(ruCIDRs) > 0 {
				logf(appTr(
					"[TUN] Warning: physical adapter LUID unavailable; skipped offline Russia GeoIP routes",
					"[TUN] Предупреждение: не определён LUID физического адаптера; офлайн-маршруты GeoIP RU пропущены",
				))
			}
		}
	}
	m.activeExcludeCIDRs = smallExcludes
	if gw != "" {
		logf(appTrf("[TUN] Bypass exclusions via gateway %s: added %d base route(s)", "[TUN] Исключения (bypass) через шлюз %s: добавлено %d базовых маршрут(ов)", gw, len(smallExcludes)))
	}

	// Install tunnel routes (split default 0.0.0.0/1 + 128.0.0.0/1, or whitelist-only CIDRs).
	var tunnelTargets []string
	if opts.Whitelist {
		for _, c := range userBypassCIDRs {
			if _, _, err := parseCIDRMask(c); err == nil {
				tunnelTargets = append(tunnelTargets, c)
			}
		}
		// Ensure tunnel DNS servers route through Wintun when DNS leak guard is active in Whitelist mode.
		if opts.BlockOutsideDNS {
			for _, dnsIP := range dnsList {
				tunnelTargets = append(tunnelTargets, dnsIP+"/32")
			}
		}
	} else {
		tunnelTargets = []string{"0.0.0.0/1", "128.0.0.0/1"}
	}

	m.activeTunnelCIDRs = append([]string(nil), tunnelTargets...)
	m.saveRoutesStateLocked()
	var appliedTunnel []string
	tunLUID, tunIndices := findInterfaceLUIDAndIndices(wintunAdapterName)
	var tunIdx uint32
	for idx := range tunIndices {
		tunIdx = idx
		break
	}
	if opts.Whitelist && len(tunnelTargets) > 8 && (tunLUID != 0 || tunIdx != 0) {
		addedTun, _, failedTun := addIPv4RoutesViaIPHelper(tunLUID, tunIdx, "0.0.0.0", 5, tunnelTargets)
		appliedTunnel = addedTun
		if failedTun > 0 {
			core.VerboseWarnf("[ROUTE] %d whitelist tunnel route(s) failed via IP Helper", failedTun)
		}
	} else {
		for _, cidr := range tunnelTargets {
			if out, err := runHiddenCmd("netsh", "interface", "ip", "add", "route", cidr, wintunAdapterName, "metric=5", "store=active"); err != nil {
				logf(fmt.Sprintf("Route warning %s: %v (%s)", cidr, err, out))
			} else {
				appliedTunnel = append(appliedTunnel, cidr)
			}
		}
	}
	m.activeTunnelCIDRs = appliedTunnel
	m.saveRoutesStateLocked()
	if len(appliedTunnel) <= 6 {
		logf(appTrf("[TUN] Tunnel routes (%s): %s", "[TUN] Маршруты туннеля (%s): %s", wintunAdapterName, strings.Join(appliedTunnel, ", ")))
	} else {
		logf(appTrf("[TUN] Tunnel routes (%s): %d whitelist route(s) installed", "[TUN] Маршруты туннеля (%s): установлено %d маршрутов белого списка", wintunAdapterName, len(appliedTunnel)))
	}

	// Activate dynamic WFP DNS leak protection if enabled by the user.
	if opts.BlockOutsideDNS && m.dnsGuard != nil {
		if tunLUID == 0 {
			tunLUID, _ = findInterfaceLUIDAndIndices(wintunAdapterName)
		}
		if err := m.dnsGuard.Enable(tunLUID); err != nil {
			logf(appTrf(
				"[TUN] Warning: Windows DNS leak protection (WFP) could not be enabled: %v",
				"[TUN] Предупреждение: не удалось включить защиту от утечек DNS (WFP): %v",
				err,
			))
		} else {
			logf(appTr(
				"[TUN] Windows DNS leak protection (dynamic WFP) enabled: blocking outside plaintext port 53 (IPv4/IPv6)",
				"[TUN] Защита от утечек DNS Windows (динамический WFP) включена: открытый порт 53 вне туннеля (IPv4/IPv6) заблокирован",
			))
		}
	}
	return nil
}

// AddDynamicExcludeIPs adds /32 bypass routes via physical gateway for newly discovered TURN/peer IPs.
func (m *WindowsTunManager) AddDynamicExcludeIPs(ips []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeTun == nil || m.physGW == "" {
		return
	}
	changed := false
	var pending []string
	for _, raw := range ips {
		parsed := net.ParseIP(strings.TrimSpace(raw))
		if parsed == nil || parsed.To4() == nil {
			continue
		}
		cidr := parsed.String() + "/32"
		if m.excludeSet[cidr] {
			continue
		}
		pending = append(pending, cidr)
	}
	if len(pending) == 0 {
		return
	}
	if m.physLUID != 0 || m.physIfIndex != 0 {
		added, _, _ := addIPv4RoutesViaIPHelper(m.physLUID, m.physIfIndex, m.physGW, 1, pending)
		for _, cidr := range added {
			m.excludeSet[cidr] = true
			m.activeExcludeCIDRs = append(m.activeExcludeCIDRs, cidr)
			changed = true
			core.DebugLogf("[ROUTE] dynamic exclude route added: %s via %s", cidr, m.physGW)
		}
	} else {
		for _, cidr := range pending {
			ip := strings.TrimSuffix(cidr, "/32")
			if _, err := runHiddenCmd("route", "add", ip, "mask", "255.255.255.255", m.physGW); err == nil {
				m.excludeSet[cidr] = true
				m.activeExcludeCIDRs = append(m.activeExcludeCIDRs, cidr)
				changed = true
				core.DebugLogf("[ROUTE] dynamic exclude route added: %s via %s", ip, m.physGW)
			} else {
				core.VerboseErrorf("[ROUTE] dynamic exclude route add %s via %s failed: %v", ip, m.physGW, err)
			}
		}
	}
	if changed {
		m.saveRoutesStateLocked()
	}
}

// Teardown removes routes and closes Wintun / WireGuard / RawBridge cleanly.
// CloseDevices immediately closes Wintun/WireGuard device handles so any blocked packet readers
// exit cleanly before waiting for worker shutdown.
func (m *WindowsTunManager) CloseDevices() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeDevicesLocked()
}

func (m *WindowsTunManager) closeDevicesLocked() {
	if m.dnsGuard != nil {
		m.dnsGuard.Disable()
	}
	if m.activeRaw != nil {
		m.activeRaw.Close()
		m.activeRaw = nil
	}
	if m.activeWG != nil {
		m.activeWG.Close()
		m.activeWG = nil
	}
	if m.activeTun != nil {
		_ = m.activeTun.Close()
		m.activeTun = nil
	}
}

func (m *WindowsTunManager) Teardown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.teardownLocked()
}

func (m *WindowsTunManager) teardownLocked() {
	hadState := m.activeRaw != nil || m.activeWG != nil || m.activeTun != nil || len(m.activeExcludeCIDRs) > 0 || len(m.activeTunnelCIDRs) > 0 || m.ruGeoIPExcluded
	m.closeDevicesLocked()
	resetBetterPWDTTAdapterConfig(wintunAdapterName, m.physGW, m.activeExcludeCIDRs, m.activeTunnelCIDRs, m.ruGeoIPExcluded, func(msg string) {
		core.DebugLogf("[TUN] %s", msg)
	})
	if hadState {
		core.DebugLogf("[TUN] Teardown complete (excludes=%d, ruGeoIP=%v, tunnelRoutes=%d)", len(m.activeExcludeCIDRs), m.ruGeoIPExcluded, len(m.activeTunnelCIDRs))
	}
	m.activeExcludeCIDRs = nil
	m.excludeSet = map[string]bool{}
	m.physGW = ""
	m.physLUID = 0
	m.physIfIndex = 0
	m.ruGeoIPExcluded = false
	m.activeTunnelCIDRs = nil
	_ = os.Remove(routesStatePath())
}

func (m *WindowsTunManager) saveRoutesStateLocked() {
	data, _ := json.Marshal(persistedRoutesState{
		Iface:           wintunAdapterName,
		Gateway:         m.physGW,
		ExcludeCIDRs:    m.activeExcludeCIDRs,
		TunnelCIDRs:     m.activeTunnelCIDRs,
		RuGeoIPExcluded: m.ruGeoIPExcluded,
	})
	_ = AtomicWrite(routesStatePath(), data, 0o600)
}

// CleanupStaleRoutes cleans routes left behind by an unclean process exit.
func CleanupStaleRoutes(logf func(string)) {
	raw, err := os.ReadFile(routesStatePath())
	if err != nil {
		return
	}
	var st persistedRoutesState
	if json.Unmarshal(raw, &st) == nil {
		iface := st.Iface
		if strings.TrimSpace(iface) == "" {
			iface = wintunAdapterName
		}
		cleanupRoutesViaIPHelper(iface, st.Gateway, st.ExcludeCIDRs, st.RuGeoIPExcluded, logf)
		for i, cidr := range st.TunnelCIDRs {
			if i >= 16 {
				break
			}
			_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "delete", "route", cidr, iface)
		}
		if logf != nil {
			logf(appTr("Cleaned up leftover routes from previous session", "Очищены незакрытые маршруты прошлой сессии"))
		}
	}
	_ = os.Remove(routesStatePath())
}

// ─── Config & CIDR Helpers ───

func parseIPv4CSV(csv string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if ip := net.ParseIP(p); ip != nil && ip.To4() != nil {
			s := ip.To4().String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func resolveTunnelDNSList(serverDNS, customDNS string) []string {
	if custom := parseIPv4CSV(customDNS); len(custom) > 0 {
		return custom
	}
	if srv := parseIPv4CSV(serverDNS); len(srv) > 0 {
		return srv
	}
	return []string{"1.1.1.1", "1.0.0.1"}
}

func parseDNSList(csv string) []string {
	return resolveTunnelDNSList(csv, "")
}

func parseWGQuickConfig(conf string) (addr, dnsCSV string, mtu int, wgConf string) {
	var out strings.Builder
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if parts := strings.SplitN(trimmed, "=", 2); len(parts) == 2 {
			k := strings.ToLower(strings.TrimSpace(parts[0]))
			v := strings.TrimSpace(parts[1])
			switch k {
			case "address":
				addr = v
				continue
			case "dns":
				dnsCSV = v
				continue
			case "mtu":
				mtu, _ = strconv.Atoi(v)
				continue
			}
		}
		out.WriteString(line + "\n")
	}
	wgConf = out.String()
	return
}

func wgConfToUAPI(wgConf string) string {
	var sb strings.Builder
	inPeer := false
	for _, line := range strings.Split(wgConf, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "[Interface]" {
			inPeer = false
			continue
		}
		if trimmed == "[Peer]" {
			if inPeer {
				sb.WriteString("\n")
			}
			inPeer = true
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "privatekey":
			sb.WriteString("private_key=" + b64KeyToHex(val) + "\n")
		case "listenport":
			sb.WriteString("listen_port=" + val + "\n")
		case "publickey":
			sb.WriteString("public_key=" + b64KeyToHex(val) + "\n")
		case "presharedkey":
			sb.WriteString("preshared_key=" + b64KeyToHex(val) + "\n")
		case "endpoint":
			sb.WriteString("endpoint=" + val + "\n")
		case "allowedips":
			for _, c := range strings.Split(val, ",") {
				if c = strings.TrimSpace(c); c != "" {
					sb.WriteString("allowed_ip=" + c + "\n")
				}
			}
		case "persistentkeepalive":
			sb.WriteString("persistent_keepalive_interval=" + val + "\n")
		}
	}
	sb.WriteString("\n")
	return sb.String()
}

func b64KeyToHex(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return b64
	}
	return hex.EncodeToString(raw)
}

func parseCIDRMask(cidr string) (ip, mask string, err error) {
	parts := strings.SplitN(strings.TrimSpace(cidr), "/", 2)
	if len(parts) != 2 {
		parsed := net.ParseIP(parts[0])
		if parsed == nil || parsed.To4() == nil {
			return "", "", fmt.Errorf("invalid IP %q", cidr)
		}
		return parsed.String(), "255.255.255.255", nil
	}
	parsed := net.ParseIP(parts[0])
	if parsed == nil || parsed.To4() == nil {
		return "", "", fmt.Errorf("invalid IPv4 %q", parts[0])
	}
	prefix, err := strconv.Atoi(parts[1])
	if err != nil || prefix < 0 || prefix > 32 {
		return "", "", fmt.Errorf("invalid prefix %q", parts[1])
	}
	var m uint32
	if prefix > 0 {
		m = ^uint32(0) << (32 - prefix)
	}
	mask = fmt.Sprintf("%d.%d.%d.%d", m>>24, (m>>16)&0xff, (m>>8)&0xff, m&0xff)
	return parsed.String(), mask, nil
}
