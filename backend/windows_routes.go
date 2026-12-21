//go:build windows

package backend

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeIpForwardEntry = modIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2    = modIphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2    = modIphlpapi.NewProc("DeleteIpForwardEntry2")
	procConvertAliasToLuid       = modIphlpapi.NewProc("ConvertInterfaceAliasToLuid")
)

const (
	mibIPProtoNetMgmt        uint32 = 3
	errObjectAlreadyExists   uint32 = 5010
)

func rawSockaddrInetFromIPv4(addr netip.Addr) windows.RawSockaddrInet {
	var sa windows.RawSockaddrInet
	if !addr.Is4() {
		return sa
	}
	v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
	v4.Family = windows.AF_INET
	v4.Addr = addr.As4()
	return sa
}

// discoverPhysicalRouteTarget finds the active physical IPv4 interface LUID, index, and default gateway
// with the lowest IPv4 metric (skipping loopback and BetterPWDTT Wintun adapters).
func discoverPhysicalRouteTarget() (gateway string, ifLUID uint64, ifIndex uint32) {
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
		gw, _ := DiscoverWindowsDNSAndGateway()
		return gw, 0, 0
	}

	bestMetric := uint32(0xFFFFFFFF)
	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		if cur.OperStatus != windows.IfOperStatusUp || cur.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		friendly := strings.ToLower(windows.UTF16PtrToString(cur.FriendlyName))
		desc := strings.ToLower(windows.UTF16PtrToString(cur.Description))
		if strings.Contains(friendly, "betterpwdtt") || strings.Contains(friendly, "pwdtt") || strings.Contains(desc, "wintun") {
			continue
		}
		for gw := cur.FirstGatewayAddress; gw != nil; gw = gw.Next {
			if ip := sockaddrToIPv4(gw.Address.Sockaddr); ip != "" {
				if gateway == "" || cur.Ipv4Metric < bestMetric {
					gateway = ip
					ifLUID = cur.Luid
					ifIndex = cur.IfIndex
					bestMetric = cur.Ipv4Metric
				}
				break
			}
		}
	}
	if gateway == "" {
		gw, _ := DiscoverWindowsDNSAndGateway()
		gateway = gw
	}
	return gateway, ifLUID, ifIndex
}

func createIpForwardEntry2(ifLUID uint64, ifIndex uint32, prefix netip.Prefix, nextHop netip.Addr, metric uint32) (created bool, err error) {
	if ifLUID == 0 && ifIndex == 0 {
		return false, fmt.Errorf("missing interface LUID/index")
	}
	if err := procInitializeIpForwardEntry.Find(); err != nil {
		return false, err
	}
	if err := procCreateIpForwardEntry2.Find(); err != nil {
		return false, err
	}

	var row windows.MibIpForwardRow2
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = ifLUID
	row.InterfaceIndex = ifIndex
	row.DestinationPrefix.Prefix = rawSockaddrInetFromIPv4(prefix.Masked().Addr())
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	row.NextHop = rawSockaddrInetFromIPv4(nextHop)
	row.Metric = metric
	row.Protocol = mibIPProtoNetMgmt

	r1, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 == 0 {
		return true, nil
	}
	if uint32(r1) == errObjectAlreadyExists {
		return false, nil
	}
	return false, syscall.Errno(r1)
}

// addIPv4RoutesViaIPHelper batch-inserts IPv4 routes directly via iphlpapi.dll CreateIpForwardEntry2.
// NextHop may be empty ("") or "0.0.0.0" for on-link virtual adapter routes (e.g. Wintun).
func addIPv4RoutesViaIPHelper(ifLUID uint64, ifIndex uint32, nextHop string, metric uint32, cidrs []string) (added []string, skippedExisting int, failed int) {
	nhAddr := netip.AddrFrom4([4]byte{0, 0, 0, 0})
	if trimmed := strings.TrimSpace(nextHop); trimmed != "" {
		parsed, err := netip.ParseAddr(trimmed)
		if err != nil || !parsed.Is4() {
			return nil, 0, len(cidrs)
		}
		nhAddr = parsed
	}
	seen := make(map[netip.Prefix]bool, len(cidrs))
	added = make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			c += "/32"
		}
		pfx, err := netip.ParsePrefix(c)
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		pfx = pfx.Masked()
		if seen[pfx] {
			continue
		}
		seen[pfx] = true
		created, err := createIpForwardEntry2(ifLUID, ifIndex, pfx, nhAddr, metric)
		if err != nil {
			failed++
			continue
		}
		if created {
			added = append(added, pfx.String())
		} else {
			skippedExisting++
		}
	}
	return added, skippedExisting, failed
}

func ipv4FromRawSockaddr(sa windows.RawSockaddrInet) (netip.Addr, bool) {
	if sa.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
	return netip.AddrFrom4(v4.Addr), true
}

func prefixFromMibRow(row windows.MibIpForwardRow2) (netip.Prefix, bool) {
	addr, ok := ipv4FromRawSockaddr(row.DestinationPrefix.Prefix)
	if !ok {
		return netip.Prefix{}, false
	}
	bits := int(row.DestinationPrefix.PrefixLength)
	if bits < 0 || bits > 32 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func findInterfaceLUIDAndIndices(alias string) (uint64, map[uint32]bool) {
	var luid uint64
	if aliasPtr, err := windows.UTF16PtrFromString(alias); err == nil && procConvertAliasToLuid.Find() == nil {
		var tmpLuid uint64
		r1, _, _ := procConvertAliasToLuid.Call(
			uintptr(unsafe.Pointer(aliasPtr)),
			uintptr(unsafe.Pointer(&tmpLuid)),
		)
		if r1 == 0 {
			luid = tmpLuid
		}
	}

	indices := map[uint32]bool{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if strings.EqualFold(iface.Name, alias) && iface.Index > 0 {
				indices[uint32(iface.Index)] = true
			}
		}
	}
	return luid, indices
}

func deleteIpForwardEntry2(row *windows.MibIpForwardRow2) error {
	if row == nil {
		return nil
	}
	if err := procDeleteIpForwardEntry2.Find(); err != nil {
		return err
	}
	r1, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

// hasBetterPWDTTRoutes reports whether the Windows IPv4 routing table still holds active routes
// on the BetterPWDTT virtual adapter.
func hasBetterPWDTTRoutes(alias string) bool {
	luid, indices := findInterfaceLUIDAndIndices(alias)
	if luid == 0 && len(indices) == 0 {
		return false
	}

	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil || table == nil {
		return false
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	for _, row := range table.Rows() {
		if (luid != 0 && row.InterfaceLuid == luid) || indices[row.InterfaceIndex] {
			if prefix, ok := prefixFromMibRow(row); ok {
				addr := prefix.Addr()
				if !addr.IsMulticast() && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255}) && prefix.Bits() < 32 {
					return true
				}
			}
		}
	}
	return false
}

func parseExcludePrefixMap(cidrs []string) map[netip.Prefix]bool {
	out := make(map[netip.Prefix]bool, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			raw += "/32"
		}
		if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() {
			out[p.Masked()] = true
		}
	}
	return out
}

// cleanupRoutesViaIPHelper removes leftover IPv4 routes owned by the BetterPWDTT adapter
// and exact recorded bypass exclude routes pointing to the recorded physical gateway.
// Routes belonging to other VPN interfaces are never matched or touched.
func cleanupRoutesViaIPHelper(alias, gateway string, excludeCIDRs []string, includeRuGeoIP bool, logf func(string)) int {
	luid, indices := findInterfaceLUIDAndIndices(alias)
	excludeMap := parseExcludePrefixMap(excludeCIDRs)
	if includeRuGeoIP {
		for _, c := range GeoIPRUCIDRs() {
			if p, err := netip.ParsePrefix(c); err == nil && p.Addr().Is4() {
				excludeMap[p.Masked()] = true
			}
		}
	}
	gwAddr, gwErr := netip.ParseAddr(strings.TrimSpace(gateway))
	hasGW := gwErr == nil

	if luid == 0 && len(indices) == 0 && (!hasGW || len(excludeMap) == 0) {
		return 0
	}

	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil || table == nil {
		return 0
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	removed := 0
	rows := table.Rows()
	for i := range rows {
		row := rows[i]
		onBetterAdapter := (luid != 0 && row.InterfaceLuid == luid) || indices[row.InterfaceIndex]

		prefix, ok := prefixFromMibRow(row)
		if !ok {
			continue
		}
		addr := prefix.Addr()

		if onBetterAdapter {
			if addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				continue
			}
			rowCopy := row
			if err := deleteIpForwardEntry2(&rowCopy); err == nil {
				removed++
			}
			continue
		}

		if hasGW && len(excludeMap) > 0 && excludeMap[prefix] {
			if nextHop, ok := ipv4FromRawSockaddr(row.NextHop); ok && nextHop == gwAddr {
				rowCopy := row
				if err := deleteIpForwardEntry2(&rowCopy); err == nil {
					removed++
				}
			}
		}
	}
	if removed > 0 && logf != nil {
		logf(fmt.Sprintf("Removed %d leftover Windows routing entry(ies) via IP Helper", removed))
	}
	return removed
}

// resetBetterPWDTTAdapterConfig deletes active and persistent routes tied to BetterPWDTT
// using fast IP Helper APIs first, then resets interface IP, DNS, and metric back to DHCP defaults.
func resetBetterPWDTTAdapterConfig(alias, gateway string, excludeCIDRs, tunnelCIDRs []string, includeRuGeoIP bool, logf func(string)) {
	cleanupRoutesViaIPHelper(alias, gateway, excludeCIDRs, includeRuGeoIP, logf)

	// Also clear standard split-default routes from netsh persistent/active stores if any remain.
	seen := map[string]bool{}
	targets := make([]string, 0, 18)
	for _, cidr := range append([]string{"0.0.0.0/1", "128.0.0.0/1"}, tunnelCIDRs...) {
		c := strings.TrimSpace(cidr)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		targets = append(targets, c)
		if len(targets) >= 18 {
			break
		}
	}
	luid, indices := findInterfaceLUIDAndIndices(alias)
	if luid != 0 || len(indices) > 0 {
		for _, cidr := range targets {
			_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "delete", "route", cidr, alias)
		}
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "set", "dnsservers", "name="+alias, "source=dhcp")
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "set", "address", "name="+alias, "source=dhcp")
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "set", "interface", "interface="+alias, "metric=automatic")
	}
}
