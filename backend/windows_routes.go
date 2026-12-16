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
	procDeleteIpForwardEntry2    = modIphlpapi.NewProc("DeleteIpForwardEntry2")
	procConvertAliasToLuid       = modIphlpapi.NewProc("ConvertInterfaceAliasToLuid")
)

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
func cleanupRoutesViaIPHelper(alias, gateway string, excludeCIDRs []string, logf func(string)) int {
	luid, indices := findInterfaceLUIDAndIndices(alias)
	excludeMap := parseExcludePrefixMap(excludeCIDRs)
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

// resetBetterPWDTTAdapterConfig deletes active and persistent netsh routes tied to BetterPWDTT
// and resets interface IP, DNS, and metric back to automatic/DHCP defaults if the adapter exists.
func resetBetterPWDTTAdapterConfig(alias, gateway string, excludeCIDRs, tunnelCIDRs []string, logf func(string)) {
	for _, cidr := range excludeCIDRs {
		if ip, mask, err := parseCIDRMask(cidr); err == nil && ip != "" {
			if gateway != "" {
				_, _ = runHiddenCmdQuiet("route", "delete", ip, "mask", mask, gateway)
			} else {
				_, _ = runHiddenCmdQuiet("route", "delete", ip)
			}
		}
	}

	// Deduplicate tunnel targets plus the standard default split-default prefixes.
	seen := map[string]bool{}
	targets := make([]string, 0, len(tunnelCIDRs)+2)
	for _, cidr := range append(append([]string(nil), tunnelCIDRs...), "0.0.0.0/1", "128.0.0.0/1") {
		c := strings.TrimSpace(cidr)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		targets = append(targets, c)
	}
	for _, cidr := range targets {
		// By default, netsh interface ip delete route removes entries from BOTH active and persistent stores.
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "delete", "route", cidr, alias)
	}

	cleanupRoutesViaIPHelper(alias, gateway, excludeCIDRs, logf)

	luid, indices := findInterfaceLUIDAndIndices(alias)
	if luid != 0 || len(indices) > 0 {
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "set", "dnsservers", "name="+alias, "source=dhcp")
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "set", "address", "name="+alias, "source=dhcp")
		_, _ = runHiddenCmdQuiet("netsh", "interface", "ip", "set", "interface", "interface="+alias, "metric=automatic")
	}
}
