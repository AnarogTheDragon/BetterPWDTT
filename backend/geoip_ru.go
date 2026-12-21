package backend

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"net/netip"
	"strings"
	"sync"
)

//go:embed geoipassets/ru_ipv4.txt.gz
var embeddedGeoIPRuGZ []byte

// GeoIPRUInfo describes the embedded offline Russia IPv4 CIDR dataset.
type GeoIPRUInfo struct {
	Country     string `json:"country"`
	PrefixCount int    `json:"prefixCount"`
	Source      string `json:"source"`
	UpdatedAt   string `json:"updatedAt"`
}

var (
	geoIPRuOnce    sync.Once
	geoIPRuCIDRs   []string
	geoIPRuUpdated string
)

// knownPublicDNSAddrs must never be excluded from the VPN tunnel by GeoIP lists,
// otherwise system/browser tunnel DNS could leak in plaintext over UDP/53.
var knownPublicDNSAddrs = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("1.0.0.1"),
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("8.8.4.4"),
	netip.MustParseAddr("9.9.9.9"),
	netip.MustParseAddr("149.112.112.112"),
}

func isSafeGeoIPExcludePrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() || !pfx.Addr().Is4() || pfx.Bits() == 0 {
		return false
	}
	addr := pfx.Addr()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsPrivate() {
		return false
	}
	for _, dns := range knownPublicDNSAddrs {
		if pfx.Contains(dns) {
			return false
		}
	}
	return true
}

func loadGeoIPRu() {
	geoIPRuOnce.Do(func() {
		geoIPRuUpdated = "2026-12-21"
		gz, err := gzip.NewReader(bytes.NewReader(embeddedGeoIPRuGZ))
		if err != nil {
			return
		}
		defer gz.Close()

		seen := make(map[netip.Prefix]bool, 9000)
		out := make([]string, 0, 9000)
		sc := bufio.NewScanner(gz)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "#") {
				if rest, ok := strings.CutPrefix(line, "# Updated:"); ok {
					if v := strings.TrimSpace(rest); v != "" {
						geoIPRuUpdated = v
					}
				}
				continue
			}
			pfx, err := netip.ParsePrefix(line)
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			if !isSafeGeoIPExcludePrefix(pfx) || seen[pfx] {
				continue
			}
			seen[pfx] = true
			out = append(out, pfx.String())
		}
		geoIPRuCIDRs = out
	})
}

// GeoIPRUCIDRs returns a copy of the offline aggregated Russia IPv4 CIDR prefixes.
func GeoIPRUCIDRs() []string {
	loadGeoIPRu()
	return append([]string(nil), geoIPRuCIDRs...)
}

// GetGeoIPRUInfo returns metadata about the embedded offline Russia IPv4 database.
func GetGeoIPRUInfo() GeoIPRUInfo {
	loadGeoIPRu()
	return GeoIPRUInfo{
		Country:     "RU",
		PrefixCount: len(geoIPRuCIDRs),
		Source:      "RIPE NCC (offline)",
		UpdatedAt:   geoIPRuUpdated,
	}
}

// BlockedSitesWhitelistPreset returns a curated starter list of domains frequently blocked in Russia.
func BlockedSitesWhitelistPreset() string {
	return strings.TrimSpace(`
# YouTube
youtube.com
www.youtube.com
m.youtube.com
youtu.be
googlevideo.com
ytimg.com
i.ytimg.com
yt3.ggpht.com

# Meta (Facebook, Instagram, WhatsApp)
facebook.com
www.facebook.com
fbcdn.net
instagram.com
www.instagram.com
cdninstagram.com
whatsapp.com
web.whatsapp.com
whatsapp.net

# X (Twitter) & Bluesky
x.com
twitter.com
api.x.com
pbs.twimg.com
abs.twimg.com
t.co
bsky.app
bsky.social
bsky.network
cdn.bsky.app

# Discord & community
discord.com
discord.gg
discordapp.com
cdn.discordapp.com
gateway.discord.gg
rutracker.org
ntc.party
soundcloud.com
`) + "\n"
}
