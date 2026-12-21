package backend

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"betterpwdtt/core"
)

const (
	MaxBypassRules            = 10000
	maxResolvedBypassPrefixes = 25000
	bypassResolveTTL          = 5 * time.Minute
)

// BypassBuildResult summarizes parsed & resolved IP/CIDR bypass routes.
type BypassBuildResult struct {
	CIDRs           []string `json:"cidrs"`
	Unresolved      []string `json:"unresolved"`
	ResolvedPreview []string `json:"resolvedPreview"`
	Truncated       bool     `json:"truncated"`
}

var (
	bypassCacheMu sync.Mutex
	bypassCache   = map[string]cachedBypassEntry{}
)

type cachedBypassEntry struct {
	expires time.Time
	cidrs   []string
}

// ParseBypassRules parses lines of IP/CIDR/wildcard/domain rules, stripping comments and URLs.
func ParseBypassRules(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		norm := normalizeBypassRuleInput(line)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
		if len(out) >= MaxBypassRules {
			break
		}
	}
	return out
}

func normalizeBypassRuleInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else if !isCIDROrWildcard(s) && strings.Contains(s, "/") {
		s = strings.SplitN(s, "/", 2)[0]
	}
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

func isCIDROrWildcard(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return strings.Contains(s, "*")
}

// parseStaticBypassRule converts IP, CIDR, or wildcard IPv4 into canonical CIDR(s).
func parseStaticBypassRule(rule string) ([]string, bool) {
	if addr, err := netip.ParseAddr(rule); err == nil && addr.Is4() {
		return []string{addr.String() + "/32"}, true
	}
	if pfx, err := netip.ParsePrefix(rule); err == nil && pfx.Addr().Is4() {
		return []string{pfx.Masked().String()}, true
	}
	if strings.Contains(rule, "*") {
		parts := strings.Split(rule, ".")
		if len(parts) != 4 {
			return nil, false
		}
		var octets [4]int
		prefixLen := 0
		sawWildcard := false
		for i, p := range parts {
			if p == "*" {
				sawWildcard = true
				octets[i] = 0
				continue
			}
			if sawWildcard {
				return nil, false
			}
			v, err := strconv.Atoi(p)
			if err != nil || v < 0 || v > 255 {
				return nil, false
			}
			octets[i] = v
			prefixLen += 8
		}
		if prefixLen == 0 {
			return nil, false
		}
		ipStr := fmt.Sprintf("%d.%d.%d.%d/%d", octets[0], octets[1], octets[2], octets[3], prefixLen)
		if pfx, err := netip.ParsePrefix(ipStr); err == nil {
			return []string{pfx.Masked().String()}, true
		}
	}
	return nil, false
}

func domainLookupHosts(rule string) []string {
	s := strings.ToLower(strings.TrimSpace(rule))
	if s == "" || strings.ContainsAny(s, " \t:/") {
		return nil
	}
	if strings.HasPrefix(s, "*.") {
		base := strings.TrimPrefix(s, "*.")
		if base == "" || !strings.Contains(base, ".") {
			return nil
		}
		return []string{base, "www." + base}
	}
	if !strings.Contains(s, ".") {
		return nil
	}
	return []string{s}
}

// BuildBypassCIDRs resolves all IP, CIDR, wildcard IP, and domain rules into IPv4 CIDRs.
func BuildBypassCIDRs(ctx context.Context, rawRules string, dnsServers []string) BypassBuildResult {
	return BuildBypassCIDRsWithOptions(ctx, rawRules, "", dnsServers, false)
}

// BuildBypassCIDRsWithOptions resolves rules into IPv4 CIDRs using GoDNS (including DoH) and
// encrypted DoH fallback when resolving blocked domains (e.g. whitelist mode in Russia).
func BuildBypassCIDRsWithOptions(ctx context.Context, rawRules string, goDNS string, dnsServers []string, preferEncrypted bool) BypassBuildResult {
	rules := ParseBypassRules(rawRules)
	var out BypassBuildResult
	seen := map[string]bool{}
	addCIDR := func(c string) bool {
		if len(out.CIDRs) >= maxResolvedBypassPrefixes {
			out.Truncated = true
			return false
		}
		if !seen[c] {
			seen[c] = true
			out.CIDRs = append(out.CIDRs, c)
		}
		return true
	}

	var domainRules []string
	for _, r := range rules {
		if cidrs, ok := parseStaticBypassRule(r); ok {
			for _, c := range cidrs {
				addCIDR(c)
			}
		} else {
			domainRules = append(domainRules, r)
		}
	}

	if len(domainRules) == 0 {
		return out
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 24)

	for _, rule := range domainRules {
		hosts := domainLookupHosts(rule)
		if len(hosts) == 0 {
			mu.Lock()
			out.Unresolved = append(out.Unresolved, rule)
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(rule string, hosts []string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ips := resolveHostsIPv4WithOptions(ctx, hosts, goDNS, dnsServers, preferEncrypted)
			mu.Lock()
			defer mu.Unlock()
			if len(ips) == 0 {
				out.Unresolved = append(out.Unresolved, rule)
				return
			}
			for _, ip := range ips {
				addCIDR(ip + "/32")
			}
			out.ResolvedPreview = append(out.ResolvedPreview, fmt.Sprintf("%s -> %s", rule, strings.Join(ips, ", ")))
		}(rule, hosts)
	}
	wg.Wait()
	return out
}

func resolveHostsIPv4WithOptions(ctx context.Context, hosts []string, goDNS string, dnsServers []string, preferEncrypted bool) []string {
	now := time.Now()
	key := fmt.Sprintf("%s|%v|%s", strings.ToLower(strings.TrimSpace(goDNS)), preferEncrypted, strings.Join(hosts, ","))
	bypassCacheMu.Lock()
	if ent, ok := bypassCache[key]; ok && now.Before(ent.expires) {
		bypassCacheMu.Unlock()
		return append([]string(nil), ent.cidrs...)
	}
	bypassCacheMu.Unlock()

	seen := map[string]bool{}
	var ips []string
	var mu sync.Mutex
	addIP := func(ip string) {
		mu.Lock()
		if !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
		mu.Unlock()
	}

	// When resolving whitelist/blocked domains (or when GoDNS is already DoH), query encrypted DoH first
	// so Russian UDP/53 NXDOMAIN interception cannot poison YouTube/WhatsApp/X/Facebook lookups.
	if preferEncrypted || core.IsGoDNSDoH(goDNS) {
		var dohWG sync.WaitGroup
		for _, h := range hosts {
			dohWG.Add(1)
			go func(host string) {
				defer dohWG.Done()
				dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				resolved, _, err := core.ResolveHostViaDoH(dctx, host, goDNS)
				if err != nil {
					core.VerboseErrorf("[DNS/Bypass/DoH] lookup %q failed: %v", host, err)
					return
				}
				for _, ip := range resolved {
					addIP(ip)
				}
			}(h)
		}
		dohWG.Wait()
	}

	// If DoH did not satisfy (or in exclude mode where local DNS returns closest RU IPs), also query GoDNS + fallbacks.
	if !preferEncrypted || len(ips) == 0 {
		var resolvers []*net.Resolver
		if strings.TrimSpace(goDNS) != "" && !core.IsGoDNSDoH(goDNS) {
			resolvers = append(resolvers, core.NewGoDNSResolver(goDNS, dnsServers))
		}
		resolvers = append(resolvers, net.DefaultResolver)
		for _, srv := range dnsServers {
			srv = strings.TrimSpace(srv)
			if srv == "" {
				continue
			}
			if !strings.Contains(srv, ":") {
				srv += ":53"
			}
			target := srv
			resolvers = append(resolvers, &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
					return core.DialDNSContext(dctx, "udp", target, 2500*time.Millisecond, nil)
				},
			})
		}

		var wg sync.WaitGroup
		for _, h := range hosts {
			for _, r := range resolvers {
				wg.Add(1)
				go func(host string, res *net.Resolver) {
					defer wg.Done()
					lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
					defer cancel()
					addrs, err := res.LookupIPAddr(lctx, host)
					if err != nil {
						core.VerboseErrorf("[DNS/Bypass] lookup %q failed: %v", host, err)
						return
					}
					for _, a := range addrs {
						if v4 := a.IP.To4(); v4 != nil {
							addIP(v4.String())
						}
					}
				}(h, r)
			}
		}
		wg.Wait()
	}

	// Last-chance encrypted DoH fallback if plain UDP/system DNS failed or was intercepted with NXDOMAIN.
	if len(ips) == 0 && !preferEncrypted && !core.IsGoDNSDoH(goDNS) {
		for _, h := range hosts {
			dctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
			resolved, _, err := core.ResolveHostViaDoH(dctx, h, "")
			cancel()
			if err == nil {
				for _, ip := range resolved {
					addIP(ip)
				}
			}
		}
	}

	if len(ips) > 0 {
		bypassCacheMu.Lock()
		bypassCache[key] = cachedBypassEntry{
			expires: time.Now().Add(bypassResolveTTL),
			cidrs:   append([]string(nil), ips...),
		}
		bypassCacheMu.Unlock()
	}
	return ips
}

// ClearBypassResolveCache clears cached domain resolution results.
func ClearBypassResolveCache() {
	bypassCacheMu.Lock()
	bypassCache = map[string]cachedBypassEntry{}
	bypassCacheMu.Unlock()
}

// HasDomainBypassRules returns true if any rule in raw requires DNS resolution.
func HasDomainBypassRules(raw string) bool {
	for _, r := range ParseBypassRules(raw) {
		if _, ok := parseStaticBypassRule(r); !ok && len(domainLookupHosts(r)) > 0 {
			return true
		}
	}
	return false
}
