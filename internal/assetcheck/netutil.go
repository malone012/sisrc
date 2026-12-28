package assetcheck

// Adaptation of aisrc/internal/netutil for SISRC. Only the two symbols the
// assetcheck engine uses are ported: ClassifyScanIP (public-IP gate) and
// ResolveHostIPs (cached DNS resolution).

import (
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

var blockedNets = mustNets(
	"169.254.0.0/16",
	"100.100.100.200/32",
	"fd00:ec2::254/128",
)

var scanPrivateV4 = mustNets(
	"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24",
	"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"240.0.0.0/4", "255.255.255.255/32",
)

var scanPrivateV6 = mustNets(
	"::1/128", "::/128", "::ffff:0.0.0.0/96", "64:ff9b:1::/48",
	"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	"fc00::/7", "fe80::/10",
)

var scanReservedV6 = mustNets(
	"::/8", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4",
	"4000::/3", "6000::/3", "8000::/3", "a000::/3", "c000::/3",
	"e000::/4", "f000::/5", "f800::/6", "fe00::/9",
)

func mustNets(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("assetcheck: bad built-in cidr " + c)
		}
		out = append(out, n)
	}
	return out
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isScanPrivate(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return inNets(v4, scanPrivateV4)
	}
	return inNets(ip, scanPrivateV6)
}

func isScanReserved(ip net.IP) bool {
	return inNets(ip, scanReservedV6)
}

// ClassifyScanIP returns "" for a public IP, otherwise a reason string.
// The engine drops any host whose resolved IP is not public.
func ClassifyScanIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsUnspecified() {
		return "未指定地址"
	}
	if inNets(ip, blockedNets) {
		return "云元数据地址"
	}
	if ip.IsLoopback() {
		return "回环地址"
	}
	if isScanPrivate(ip) {
		return "私网地址"
	}
	if ip.IsLinkLocalUnicast() {
		return "链路本地地址"
	}
	if isScanReserved(ip) {
		return "保留地址"
	}
	if ip.IsMulticast() {
		return "组播地址"
	}
	return ""
}

// --- cached DNS resolution ---

type resolveEntry struct {
	ips    []string
	reason string
	at     time.Time
}

type resolveCall struct {
	wg     sync.WaitGroup
	ips    []string
	reason string
}

var (
	resolveMu      sync.Mutex
	resolveCache   = map[string]resolveEntry{}
	resolveCalls   = map[string]*resolveCall{}
	resolveTTL     = 5 * time.Minute
	resolveNegTTL  = 30 * time.Second
	resolveCacheMax = 4096
)

func ResolveHostIPs(host string) ([]string, string) {
	if os.Getenv("SISRC_DNS_CHECK") == "0" {
		return nil, "dns_check_disabled"
	}
	ips, reason := resolveShared(host)
	return append([]string(nil), ips...), reason
}

func resolveShared(host string) ([]string, string) {
	now := time.Now()
	resolveMu.Lock()
	if e, ok := resolveCache[host]; ok {
		ttl := resolveTTL
		if e.reason != "" {
			ttl = resolveNegTTL
		}
		if now.Sub(e.at) < ttl {
			resolveMu.Unlock()
			return e.ips, e.reason
		}
	}
	if c, ok := resolveCalls[host]; ok {
		resolveMu.Unlock()
		c.wg.Wait()
		return c.ips, c.reason
	}
	c := &resolveCall{}
	c.wg.Add(1)
	resolveCalls[host] = c
	resolveMu.Unlock()

	ips, reason := lookupHost(host)

	resolveMu.Lock()
	delete(resolveCalls, host)
	if len(resolveCache) >= resolveCacheMax {
		resolveCache = map[string]resolveEntry{}
	}
	resolveCache[host] = resolveEntry{ips: ips, reason: reason, at: time.Now()}
	c.ips, c.reason = ips, reason
	resolveMu.Unlock()
	c.wg.Done()
	return ips, reason
}

func lookupHost(host string) ([]string, string) {
	addrs, err := net.LookupHost(strings.TrimSpace(host))
	if err != nil {
		return nil, "DNS 解析失败：" + err.Error()
	}
	uniq := make(map[string]bool, len(addrs))
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a == "" || uniq[a] {
			continue
		}
		uniq[a] = true
		out = append(out, a)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, "DNS 解析失败：没有解析到任何地址"
	}
	return out, ""
}
