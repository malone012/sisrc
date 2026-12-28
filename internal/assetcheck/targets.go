package assetcheck

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"strings"

)

func RuleHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "*.") {
		return strings.TrimRight(s[2:], ".")
	}
	if strings.Count(s, ":") == 1 {
		i := strings.LastIndex(s, ":")
		if isDigits(s[i+1:]) {
			s = s[:i]
		}
	}
	return strings.TrimRight(s, ".")
}

func IsIP(text string) bool {
	return net.ParseIP(strings.TrimSpace(text)) != nil
}

func isHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	return hostRe.MatchString(host)
}

func ExpandCIDR(text string) []string {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(text))
	if err != nil {
		return nil
	}
	out := make([]string, 0, MAX_CIDR_IPS)
	for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		out = append(out, ip.String())
		if len(out) >= MAX_CIDR_IPS {
			break
		}
	}
	return out
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}

func TargetsFromList(targets []string, extraHosts []string) ([]string, int) {
	out := make([]string, 0, len(targets))
	seen := make(map[string]bool, len(targets))
	dropped := 0

	add := func(h string) {
		h = strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}

	for _, raw := range targets {
		host := RuleHost(raw)
		if host == "" {
			dropped++
			continue
		}
		if IsIP(host) {
			add(host)
			continue
		}
		if strings.Contains(host, "/") {
			ips := ExpandCIDR(host)
			if len(ips) == 0 {
				dropped++
			}
			for _, ip := range ips {
				add(ip)
			}
			continue
		}
		if !isHostname(host) || strings.Contains(host, " ") {
			dropped++
			continue
		}
		add(host)
	}

	for _, h := range extraHosts {
		host := RuleHost(h)
		if host != "" && (isHostname(host) || IsIP(host)) {
			add(host)
		}
	}
	return out, dropped
}

func RootsFromTargets(targets []string) []string {
	out := make([]string, 0, len(targets))
	seen := map[string]bool{}
	for _, raw := range targets {
		host := RuleHost(raw)
		if host == "" || strings.Contains(host, "/") || strings.Contains(host, " ") {
			continue
		}
		if IsIP(host) || !isHostname(host) {
			continue
		}
		if seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out
}

type SubdomainCandidate struct {
	Host   string `json:"host"`
	Source string `json:"source"`
}

func SubdomainCandidates(roots, seeds, customWords []string) []SubdomainCandidate {
	if len(roots) == 0 {
		return nil
	}
	div := len(roots)
	if div < 1 {
		div = 1
	}
	perRoot := MAX_SUBDOMAIN_CANDIDATES / div
	if perRoot < 20 {
		perRoot = 20
	}
	words := SUBDOMAIN_WORDS
	if len(customWords) > 0 {
		words = customWords
	}
	if len(words) > perRoot {
		words = words[:perRoot]
	}
	seen := map[string]bool{}
	out := make([]SubdomainCandidate, 0, len(words)*len(roots)+len(seeds))

	add := func(h, source string) {
		h = strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" || seen[h] || !isHostname(h) {
			return
		}
		seen[h] = true
		out = append(out, SubdomainCandidate{Host: h, Source: source})
	}

	for _, h := range seeds {
		add(h, "seed")
	}
	for _, root := range roots {
		for _, w := range words {
			if len(out) >= MAX_SUBDOMAIN_CANDIDATES {
				break
			}
			add(w+"."+root, "dict")
		}
	}
	if len(out) > MAX_SUBDOMAIN_CANDIDATES {
		out = out[:MAX_SUBDOMAIN_CANDIDATES]
	}
	return out
}

func Clean(value string, limit int) string {
	var b strings.Builder
	for _, r := range value {
		if strconv.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune(' ')
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if runes := []rune(s); len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return s
}

func Title(body string) string {
	m := TitleRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	flat := strings.Join(strings.Fields(tagRe.ReplaceAllString(m[1], " ")), " ")
	if runes := []rune(flat); len(runes) > 48 {
		return string(runes[:48])
	}
	return flat
}

func PublicIPs(values []string) []string {
	out := make([]string, 0, len(values))
	for _, text := range values {
		ip := net.ParseIP(strings.TrimSpace(text))
		if ip == nil {
			continue
		}
		if ClassifyScanIP(ip) == "" {
			out = append(out, text)
		}
	}
	return out
}

var fakeIPNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("198.18.0.0/15")
	return n
}()

func IsFakeIP(text string) bool {
	ip := net.ParseIP(strings.TrimSpace(text))
	if ip == nil {
		return false
	}
	return fakeIPNet.Contains(ip)
}

func ResolveSync(host string) ([]string, string) {
	return ResolveHostIPs(host)
}

func Fingerprint(banner string, headers map[string]string, title, body string) string {
	parts := make([]string, 0, 3)
	if server := Clean(headers["server"], 44); server != "" {
		parts = append(parts, server)
	}
	if xp := Clean(headers["x-powered-by"], 36); xp != "" {
		parts = append(parts, xp)
	}
	first := ""
	if banner != "" {
		line := banner
		if i := strings.IndexAny(line, "\r\n"); i >= 0 {
			line = line[:i]
		}
		first = Clean(line, 56)
	}
	if first != "" && !containsStr(parts, first) {
		parts = append(parts, first)
	}
	bodyPart := body
	if len(bodyPart) > MAX_BODY {
		bodyPart = bodyPart[:MAX_BODY]
	}
	var hb strings.Builder
	for k, v := range headers {
		hb.WriteString(k)
		hb.WriteString(":")
		hb.WriteString(v)
		hb.WriteString(" ")
	}
	blob := strings.ToLower(banner + " " + hb.String() + " " + title + " " + bodyPart)
	for _, sig := range FP_SIGNATURES {
		if strings.Contains(blob, sig[0]) && !containsStr(parts, sig[1]) {
			parts = append(parts, sig[1])
		}
		if len(parts) >= 3 {
			break
		}
	}
	if title != "" && len(parts) < 3 {
		parts = append(parts, "标题「"+title+"」")
	}
	if len(parts) == 0 {
		return "未识别"
	}
	if len(parts) > 3 {
		parts = parts[:3]
	}
	return strings.Join(parts, " · ")
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func SegmentIPs(segments []string) []string {
	out := make([]string, 0, MAX_DISCOVERY_IPS_TOTAL)
	for _, raw := range segments {
		host := strings.ToLower(strings.TrimSpace(raw))
		if strings.Contains(host, "://") {
			if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
				host = u.Hostname()
			}
		}
		if strings.Count(host, ":") == 1 {
			i := strings.LastIndex(host, ":")
			if isDigits(host[i+1:]) {
				host = host[:i]
			}
		}
		host = strings.TrimRight(host, ".")
		if host == "" {
			continue
		}
		var candidates []string
		if addr := net.ParseIP(host); addr != nil {
			candidates = []string{addr.String()}
		} else {
			if !strings.Contains(host, "/") {
				continue
			}
			ip, ipnet, err := net.ParseCIDR(host)
			if err != nil {
				continue
			}
			ipnet.IP = ip.Mask(ipnet.Mask)
			all := make([]string, 0, 256)
			for cur := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(cur); incIP(cur) {
				all = append(all, cur.String())
			}
			hosts := all
			if len(hosts) > 2 {
				hosts = hosts[1 : len(hosts)-1]
			} else {
				hosts = nil
			}
			if len(hosts) == 0 {
				candidates = []string{all[0]}
			} else {
				step := len(hosts) / MAX_DISCOVERY_IPS_PER_SEGMENT
				if step < 1 {
					step = 1
				}
				for i := 0; i < len(hosts); i += step {
					candidates = append(candidates, hosts[i])
					if len(candidates) >= MAX_DISCOVERY_IPS_PER_SEGMENT {
						break
					}
				}
			}
		}
		for _, ip := range candidates {
			if !containsStr(out, ip) {
				out = append(out, ip)
			}
			if len(out) >= MAX_DISCOVERY_IPS_TOTAL {
				return out
			}
		}
	}
	if len(out) > MAX_DISCOVERY_IPS_TOTAL {
		out = out[:MAX_DISCOVERY_IPS_TOTAL]
	}
	return out
}

func AlivePorts(scanPorts []int) []int {
	out := append([]int(nil), DISCOVERY_PORTS...)
	sorted := append([]int(nil), scanPorts...)
	sortByWebRank(sorted)
	for _, port := range sorted {
		if containsInt(out, port) {
			continue
		}
		out = append(out, port)
		if len(out) >= DISCOVERY_PORTS_MAX {
			break
		}
	}
	return out
}

func sortByWebRank(ports []int) {
	for i := 1; i < len(ports); i++ {
		v := ports[i]
		j := i - 1
		for j >= 0 && lessPort(v, ports[j]) {
			ports[j+1] = ports[j]
			j--
		}
		ports[j+1] = v
	}
}

func lessPort(a, b int) bool {
	ra, rb := webRankOf(a), webRankOf(b)
	if ra != rb {
		return ra < rb
	}
	return a < b
}

func WordDictSubdomain(ctx context.Context, db Store) []string {
	if db == nil {
		return nil
	}
	return db.WordDict(ctx, "subdomain_dict", true)
}
