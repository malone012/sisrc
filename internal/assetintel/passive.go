package assetintel

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type PassiveHit struct {
	Host     string `json:"host"`
	Source   string `json:"source"`
	Evidence string `json:"evidence"`
}

type PassiveOptions struct {
	Timeout           time.Duration
	MaxPerSource      int
	EnableCT          bool
	EnableDNS         bool
	EnableSearch      bool
	EnableOpen        bool
	EnableCyber       bool
	EnableGithub      bool
	EnableSearchMulti bool
	EnableCodeSearch  bool
	CyberKeys         CyberKeys
}

type CyberKeys struct {
	FofaKey     string
	QuakeKey    string
	ShodanKey   string
	HunterKey   string
	ZoomEyeKey  string
	CensysKey   string
	NetlasKey   string
	ZeroZeroKey string
	GithubToken string
}

func DefaultPassiveOptions() PassiveOptions {
	return PassiveOptions{
		Timeout:           time.Duration(envInt("SISRC_ASSETFIND_PASSIVE_TIMEOUT_MS", 15000)) * time.Millisecond,
		MaxPerSource:      envInt("SISRC_ASSETFIND_PASSIVE_MAX", 500),
		EnableCT:          envBool("SISRC_ASSETFIND_PASSIVE_CT", true),
		EnableDNS:         envBool("SISRC_ASSETFIND_PASSIVE_DNS", true),
		EnableSearch:      envBool("SISRC_ASSETFIND_PASSIVE_SEARCH", true),
		EnableOpen:        envBool("SISRC_ASSETFIND_PASSIVE_OPEN", true),
		EnableCyber:       envBool("SISRC_ASSETFIND_PASSIVE_CYBER", true),
		EnableGithub:      envBool("SISRC_ASSETFIND_PASSIVE_GITHUB", true),
		EnableSearchMulti: envBool("SISRC_ASSETFIND_PASSIVE_SEARCH_MULTI", true),
		EnableCodeSearch:  envBool("SISRC_ASSETFIND_PASSIVE_CODESEARCH", true),
		CyberKeys: CyberKeys{
			FofaKey:     envStr("SISRC_FOFA_KEY", ""),
			QuakeKey:    envStr("SISRC_QUAKE_KEY", ""),
			ShodanKey:   envStr("SISRC_SHODAN_KEY", ""),
			HunterKey:   envStr("SISRC_HUNTER_KEY", ""),
			ZoomEyeKey:  envStr("SISRC_ZOOMEYE_KEY", ""),
			CensysKey:   envStr("SISRC_CENSYS_KEY", ""),
			GithubToken: envStr("SISRC_GITHUB_TOKEN", ""),
		},
	}
}

var (
	crtShEndpoint       = "https://crt.sh"
	certSpotterEndpoint = "https://api.certspotter.com"
	bingEndpoint        = "https://www.bing.com"
)

func CollectPassive(ctx context.Context, roots []string, opts PassiveOptions, warn func(string)) []PassiveHit {
	if len(roots) == 0 {
		return []PassiveHit{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 500
	}
	rootSet := map[string]bool{}
	cleanRoots := []string{}
	for _, r := range roots {
		h := HostKey(r)
		root := RegistrableRoot(h)
		if root == "" || rootSet[root] {
			continue
		}
		rootSet[root] = true
		cleanRoots = append(cleanRoots, root)
	}
	if len(cleanRoots) == 0 {
		return []PassiveHit{}
	}

	type passiveSource struct {
		name string
		fn   func(context.Context, []string, PassiveOptions) ([]PassiveHit, error)
	}
	sources := []passiveSource{}
	if opts.EnableCT {
		sources = append(sources,
			passiveSource{"crt.sh 证书透明日志", crtShHosts},
			passiveSource{"Cert Spotter 证书日志", certSpotterHosts})
	}
	if opts.EnableDNS {
		sources = append(sources, passiveSource{"DNS 关联记录", dnsAssocHosts})
	}
	// Bing 已并入「搜索引擎家族」（searchengines.go），这里不再单独请求，避免重复。
	// 保留 EnableSearch 字段仅为向后兼容。
	if len(sources) == 0 {
		return mergePassiveExtras(ctx, cleanRoots, opts, warn)
	}

	results := make([][]PassiveHit, len(sources))
	errs := make([]error, len(sources))
	var wg sync.WaitGroup
	for i := range sources {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			srcCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()
			results[i], errs[i] = sources[i].fn(srcCtx, cleanRoots, opts)
		}(i)
	}
	wg.Wait()

	seen := map[string]bool{}
	out := []PassiveHit{}
	for i, batch := range results {
		if errs[i] != nil {
			if warn != nil {
				warn("被动发现「" + sources[i].name + "」失败：" + Clean(errs[i].Error(), 80))
			}
			continue
		}
		for _, hit := range batch {
			h := HostKey(hit.Host)
			root := RegistrableRoot(h)
			if !HostOK(h) || seen[h] || !rootSet[root] {
				continue
			}
			seen[h] = true
			out = append(out, hit)
		}
	}
	extras := mergePassiveExtras(ctx, cleanRoots, opts, warn)
	for _, hit := range extras {
		h := HostKey(hit.Host)
		if seen[h] || !rootSet[rootOf(h, cleanRoots)] {
			continue
		}
		seen[h] = true
		out = append(out, hit)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func rootOf(host string, roots []string) string {
	r := RegistrableRoot(host)
	if containsRoot(r, roots) {
		return r
	}
	return ""
}

// warnGithubLeaks 把 GitHub 命中的疑似泄露类型做脱敏告警：只报类型与条数，
// 绝不回显匹配到的明文（密钥、连接串），符合「只记实测、不落敏感明文」的口径。
func warnGithubLeaks(leaks map[string]int, warn func(string)) {
	if len(leaks) == 0 || warn == nil {
		return
	}
	order := []string{"私钥", "AWS Access Key", "GitHub Fine-grained Token", "GitHub Token", "OpenAI Key", "数据库连接串"}
	parts := []string{}
	for _, name := range order {
		if n := leaks[name]; n > 0 {
			parts = append(parts, name+" "+Itoa(n)+" 处")
		}
	}
	if len(parts) == 0 {
		return
	}
	warn("GitHub 公开代码命中疑似泄露迹象（" + strings.Join(parts, "、") +
		"）；为安全起见内容已脱敏未落库，请到对应仓库核实并轮换凭据。")
}

func mergePassiveExtras(ctx context.Context, cleanRoots []string, opts PassiveOptions, warn func(string)) []PassiveHit {
	var out []PassiveHit
	// 各 extra 家族并发 Gather，而不是串行等待：这是被动发现提速的关键之一。
	type gatherFn struct {
		name string
		fn   func() []PassiveHit
	}
	gathers := []gatherFn{}
	if opts.EnableSearchMulti {
		seOpts := defaultSearchEngineOptions()
		seOpts.Timeout = opts.Timeout
		seOpts.MaxPerSource = opts.MaxPerSource
		gathers = append(gathers, gatherFn{"搜索引擎", func() []PassiveHit {
			return collectSearchEngines(ctx, cleanRoots, seOpts, warn)
		}})
	}
	if opts.EnableOpen {
		openOpts := defaultOpenSourceOptions()
		openOpts.Timeout = opts.Timeout
		openOpts.MaxPerSource = opts.MaxPerSource
		gathers = append(gathers, gatherFn{"公开源", func() []PassiveHit {
			return collectOpenSources(ctx, cleanRoots, openOpts, warn)
		}})
		intelOpts := defaultIntelOptions()
		intelOpts.Timeout = opts.Timeout
		intelOpts.MaxPerSource = opts.MaxPerSource
		gathers = append(gathers, gatherFn{"情报源", func() []PassiveHit {
			return collectIntelSources(ctx, cleanRoots, intelOpts, warn)
		}})
	}
	if opts.EnableCyber {
		cyberOpts := defaultCyberspaceOptions()
		cyberOpts.Timeout = opts.Timeout
		cyberOpts.MaxPerSource = opts.MaxPerSource
		applyCyberKeys(&cyberOpts, opts.CyberKeys)
		gathers = append(gathers, gatherFn{"测绘引擎", func() []PassiveHit {
			return collectCyberspace(ctx, cleanRoots, cyberOpts, warn)
		}})
	}
	if opts.EnableCodeSearch {
		csOpts := defaultCodeSearchOptions()
		csOpts.Timeout = opts.Timeout
		csOpts.MaxPerSource = opts.MaxPerSource
		gathers = append(gathers, gatherFn{"代码检索", func() []PassiveHit {
			return collectCodeSearch(ctx, cleanRoots, csOpts, warn)
		}})
	}
	if opts.EnableGithub {
		ghOpts := defaultGithubOptions()
		ghOpts.Timeout = opts.Timeout
		ghOpts.MaxPerSource = opts.MaxPerSource
		if opts.CyberKeys.GithubToken != "" {
			ghOpts.Token = opts.CyberKeys.GithubToken
		}
		gathers = append(gathers, gatherFn{"GitHub 代码泄露", func() []PassiveHit {
			hits, leaks := collectGithub(ctx, cleanRoots, ghOpts, warn)
			warnGithubLeaks(leaks, warn)
			return hits
		}})
	}
	if len(gathers) == 0 {
		return out
	}
	results := make([][]PassiveHit, len(gathers))
	var wg sync.WaitGroup
	for i := range gathers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = gathers[i].fn()
		}(i)
	}
	wg.Wait()
	for _, r := range results {
		out = append(out, r...)
	}
	return out
}

func crtShHosts(ctx context.Context, roots []string, opts PassiveOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := crtShEndpoint + "/?q=" + url.QueryEscape("%."+root) + "&output=json"
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			continue
		}
		if status < 200 || status >= 300 {
			continue
		}
		var entries []struct {
			NameValue  string `json:"name_value"`
			CommonName string `json:"common_name"`
		}
		if err := json.Unmarshal([]byte(body), &entries); err != nil {
			continue
		}
		names := []string{}
		for _, e := range entries {
			for _, line := range strings.Split(e.NameValue, "\n") {
				names = append(names, strings.TrimSpace(line))
			}
			names = append(names, strings.TrimSpace(e.CommonName))
		}
		// 每个根域单独限额，避免第一个根域吃满上限导致后续根域完全没查。
		added := 0
		for _, name := range normalizeCertNames(names) {
			out = append(out, PassiveHit{
				Host:     name,
				Source:   "ct_crtsh",
				Evidence: "crt.sh 证书透明日志记录（根域 " + root + "）",
			})
			added++
			if added >= opts.MaxPerSource {
				break
			}
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func certSpotterHosts(ctx context.Context, roots []string, opts PassiveOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := certSpotterEndpoint + "/v1/issuances?domain=" + url.QueryEscape(root) +
			"&include_subdomains=true&expand=dns_names"
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			continue
		}
		if status < 200 || status >= 300 {
			continue
		}
		var entries []struct {
			DNSNames []string `json:"dns_names"`
		}
		if err := json.Unmarshal([]byte(body), &entries); err != nil {
			continue
		}
		names := []string{}
		for _, e := range entries {
			names = append(names, e.DNSNames...)
		}
		added := 0
		for _, name := range normalizeCertNames(names) {
			out = append(out, PassiveHit{
				Host:     name,
				Source:   "ct_certspotter",
				Evidence: "Cert Spotter 证书日志记录（根域 " + root + "）",
			})
			added++
			if added >= opts.MaxPerSource {
				break
			}
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func normalizeCertNames(names []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, name := range names {
		n := HostKey(strings.TrimPrefix(strings.TrimSpace(name), "*."))
		if n == "*.example.com" || n == "" || seen[n] {
			continue
		}
		if !HostOK(n) {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func dnsAssocHosts(ctx context.Context, roots []string, opts PassiveOptions) ([]PassiveHit, error) {
	resolver := &net.Resolver{PreferGo: true}
	out := []PassiveHit{}
	seen := map[string]bool{}
	for _, root := range roots {
		mx, _ := resolver.LookupMX(ctx, root)
		for _, m := range mx {
			h := HostKey(m.Host)
			if HostOK(h) && !seen[h] && RegistrableRoot(h) == root {
				seen[h] = true
				out = append(out, PassiveHit{Host: h, Source: "dns_mx",
					Evidence: "MX 记录指向（根域 " + root + "）"})
			}
		}
		ns, _ := resolver.LookupNS(ctx, root)
		for _, n := range ns {
			h := HostKey(n.Host)
			if HostOK(h) && !seen[h] && RegistrableRoot(h) == root {
				seen[h] = true
				out = append(out, PassiveHit{Host: h, Source: "dns_ns",
					Evidence: "NS 记录指向（根域 " + root + "）"})
			}
		}
		cname, _ := resolver.LookupCNAME(ctx, root)
		if h := HostKey(cname); HostOK(h) && !seen[h] && RegistrableRoot(h) == root {
			seen[h] = true
			out = append(out, PassiveHit{Host: h, Source: "dns_cname",
				Evidence: "CNAME 记录指向（根域 " + root + "）"})
		}
		if len(out) >= opts.MaxPerSource {
			break
		}
	}
	return out, nil
}

var bingURLRe = regexp.MustCompile(`https?://[A-Za-z0-9][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,300}`)

func bingHosts(ctx context.Context, roots []string, opts PassiveOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	seen := map[string]bool{}
	for _, root := range roots {
		rawURL := bingEndpoint + "/search?q=" + url.QueryEscape("site:"+root)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		for _, raw := range bingURLRe.FindAllString(body, -1) {
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			h := HostKey(u.Hostname())
			if !HostOK(h) || seen[h] || RegistrableRoot(h) != root {
				continue
			}
			seen[h] = true
			out = append(out, PassiveHit{Host: h, Source: "search_bing",
				Evidence: "Bing site: 搜索结果（根域 " + root + "）"})
			if len(out) >= opts.MaxPerSource*len(roots) {
				return out, nil
			}
		}
	}
	return out, nil
}

func newPassiveStatusError(status int) error {
	return &passiveStatusError{status: status}
}

type passiveStatusError struct{ status int }

func (e *passiveStatusError) Error() string {
	return "数据源返回 HTTP " + Itoa(e.status)
}

func mergePassiveHosts(hosts []string, seen map[string]bool, hits []PassiveHit) ([]string, int) {
	added := 0
	for _, h := range hits {
		if seen[h.Host] {
			continue
		}
		seen[h.Host] = true
		hosts = append(hosts, h.Host)
		added++
	}
	return hosts, added
}
