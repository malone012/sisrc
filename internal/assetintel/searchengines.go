package assetintel

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// 搜索引擎 dork 源：用 site: / 源码检索反查根域关联资产。
// 对标 theHarvester（bing/google/baidu/duckduckgo/brave）、ShuiZe、密探 的做法：
// 搜索引擎能发现「官网、证书、被动 DNS 都查不到」但被搜索引擎收录过的子域，
// 是被动发现里覆盖率最高的一类补充。全部纯被动、只解析结果页，不打目标。
var (
	baiduEndpoint = "https://www.baidu.com"
	sogouEndpoint = "https://www.sogou.com"
	so360Endpoint = "https://www.so.com"
	ddgEndpoint   = "https://html.duckduckgo.com"
	publicWWW     = "https://publicwww.com"
)

type searchEngineOptions struct {
	Timeout      time.Duration
	MaxPerSource int
	EnableBing   bool
	EnableBaidu  bool
	EnableSogou  bool
	Enable360    bool
	EnableDDG    bool
	EnablePubWWW bool
}

func defaultSearchEngineOptions() searchEngineOptions {
	return searchEngineOptions{
		Timeout:      time.Duration(envInt("SISRC_ASSETINTEL_SEARCH_TIMEOUT_MS", 9000)) * time.Millisecond,
		MaxPerSource: envInt("SISRC_ASSETINTEL_SEARCH_MAX", 200),
		EnableBing:   envBool("SISRC_ASSETINTEL_SEARCH_BING", true),
		EnableBaidu:  envBool("SISRC_ASSETINTEL_SEARCH_BAIDU", true),
		EnableSogou:  envBool("SISRC_ASSETINTEL_SEARCH_SOGOU", true),
		Enable360:    envBool("SISRC_ASSETINTEL_SEARCH_360", true),
		EnableDDG:    envBool("SISRC_ASSETINTEL_SEARCH_DDG", true),
		EnablePubWWW: envBool("SISRC_ASSETINTEL_SEARCH_PUBLICWWW", true),
	}
}

type searchEngine struct {
	name string
	fn   func(context.Context, string, searchEngineOptions) ([]PassiveHit, error)
}

// collectSearchEngines 并发跑所有启用的搜索引擎，跨引擎去重、根域过滤。
func collectSearchEngines(ctx context.Context, roots []string, opts searchEngineOptions, warn func(string)) []PassiveHit {
	if len(roots) == 0 {
		return []PassiveHit{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 12 * time.Second
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 200
	}
	engines := []searchEngine{}
	if opts.EnableBing {
		engines = append(engines, searchEngine{"Bing 搜索", bingDorkHosts})
	}
	if opts.EnableBaidu {
		engines = append(engines, searchEngine{"百度搜索", baiduDorkHosts})
	}
	if opts.EnableSogou {
		engines = append(engines, searchEngine{"搜狗搜索", sogouDorkHosts})
	}
	if opts.Enable360 {
		engines = append(engines, searchEngine{"360 搜索", so360DorkHosts})
	}
	if opts.EnableDDG {
		engines = append(engines, searchEngine{"DuckDuckGo 搜索", ddgDorkHosts})
	}
	if opts.EnablePubWWW {
		engines = append(engines, searchEngine{"PublicWWW 源码检索", publicWWWHosts})
	}
	if len(engines) == 0 {
		return []PassiveHit{}
	}

	type res struct {
		hits []PassiveHit
		err  error
		name string
	}
	// 每个 root × 每个引擎并发，受全局信号量约束，避免对搜索引擎触发风控。
	// 额外加一道家族总预算：任务数 = 引擎数 × 根域数，若根域多，排队任务可能
	// 远超预算；到点后排队中的任务通过 ctx 快速返回，保证被动发现整体可控。
	concurrency := min(6, ExtConcurrency)
	familyCtx, familyCancel := context.WithTimeout(ctx,
		familyBudget(len(roots)*len(engines), int(opts.Timeout/time.Millisecond), concurrency))
	defer familyCancel()
	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	combined := []res{}
	var wg sync.WaitGroup
	for _, root := range roots {
		for _, eng := range engines {
			wg.Add(1)
			go func(root string, eng searchEngine) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-familyCtx.Done():
					return
				}
				engCtx, cancel := context.WithTimeout(familyCtx, opts.Timeout)
				defer cancel()
				hits, err := eng.fn(engCtx, root, opts)
				mu.Lock()
				combined = append(combined, res{hits: hits, err: err, name: eng.name})
				mu.Unlock()
			}(root, eng)
		}
	}
	wg.Wait()

	seen := map[string]bool{}
	out := []PassiveHit{}
	for _, r := range combined {
		if r.err != nil {
			if warn != nil {
				warn("搜索引擎「" + r.name + "」失败：" + Clean(r.err.Error(), 60))
			}
			continue
		}
		for _, h := range r.hits {
			host := HostKey(h.Host)
			if !HostOK(host) || seen[host] || !containsRoot(RegistrableRoot(host), roots) {
				continue
			}
			seen[host] = true
			out = append(out, h)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// searchURLs 由各引擎拼出查询 URL。
func searchURL(kind, root string) string {
	q := url.QueryEscape("site:" + root)
	switch kind {
	case "bing":
		return bingEndpoint + "/search?q=" + q + "&count=50"
	case "baidu":
		return baiduEndpoint + "/s?wd=" + q + "&rn=50"
	case "sogou":
		return sogouEndpoint + "/web?query=" + q + "&num=50"
	case "360":
		return so360Endpoint + "/s?q=" + q + "&num=50"
	case "ddg":
		return ddgEndpoint + "/html/?q=" + q
	case "pubwww":
		// PublicWWW 搜源码里出现的域名，能发现被调用/引用但未被收录的资产。
		return publicWWW + "/websites/" + url.QueryEscape(root)
	}
	return ""
}

func bingDorkHosts(ctx context.Context, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	return fetchDork(ctx, "bing", root, opts)
}
func baiduDorkHosts(ctx context.Context, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	return fetchDork(ctx, "baidu", root, opts)
}
func sogouDorkHosts(ctx context.Context, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	return fetchDork(ctx, "sogou", root, opts)
}
func so360DorkHosts(ctx context.Context, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	return fetchDork(ctx, "360", root, opts)
}
func ddgDorkHosts(ctx context.Context, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	return fetchDork(ctx, "ddg", root, opts)
}
func publicWWWHosts(ctx context.Context, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	return fetchDork(ctx, "pubwww", root, opts)
}

var (
	seURLRe      = regexp.MustCompile(`https?://[A-Za-z0-9][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,300}`)
	seHostTokRe  = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9.-]{1,253}`)
	seRedirectRe = regexp.MustCompile(`(?i)(?:uddg|url|u)=([^&"'\s]+)`)
)

// fetchDork 抓结果页，从 URL、跳转参数、纯文本 token 三处抽属于 root 的主机。
func fetchDork(ctx context.Context, kind, root string, opts searchEngineOptions) ([]PassiveHit, error) {
	rawURL := searchURL(kind, root)
	if rawURL == "" {
		return []PassiveHit{}, nil
	}
	body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, newPassiveStatusError(status)
	}
	hosts := searchHostsFromHTML(body, root)
	hits := []PassiveHit{}
	suffix := "." + root
	for _, h := range hosts {
		if h == root || strings.HasSuffix(h, suffix) == false {
			continue
		}
		hits = append(hits, PassiveHit{
			Host: h, Source: "search_" + kind,
			Evidence: searchSourceLabel(kind) + " site: 检索（根域 " + root + "）",
		})
		if len(hits) >= opts.MaxPerSource {
			break
		}
	}
	return hits, nil
}

func searchSourceLabel(kind string) string {
	switch kind {
	case "bing":
		return "Bing"
	case "baidu":
		return "百度"
	case "sogou":
		return "搜狗"
	case "360":
		return "360"
	case "ddg":
		return "DuckDuckGo"
	case "pubwww":
		return "PublicWWW"
	}
	return kind
}

// searchHostsFromHTML 从结果页抽属于 root 的主机：直接 URL、跳转参数解码、纯文本 token。
func searchHostsFromHTML(html, root string) []string {
	seen := map[string]bool{}
	add := func(h string) {
		h = HostKey(strings.Trim(h, ".-"))
		if h == "" || seen[h] || RegistrableRoot(h) != root {
			return
		}
		seen[h] = true
	}
	for _, raw := range seURLRe.FindAllString(html, -1) {
		if u, err := url.Parse(raw); err == nil {
			add(u.Hostname())
		}
	}
	for _, m := range seRedirectRe.FindAllStringSubmatch(html, -1) {
		if len(m) < 2 {
			continue
		}
		decoded, err := url.QueryUnescape(m[1])
		if err != nil {
			decoded = m[1]
		}
		if u, err := url.Parse(decoded); err == nil && u.Host != "" {
			add(u.Hostname())
		} else {
			// 跳转参数可能直接是裸域名。
			for _, tok := range seHostTokRe.FindAllString(decoded, -1) {
				add(tok)
			}
		}
	}
	for _, tok := range seHostTokRe.FindAllString(html, -1) {
		add(tok)
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
