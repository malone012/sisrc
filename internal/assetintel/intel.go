package assetintel

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"time"
)

var (
	hackerTargetEndpoint = "https://api.hackertarget.com"
	viewDNSEndpoint      = "https://viewdns.info"
	urlhausEndpoint      = "https://urlhaus-api.abuse.ch"
	urlscanEndpoint      = "https://urlscan.io"
	commonCrawlEndpoint  = "https://index.commoncrawl.org"
	dnsDumpsterEndpoint  = "https://dnsdumpster.com"
)

type intelOptions struct {
	Timeout            time.Duration
	MaxPerSource       int
	EnableHackerTarget bool
	EnableViewDNS      bool
	EnableURLhaus      bool
	EnableURLScan      bool
	EnableCommonCrawl  bool
	EnableDNSDumpster  bool
	EnableCIRCL        bool
	EnableBufferOver   bool
}

func defaultIntelOptions() intelOptions {
	return intelOptions{
		Timeout:            time.Duration(envInt("SISRC_ASSETINTEL_INTEL_TIMEOUT_MS", 30000)) * time.Millisecond,
		MaxPerSource:       envInt("SISRC_ASSETINTEL_INTEL_MAX", 500),
		EnableHackerTarget: envBool("SISRC_ASSETINTEL_INTEL_HACKERTARGET", true),
		EnableViewDNS:      envBool("SISRC_ASSETINTEL_INTEL_VIEWDNS", true),
		EnableURLhaus:      envBool("SISRC_ASSETINTEL_INTEL_URLHAUS", true),
		EnableURLScan:      envBool("SISRC_ASSETINTEL_INTEL_URLSCAN", true),
		EnableCommonCrawl:  envBool("SISRC_ASSETINTEL_INTEL_COMMONCRAWL", true),
		EnableDNSDumpster:  envBool("SISRC_ASSETINTEL_INTEL_DNSDUMPSTER", true),
		EnableCIRCL:        envBool("SISRC_ASSETINTEL_INTEL_CIRCL", true),
		EnableBufferOver:   envBool("SISRC_ASSETINTEL_INTEL_BUFFEROVER", true),
	}
}

func collectIntelSources(ctx context.Context, roots []string, opts intelOptions, warn func(string)) []PassiveHit {
	if len(roots) == 0 {
		return []PassiveHit{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 500
	}

	type intelSource struct {
		name string
		fn   func(context.Context, []string, intelOptions) ([]PassiveHit, error)
	}
	sources := []intelSource{}
	if opts.EnableHackerTarget {
		sources = append(sources, intelSource{"HackerTarget 被动 DNS", hackerTargetHosts})
	}
	if opts.EnableViewDNS {
		sources = append(sources, intelSource{"ViewDNS 被动 DNS", viewDNSHosts})
	}
	if opts.EnableURLhaus {
		sources = append(sources, intelSource{"URLhaus 威胁情报", urlhausHosts})
	}
	if opts.EnableURLScan {
		sources = append(sources, intelSource{"URLScan 历史扫描", urlscanHosts})
	}
	if opts.EnableCommonCrawl {
		sources = append(sources, intelSource{"Common Crawl 历史存档", commonCrawlHosts})
	}
	if opts.EnableDNSDumpster {
		sources = append(sources, intelSource{"DNSDumpster 子域枚举", dnsDumpsterHosts})
	}
	if opts.EnableCIRCL {
		sources = append(sources, intelSource{"CIRCL 被动 DNS", circlHosts})
	}
	if opts.EnableBufferOver {
		sources = append(sources, intelSource{"BufferOver 被动 DNS", bufferOverHosts})
	}
	if len(sources) == 0 {
		return []PassiveHit{}
	}

	type res struct {
		hits []PassiveHit
		err  error
	}
	results := make([]res, len(sources))
	done := make(chan struct{})
	for i := range sources {
		go func(i int) {
			srcCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()
			hits, err := sources[i].fn(srcCtx, roots, opts)
			results[i] = res{hits: hits, err: err}
			done <- struct{}{}
		}(i)
	}
	for range sources {
		<-done
	}

	seen := map[string]bool{}
	out := []PassiveHit{}
	for i, r := range results {
		if r.err != nil {
			if warn != nil {
				warn("被动发现「" + sources[i].name + "」失败：" + Clean(r.err.Error(), 80))
			}
			continue
		}
		for _, hit := range r.hits {
			h := HostKey(hit.Host)
			root := RegistrableRoot(h)
			if !HostOK(h) || seen[h] || !containsRoot(root, roots) {
				continue
			}
			seen[h] = true
			out = append(out, hit)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func hackerTargetHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := hackerTargetEndpoint + "/hostsearch/?q=" + url.QueryEscape(root)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if i := strings.IndexByte(line, ','); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			h := HostKey(line)
			if h == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     h,
				Source:   "hackertarget",
				Evidence: "HackerTarget 被动 DNS（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func viewDNSHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := viewDNSEndpoint + "/iphistory/?domain=" + url.QueryEscape(root)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		for _, host := range rapidDNSCells(body, root) {
			out = append(out, PassiveHit{
				Host:     host,
				Source:   "viewdns",
				Evidence: "ViewDNS 历史解析（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func urlhausHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := urlhausEndpoint + "/v1/host/" + url.QueryEscape(root) + "/"
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			QueryStatus string `json:"query_status"`
			URLs        []struct {
				URL string `json:"url"`
			} `json:"urls"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		if data.QueryStatus == "no_results" {
			continue
		}
		for _, u := range data.URLs {
			parsed, err := url.Parse(u.URL)
			if err != nil {
				continue
			}
			h := HostKey(parsed.Hostname())
			if h == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     h,
				Source:   "urlhaus",
				Evidence: "URLhaus 恶意 URL 关联（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func urlscanHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := urlscanEndpoint + "/api/v1/search/?q=domain:" + url.QueryEscape(root) +
			"&size=" + Itoa(min(opts.MaxPerSource, 100))
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Results []struct {
				Page struct {
					Domain string `json:"domain"`
					URL    string `json:"url"`
				} `json:"page"`
				Task struct {
					Domain string `json:"domain"`
				} `json:"task"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		for _, r := range data.Results {
			candidates := []string{r.Page.Domain, r.Task.Domain}
			if r.Page.URL != "" {
				if u, err := url.Parse(r.Page.URL); err == nil {
					candidates = append(candidates, u.Hostname())
				}
			}
			for _, c := range candidates {
				if h := HostKey(c); h != "" {
					out = append(out, PassiveHit{
						Host:     h,
						Source:   "urlscan",
						Evidence: "URLScan 历史扫描（根域 " + root + "）",
					})
				}
			}
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func commonCrawlHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	index := latestCommonCrawlIndex(ctx, opts.Timeout)
	if index == "" {
		return nil, newSourceError(0, "Common Crawl 无可用索引")
	}
	for _, root := range roots {
		rawURL := commonCrawlEndpoint + "/" + index + "-index?url=" +
			url.QueryEscape("*."+root+"/*") + "&output=json&fl=url&collapse=urlkey&limit=" + Itoa(opts.MaxPerSource)
		var (
			body   string
			status int
			err    error
		)
		for attempt := 0; attempt < 3; attempt++ {
			body, status, err = FetchExternal(ctx, rawURL, UA, opts.Timeout)
			if err != nil {
				return nil, err
			}
			if status >= 200 && status < 300 {
				break
			}
			if attempt < 2 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(time.Duration(attempt+1) * 400 * time.Millisecond):
				}
			}
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var rec struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				continue
			}
			u, err := url.Parse(rec.URL)
			if err != nil || u.Hostname() == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     u.Hostname(),
				Source:   "commoncrawl",
				Evidence: "Common Crawl 索引（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func latestCommonCrawlIndex(ctx context.Context, timeout time.Duration) string {
	body, status, err := FetchExternal(ctx, commonCrawlEndpoint+"/collinfo.json", UA, timeout)
	if err != nil || status < 200 || status >= 300 {
		return ""
	}
	var list []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) == 0 {
		return ""
	}
	return list[0].ID
}

func dnsDumpsterHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		form := url.Values{}
		form.Set("target", root)
		body, status, err := FetchExternalPost(ctx, dnsDumpsterEndpoint+"/htmld/",
			UA, map[string]string{
				"Referer":      dnsDumpsterEndpoint + "/",
				"Content-Type": "application/x-www-form-urlencoded",
				"HX-Request":   "true",
			}, []byte(form.Encode()), opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		for _, host := range rapidDNSCells(body, root) {
			out = append(out, PassiveHit{
				Host:     host,
				Source:   "dnsdumpster",
				Evidence: "DNSDumpster 子域枚举（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}
