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
	waybackEndpoint  = "https://web.archive.org"
	rapidDNSEndpoint = "https://rapiddns.io"
	otxEndpoint      = "https://otx.alienvault.com"
	anubisEndpoint   = "https://jonlu.ca"
)

type opensourceOptions struct {
	Timeout        time.Duration
	MaxPerSource   int
	EnableWayback  bool
	EnableRapidDNS bool
	EnableOTX      bool
	EnableAnubis   bool
}

func defaultOpenSourceOptions() opensourceOptions {
	return opensourceOptions{
		Timeout:        time.Duration(envInt("SISRC_ASSETINTEL_OPEN_TIMEOUT_MS", 15000)) * time.Millisecond,
		MaxPerSource:   envInt("SISRC_ASSETINTEL_OPEN_MAX", 500),
		EnableWayback:  envBool("SISRC_ASSETINTEL_OPEN_WAYBACK", true),
		EnableRapidDNS: envBool("SISRC_ASSETINTEL_OPEN_RAPIDDNS", true),
		EnableOTX:      envBool("SISRC_ASSETINTEL_OPEN_OTX", true),
		EnableAnubis:   envBool("SISRC_ASSETINTEL_OPEN_ANUBIS", true),
	}
}

func collectOpenSources(ctx context.Context, roots []string, opts opensourceOptions, warn func(string)) []PassiveHit {
	if len(roots) == 0 {
		return []PassiveHit{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 500
	}

	type openSource struct {
		name string
		fn   func(context.Context, []string, opensourceOptions) ([]PassiveHit, error)
	}
	sources := []openSource{}
	if opts.EnableWayback {
		sources = append(sources, openSource{"Wayback 历史存档", waybackHosts})
	}
	if opts.EnableRapidDNS {
		sources = append(sources, openSource{"RapidDNS 被动解析", rapidDNSHosts})
	}
	if opts.EnableOTX {
		sources = append(sources, openSource{"AlienVault OTX", otxHosts})
	}
	if opts.EnableAnubis {
		sources = append(sources, openSource{"Anubis 子域库", anubisHosts})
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

func containsRoot(root string, roots []string) bool {
	for _, r := range roots {
		if r == root {
			return true
		}
	}
	return false
}

func limitHits(hits []PassiveHit, max int) []PassiveHit {
	if len(hits) > max {
		return hits[:max]
	}
	return hits
}

func waybackHosts(ctx context.Context, roots []string, opts opensourceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := waybackEndpoint + "/cdx/search/cdx?url=" + url.QueryEscape("*."+root) +
			"&output=json&fl=original&collapse=urlkey&limit=" + Itoa(opts.MaxPerSource)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var rows [][]string
		if err := json.Unmarshal([]byte(body), &rows); err != nil {
			return nil, err
		}
		for i, row := range rows {
			if i == 0 || len(row) < 3 {
				continue
			}
			u, err := url.Parse(row[2])
			if err != nil || u.Host == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     u.Hostname(),
				Source:   "wayback",
				Evidence: "Wayback Machine 历史存档（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func rapidDNSHosts(ctx context.Context, roots []string, opts opensourceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := rapidDNSEndpoint + "/subdomain/" + url.QueryEscape(root) + "?full=1"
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
				Source:   "rapiddns",
				Evidence: "RapidDNS 被动 DNS（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func rapidDNSCells(html, root string) []string {
	seen := map[string]bool{}
	out := []string{}
	suffix := "." + root
	for {
		open := strings.Index(html, "<td>")
		if open < 0 {
			break
		}
		html = html[open+4:]
		close := strings.Index(html, "</td>")
		if close < 0 {
			break
		}
		cell := strings.TrimSpace(html[:close])
		html = html[close+5:]
		h := HostKey(cell)
		if h == "" || seen[h] {
			continue
		}
		if h == root || strings.HasSuffix(h, suffix) {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func otxHosts(ctx context.Context, roots []string, opts opensourceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := otxEndpoint + "/api/v1/indicators/domain/" + url.QueryEscape(root) + "/passive_dns"
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			PassiveDNS []struct {
				Hostname string `json:"hostname"`
			} `json:"passive_dns"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		for _, pd := range data.PassiveDNS {
			if pd.Hostname == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     pd.Hostname,
				Source:   "otx",
				Evidence: "AlienVault OTX 被动 DNS（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

func anubisHosts(ctx context.Context, roots []string, opts opensourceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := anubisEndpoint + "/anubis/subdomains/" + url.QueryEscape(root)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var names []string
		if err := json.Unmarshal([]byte(body), &names); err != nil {
			return nil, err
		}
		for _, n := range names {
			if n == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     n,
				Source:   "anubis",
				Evidence: "Anubis 子域库（根域 " + root + "）",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}
