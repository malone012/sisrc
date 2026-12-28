package assetintel

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// 其他代码托管平台检索：GitLab / Gitee。
// 这两家没有 GitHub 那样稳定的匿名 code search API，走公开搜索页抽取关联域名。
// 默认关闭（web 搜索易被反爬 / 结果不稳定），可通过环境变量开启。
var (
	gitlabEndpoint = "https://gitlab.com"
	giteeEndpoint  = "https://search.gitee.com"
)

type codeSearchOptions struct {
	Timeout      time.Duration
	MaxPerSource int
	EnableGitLab bool
	EnableGitee  bool
	GitLabToken  string
}

func defaultCodeSearchOptions() codeSearchOptions {
	return codeSearchOptions{
		Timeout:      time.Duration(envInt("SISRC_ASSETINTEL_CODESEARCH_TIMEOUT_MS", 10000)) * time.Millisecond,
		MaxPerSource: envInt("SISRC_ASSETINTEL_CODESEARCH_MAX", 100),
		EnableGitLab: envBool("SISRC_ASSETINTEL_CODESEARCH_GITLAB", false),
		EnableGitee:  envBool("SISRC_ASSETINTEL_CODESEARCH_GITEE", false),
		GitLabToken:  envStr("AISRC_GITLAB_TOKEN", ""),
	}
}

type codeSearchSite struct {
	name string
	fn   func(context.Context, string, codeSearchOptions) ([]PassiveHit, error)
}

// collectCodeSearch 并发跑 GitLab / Gitee 检索，去重、根域过滤。
func collectCodeSearch(ctx context.Context, roots []string, opts codeSearchOptions, warn func(string)) []PassiveHit {
	if len(roots) == 0 {
		return []PassiveHit{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	sites := []codeSearchSite{}
	if opts.EnableGitLab {
		sites = append(sites, codeSearchSite{"GitLab 代码检索", gitlabHosts})
	}
	if opts.EnableGitee {
		sites = append(sites, codeSearchSite{"Gitee 代码检索", giteeHosts})
	}
	if len(sites) == 0 {
		return []PassiveHit{}
	}

	type res struct {
		hits []PassiveHit
		err  error
		name string
	}
	concurrency := min(4, ExtConcurrency)
	familyCtx, familyCancel := context.WithTimeout(ctx,
		familyBudget(len(sites)*len(roots), int(opts.Timeout/time.Millisecond), concurrency))
	defer familyCancel()
	sem := make(chan struct{}, concurrency)
	results := make([]res, len(sites)*len(roots))
	var wg sync.WaitGroup
	i := 0
	for _, root := range roots {
		for _, site := range sites {
			wg.Add(1)
			go func(idx int, root string, site codeSearchSite) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-familyCtx.Done():
					return
				}
				siteCtx, cancel := context.WithTimeout(familyCtx, opts.Timeout)
				defer cancel()
				hits, err := site.fn(siteCtx, root, opts)
				results[idx] = res{hits: hits, err: err, name: site.name}
			}(i, root, site)
			i++
		}
	}
	wg.Wait()

	seen := map[string]bool{}
	out := []PassiveHit{}
	for _, r := range results {
		if r.err != nil {
			if warn != nil {
				warn("代码检索「" + r.name + "」失败：" + Clean(r.err.Error(), 60))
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

func gitlabHosts(ctx context.Context, root string, opts codeSearchOptions) ([]PassiveHit, error) {
	rawURL := gitlabEndpoint + "/search?search=" + url.QueryEscape(root) + "&type=blobs"
	header := map[string]string{}
	if opts.GitLabToken != "" {
		header["Authorization"] = "Bearer " + opts.GitLabToken
	}
	body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA, header, opts.Timeout)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, newPassiveStatusError(status)
	}
	return codeHitsFromHTML(body, root, "gitlab", opts.MaxPerSource), nil
}

func giteeHosts(ctx context.Context, root string, opts codeSearchOptions) ([]PassiveHit, error) {
	rawURL := giteeEndpoint + "/?q=" + url.QueryEscape(root) + "&type=code"
	body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, newPassiveStatusError(status)
	}
	return codeHitsFromHTML(body, root, "gitee", opts.MaxPerSource), nil
}

// codeHitsFromHTML 从代码搜索结果页抽属于 root 的主机。
func codeHitsFromHTML(html, root, source string, max int) []PassiveHit {
	seen := map[string]bool{}
	out := []PassiveHit{}
	for _, tok := range seHostTokRe.FindAllString(html, -1) {
		h := HostKey(strings.Trim(tok, ".-"))
		if h == "" || seen[h] || RegistrableRoot(h) != root {
			continue
		}
		if !strings.HasSuffix(h, "."+root) {
			continue
		}
		seen[h] = true
		out = append(out, PassiveHit{Host: h, Source: source,
			Evidence: strings.ToUpper(source[:1]) + source[1:] + " 代码检索（根域 " + root + "）"})
		if len(out) >= max {
			break
		}
	}
	return out
}
