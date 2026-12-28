package assetintel

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// GitHub 代码泄露源：从公开仓库、代码检索、Gist 里反查目标根域关联的
// 子域名与泄露迹象。按调研（theHarvester github-code / OneForAll / ShuiZe）
// 的做法，纯被动、命中即打 source 标签，密钥类线索只统计类型、绝不落明文。
var githubAPIEndpoint = "https://api.github.com"

type githubOptions struct {
	Timeout      time.Duration
	MaxPerSource int
	Token        string
	EnableCode   bool
	EnableRepo   bool
	EnableGist   bool
}

func defaultGithubOptions() githubOptions {
	return githubOptions{
		Timeout:      time.Duration(envInt("SISRC_ASSETINTEL_GITHUB_TIMEOUT_MS", 12000)) * time.Millisecond,
		MaxPerSource: envInt("SISRC_ASSETINTEL_GITHUB_MAX", 100),
		Token:        envStr("SISRC_GITHUB_TOKEN", ""),
		EnableCode:   envBool("SISRC_ASSETINTEL_GITHUB_CODE", true),
		EnableRepo:   envBool("SISRC_ASSETINTEL_GITHUB_REPO", true),
		EnableGist:   envBool("SISRC_ASSETINTEL_GITHUB_GIST", true),
	}
}

func githubHeaders(token string) map[string]string {
	h := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	return h
}

var (
	ghURLRe       = regexp.MustCompile(`https?://[A-Za-z0-9][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,300}`)
	ghHostTokenRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9.-]{1,253}`)
)

var ghSecretPats = []struct {
	name string
	re   *regexp.Regexp
}{
	{"AWS Access Key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"GitHub Token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`)},
	{"GitHub Fine-grained Token", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)},
	{"OpenAI Key", regexp.MustCompile(`sk-[A-Za-z0-9]{20,}`)},
	{"私钥", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"数据库连接串", regexp.MustCompile(`jdbc:[a-zA-Z]+://[^\s"'<>]{4,200}`)},
}

// githubHostsFromText 从一段文本里抽取属于 root 的主机，并统计泄露迹象类型。
// 泄露迹象只返回类型计数，调用方据此给脱敏告警，绝不把匹配到的明文写入资产。
func githubHostsFromText(text, root string) ([]string, map[string]int) {
	hosts := map[string]bool{}
	for _, raw := range ghURLRe.FindAllString(text, -1) {
		if u, err := url.Parse(raw); err == nil {
			if h := HostKey(u.Hostname()); h != "" && RegistrableRoot(h) == root {
				hosts[h] = true
			}
		}
	}
	for _, tok := range ghHostTokenRe.FindAllString(text, -1) {
		h := HostKey(strings.Trim(tok, ".-"))
		if h == "" || h == root || strings.HasSuffix(h, "."+root) == false {
			continue
		}
		if !HostOK(h) || RegistrableRoot(h) != root {
			continue
		}
		hosts[h] = true
	}
	leaks := map[string]int{}
	for _, p := range ghSecretPats {
		if n := len(p.re.FindAllString(text, -1)); n > 0 {
			leaks[p.name] += n
		}
	}
	out := make([]string, 0, len(hosts))
	for h := range hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, leaks
}

type githubCodeResp struct {
	TotalCount int    `json:"total_count"`
	Message    string `json:"message"`
	Items      []struct {
		Name        string `json:"name"`
		Path        string `json:"path"`
		HTMLURL     string `json:"html_url"`
		TextMatches []struct {
			Fragment string `json:"fragment"`
		} `json:"text_matches"`
		Repository struct {
			FullName    string `json:"full_name"`
			Homepage    string `json:"homepage"`
			Description string `json:"description"`
		} `json:"repository"`
	} `json:"items"`
}

// githubCodeHosts 代码检索：q="<root>"，在代码片段 / 仓库主页 / 描述里找子域。
func githubCodeHosts(ctx context.Context, root string, opts githubOptions) ([]PassiveHit, map[string]int, error) {
	q := url.QueryEscape(`"` + root + `"`)
	rawURL := githubAPIEndpoint + "/search/code?q=" + q + "&per_page=" + Itoa(min(opts.MaxPerSource, 100))
	body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA, githubHeaders(opts.Token), opts.Timeout)
	if err != nil {
		return nil, nil, err
	}
	if status == 401 || status == 403 || status == 429 {
		return nil, nil, newSourceError(status, "GitHub 代码检索被限流或未授权（HTTP "+Itoa(status)+"），可配置 Token 提升额度")
	}
	if status < 200 || status >= 300 {
		return nil, nil, newPassiveStatusError(status)
	}
	var data githubCodeResp
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, nil, err
	}
	if data.Message != "" && len(data.Items) == 0 {
		return nil, nil, newSourceError(status, Clean(data.Message, 80))
	}
	hits := []PassiveHit{}
	leaks := map[string]int{}
	seen := map[string]bool{}
	for _, it := range data.Items {
		texts := []string{it.Path, it.Repository.Homepage, it.Repository.Description}
		for _, tm := range it.TextMatches {
			texts = append(texts, tm.Fragment)
		}
		for _, text := range texts {
			if text == "" {
				continue
			}
			hosts, found := githubHostsFromText(text, root)
			for k, v := range found {
				leaks[k] += v
			}
			for _, h := range hosts {
				if seen[h] {
					continue
				}
				seen[h] = true
				hits = append(hits, PassiveHit{
					Host:     h,
					Source:   "github_code",
					Evidence: "GitHub 代码检索命中（仓库 " + it.Repository.FullName + "）",
				})
				if len(hits) >= opts.MaxPerSource {
					return limitHits(hits, opts.MaxPerSource), leaks, nil
				}
			}
		}
	}
	return hits, leaks, nil
}

type githubRepoResp struct {
	TotalCount int    `json:"total_count"`
	Message    string `json:"message"`
	Items      []struct {
		FullName    string `json:"full_name"`
		Homepage    string `json:"homepage"`
		Description string `json:"description"`
		HTMLURL     string `json:"html_url"`
	} `json:"items"`
}

// githubRepoHosts 仓库检索：按根域名找关联仓库，从 homepage/description 抽官方域。
func githubRepoHosts(ctx context.Context, root string, opts githubOptions) ([]PassiveHit, error) {
	q := url.QueryEscape(root + " in:name,description,readme")
	rawURL := githubAPIEndpoint + "/search/repositories?q=" + q + "&per_page=" + Itoa(min(opts.MaxPerSource, 100))
	body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA, githubHeaders(opts.Token), opts.Timeout)
	if err != nil {
		return nil, err
	}
	if status == 401 || status == 403 || status == 429 {
		return nil, newSourceError(status, "GitHub 仓库检索被限流（HTTP "+Itoa(status)+"）")
	}
	if status < 200 || status >= 300 {
		return nil, newPassiveStatusError(status)
	}
	var data githubRepoResp
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, err
	}
	if data.Message != "" && len(data.Items) == 0 {
		return nil, newSourceError(status, Clean(data.Message, 80))
	}
	hits := []PassiveHit{}
	seen := map[string]bool{}
	for _, it := range data.Items {
		for _, text := range []string{it.Homepage, it.Description} {
			if text == "" {
				continue
			}
			hosts, _ := githubHostsFromText(text, root)
			for _, h := range hosts {
				if seen[h] {
					continue
				}
				seen[h] = true
				hits = append(hits, PassiveHit{
					Host:     h,
					Source:   "github_repo",
					Evidence: "GitHub 仓库「" + it.FullName + "」关联",
				})
				if len(hits) >= opts.MaxPerSource {
					return limitHits(hits, opts.MaxPerSource), nil
				}
			}
		}
	}
	return hits, nil
}

type githubGistResp struct {
	TotalCount int    `json:"total_count"`
	Message    string `json:"message"`
	Items      []struct {
		Description string `json:"description"`
		Files       map[string]struct {
			Filename string `json:"filename"`
			RawURL   string `json:"raw_url"`
		} `json:"files"`
	} `json:"items"`
}

// githubGistHosts Gist 检索：从 gist 描述、文件名里抽关联主机。
// Gist 常含配置、连接串、硬编码域名，是代码泄露的高发区。
func githubGistHosts(ctx context.Context, root string, opts githubOptions) ([]PassiveHit, map[string]int, error) {
	q := url.QueryEscape(root)
	rawURL := githubAPIEndpoint + "/search/gists?q=" + q + "&per_page=" + Itoa(min(opts.MaxPerSource, 100))
	body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA, githubHeaders(opts.Token), opts.Timeout)
	if err != nil {
		return nil, nil, err
	}
	if status == 401 || status == 403 || status == 429 {
		return nil, nil, newSourceError(status, "GitHub Gist 检索被限流（HTTP "+Itoa(status)+"）")
	}
	if status < 200 || status >= 300 {
		return nil, nil, newPassiveStatusError(status)
	}
	var data githubGistResp
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil, nil, err
	}
	if data.Message != "" && len(data.Items) == 0 {
		return nil, nil, newSourceError(status, Clean(data.Message, 80))
	}
	hits := []PassiveHit{}
	leaks := map[string]int{}
	seen := map[string]bool{}
	for _, it := range data.Items {
		texts := []string{it.Description}
		for _, f := range it.Files {
			texts = append(texts, f.Filename, f.RawURL)
		}
		for _, text := range texts {
			if text == "" {
				continue
			}
			hosts, found := githubHostsFromText(text, root)
			for k, v := range found {
				leaks[k] += v
			}
			for _, h := range hosts {
				if seen[h] {
					continue
				}
				seen[h] = true
				hits = append(hits, PassiveHit{
					Host:     h,
					Source:   "github_gist",
					Evidence: "GitHub Gist 关联",
				})
				if len(hits) >= opts.MaxPerSource {
					return limitHits(hits, opts.MaxPerSource), leaks, nil
				}
			}
		}
	}
	return hits, leaks, nil
}

// collectGithub 并发跑代码检索与仓库检索，返回去重后的主机线索与泄露迹象统计。
// 无 Token 时仓库检索仍可用（GitHub 允许匿名低频检索），代码检索会提示限流。
func collectGithub(ctx context.Context, roots []string, opts githubOptions, warn func(string)) ([]PassiveHit, map[string]int) {
	roots = cleanRootsForGithub(roots)
	if len(roots) == 0 {
		return []PassiveHit{}, nil
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 12 * time.Second
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 100
	}
	if !opts.EnableCode && !opts.EnableRepo && !opts.EnableGist {
		return []PassiveHit{}, nil
	}

	type task struct {
		name string
		fn   func(context.Context, string, githubOptions) ([]PassiveHit, map[string]int, error)
	}
	tasks := []task{}
	if opts.EnableCode {
		tasks = append(tasks, task{"GitHub 代码检索", githubCodeHosts})
	}
	if opts.EnableRepo {
		tasks = append(tasks, task{"GitHub 仓库检索", func(c context.Context, r string, o githubOptions) ([]PassiveHit, map[string]int, error) {
			h, err := githubRepoHosts(c, r, o)
			return h, nil, err
		}})
	}
	if opts.EnableGist {
		tasks = append(tasks, task{"GitHub Gist 检索", githubGistHosts})
	}

	type result struct {
		hits  []PassiveHit
		leaks map[string]int
		err   error
		name  string
	}
	// 每个 root × 每种任务并发，受一道全局信号量约束，避免触发 GitHub 风控。
	// 家族总预算防止根域多时排队任务累积拖垮整体耗时。
	concurrency := min(4, ExtConcurrency)
	familyCtx, familyCancel := context.WithTimeout(ctx,
		familyBudget(len(roots)*len(tasks), int(opts.Timeout/time.Millisecond), concurrency))
	defer familyCancel()
	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	combined := make([]result, 0, len(roots)*len(tasks))
	var wg sync.WaitGroup
	for _, root := range roots {
		for _, tk := range tasks {
			wg.Add(1)
			go func(root string, tk task) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-familyCtx.Done():
					return
				}
				srcCtx, cancel := context.WithTimeout(familyCtx, opts.Timeout)
				defer cancel()
				hits, leaks, err := tk.fn(srcCtx, root, opts)
				mu.Lock()
				combined = append(combined, result{hits: hits, leaks: leaks, err: err, name: tk.name})
				mu.Unlock()
			}(root, tk)
		}
	}
	wg.Wait()

	seen := map[string]bool{}
	out := []PassiveHit{}
	allLeaks := map[string]int{}
	for _, r := range combined {
		if r.err != nil {
			if warn != nil {
				warn("被动发现「" + r.name + "」失败：" + Clean(r.err.Error(), 80))
			}
			continue
		}
		for k, v := range r.leaks {
			allLeaks[k] += v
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
	return out, allLeaks
}

func cleanRootsForGithub(roots []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, r := range roots {
		root := RegistrableRoot(HostKey(r))
		if root == "" || seen[root] || !HostOK(root) {
			continue
		}
		seen[root] = true
		out = append(out, root)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
