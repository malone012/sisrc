package assetintel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"time"
)

type cyberspaceOptions struct {
	Timeout      time.Duration
	MaxPerSource int
	FofaKey      string
	QuakeKey     string
	ShodanKey    string
	HunterKey    string
	ZoomEyeKey   string
	CensysKey    string
	NetlasKey    string
	ZeroZeroKey  string
}

func defaultCyberspaceOptions() cyberspaceOptions {
	return cyberspaceOptions{
		Timeout:      time.Duration(envInt("SISRC_ASSETINTEL_CYBER_TIMEOUT_MS", 15000)) * time.Millisecond,
		MaxPerSource: envInt("SISRC_ASSETINTEL_CYBER_MAX", 500),
		FofaKey:      envStr("SISRC_FOFA_KEY", ""),
		QuakeKey:     envStr("SISRC_QUAKE_KEY", ""),
		ShodanKey:    envStr("SISRC_SHODAN_KEY", ""),
		HunterKey:    envStr("SISRC_HUNTER_KEY", ""),
		ZoomEyeKey:   envStr("SISRC_ZOOMEYE_KEY", ""),
		CensysKey:    envStr("SISRC_CENSYS_KEY", ""),
		NetlasKey:    envStr("AISRC_NETLAS_KEY", ""),
		ZeroZeroKey:  envStr("AISRC_ZEROZERO_KEY", ""),
	}
}

func applyCyberKeys(opts *cyberspaceOptions, keys CyberKeys) {
	if keys.FofaKey != "" {
		opts.FofaKey = keys.FofaKey
	}
	if keys.QuakeKey != "" {
		opts.QuakeKey = keys.QuakeKey
	}
	if keys.ShodanKey != "" {
		opts.ShodanKey = keys.ShodanKey
	}
	if keys.HunterKey != "" {
		opts.HunterKey = keys.HunterKey
	}
	if keys.ZoomEyeKey != "" {
		opts.ZoomEyeKey = keys.ZoomEyeKey
	}
	if keys.CensysKey != "" {
		opts.CensysKey = keys.CensysKey
	}
	if keys.NetlasKey != "" {
		opts.NetlasKey = keys.NetlasKey
	}
	if keys.ZeroZeroKey != "" {
		opts.ZeroZeroKey = keys.ZeroZeroKey
	}
}

var (
	fofaEndpoint     = "https://fofa.info"
	quakeEndpoint    = "https://quake.360.net"
	shodanEndpoint   = "https://api.shodan.io"
	hunterEndpoint   = "https://hunter.qianxin.com"
	zoomeyeEndpoint  = "https://api.zoomeye.org"
	censysEndpoint   = "https://search.censys.io/api/v2"
	netlasEndpoint   = "https://api.netlas.io"
	zeroZeroEndpoint = "https://api.0.zone"
)

func collectCyberspace(ctx context.Context, roots []string, opts cyberspaceOptions, warn func(string)) []PassiveHit {
	if len(roots) == 0 {
		return []PassiveHit{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 500
	}

	type csSource struct {
		name string
		fn   func(context.Context, []string, cyberspaceOptions) ([]PassiveHit, error)
	}
	sources := []csSource{}
	if opts.FofaKey != "" {
		sources = append(sources, csSource{"FOFA 测绘", fofaHosts})
	}
	if opts.QuakeKey != "" {
		sources = append(sources, csSource{"360 Quake", quakeHosts})
	}
	if opts.ShodanKey != "" {
		sources = append(sources, csSource{"Shodan 测绘", shodanHosts})
	}
	if opts.HunterKey != "" {
		sources = append(sources, csSource{"鹰图 Hunter", hunterHosts})
	}
	if opts.ZoomEyeKey != "" {
		sources = append(sources, csSource{"ZoomEye 测绘", zoomeyeHosts})
	}
	if opts.CensysKey != "" {
		sources = append(sources, csSource{"Censys 测绘", censysHosts})
	}
	if opts.NetlasKey != "" {
		sources = append(sources, csSource{"Netlas 测绘", netlasHosts})
	}
	if opts.ZeroZeroKey != "" {
		sources = append(sources, csSource{"零零信安测绘", zeroZeroHosts})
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

func fofaHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		q := `domain="` + root + `"`
		rawURL := fofaEndpoint + "/api/v1/search/all?fields=host&size=" + Itoa(opts.MaxPerSource) +
			"&qbase64=" + base64.StdEncoding.EncodeToString([]byte(q)) +
			"&key=" + url.QueryEscape(opts.FofaKey)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Error   bool     `json:"error"`
			Errmsg  string   `json:"errmsg"`
			Results []string `json:"results"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		if data.Error {
			return nil, newSourceError(status, Clean(data.Errmsg, 80))
		}
		for _, raw := range data.Results {
			if raw == "" {
				continue
			}
			host := stripHost(raw)
			if host == "" || isFofaNoResultHost(host) {
				continue
			}
			out = append(out, PassiveHit{
				Host:     host,
				Source:   "fofa",
				Evidence: "FOFA 测绘 domain=\"" + root + "\"",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource), nil
}

func isFofaNoResultHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "node.hscsec.cn" || strings.HasSuffix(h, ".node.hscsec.cn")
}

func stripHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return u.Hostname()
		}
		return s
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return s
}

func quakeHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		q := `domain:"` + root + `"`
		payload, _ := json.Marshal(map[string]any{
			"query": q,
			"start": 0,
			"size":  opts.MaxPerSource,
		})
		body, status, err := FetchExternalPost(ctx, quakeEndpoint+"/api/v3/search/quake_service",
			UA, map[string]string{"X-QuakeToken": opts.QuakeKey}, payload, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Code    json.RawMessage `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		if !quakeCodeOK(data.Code) {
			return nil, newSourceError(status, Clean(data.Message, 80))
		}
		var items []struct {
			Domain   string `json:"domain"`
			Hostname string `json:"hostname"`
			IP       string `json:"ip"`
		}
		raw := strings.TrimSpace(string(data.Data))
		if raw != "" && raw != "{}" && raw != "null" {
			if err := json.Unmarshal(data.Data, &items); err != nil {
				return nil, err
			}
		}
		for _, item := range items {
			host := firstNonEmpty(firstNonEmpty(item.Domain, item.Hostname), item.IP)
			if host == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     host,
				Source:   "quake",
				Evidence: "360 Quake 测绘 domain:\"" + root + "\"",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource), nil
}

func quakeCodeOK(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "0" || s == `"0"` || s == ""
}

func shodanHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := shodanEndpoint + "/dns/domain/" + url.QueryEscape(root) + "?key=" + url.QueryEscape(opts.ShodanKey)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Subdomains []string `json:"subdomains"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		for _, s := range data.Subdomains {
			if h := HostKey(s); h != "" {
				out = append(out, PassiveHit{
					Host:     h,
					Source:   "shodan",
					Evidence: "Shodan DNS 关联（根域 " + root + "）",
				})
			}
		}
	}
	return limitHits(out, opts.MaxPerSource), nil
}

// hunterHosts 鹰图：domain_suffix="根域" → base64 → search 参数。
func hunterHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	for _, root := range roots {
		q := `domain_suffix="` + root + `"`
		search := base64.StdEncoding.EncodeToString([]byte(q))
		rawURL := hunterEndpoint + "/openApi/search?search=" + url.QueryEscape(search) +
			"&page=1&page_size=" + Itoa(min(opts.MaxPerSource, 100)) + "&is_web=1"
		body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA,
			map[string]string{"Authorization": "Bearer " + opts.HunterKey}, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Arr []struct {
					Domain string `json:"domain"`
					Host   string `json:"host"`
					IP     string `json:"ip"`
				} `json:"arr"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		if data.Code != 200 {
			return nil, newSourceError(status, Clean(data.Message, 80))
		}
		for _, it := range data.Data.Arr {
			host := firstNonEmpty(it.Domain, it.Host)
			if host == "" {
				host = it.IP
			}
			if host == "" {
				continue
			}
			out = append(out, PassiveHit{
				Host:     host,
				Source:   "hunter",
				Evidence: "鹰图 Hunter domain_suffix=\"" + root + "\"",
			})
		}
	}
	return limitHits(out, opts.MaxPerSource), nil
}

// zoomeyeHosts ZoomEye：域名专用 API。Key 形如 "accessKey:secretKey" 或 accessToken。
func zoomeyeHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	token := opts.ZoomEyeKey
	if strings.Contains(token, ":") {
		// accessKey:secretKey → 先换 access_token
		parts := strings.SplitN(token, ":", 2)
		payload, _ := json.Marshal(map[string]string{"accessKey": parts[0], "secretKey": parts[1]})
		body, status, err := FetchExternalPost(ctx, zoomeyeEndpoint+"/user/login", UA,
			map[string]string{"Content-Type": "application/json"}, payload, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var auth struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal([]byte(body), &auth); err != nil || auth.AccessToken == "" {
			return nil, newSourceError(status, "ZoomEye 换取 access_token 失败")
		}
		token = auth.AccessToken
	}
	out := []PassiveHit{}
	for _, root := range roots {
		rawURL := zoomeyeEndpoint + "/domain/search?q=" + url.QueryEscape(root) + "&type=1&page=1&pagesize=" + Itoa(min(opts.MaxPerSource, 100))
		body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA,
			map[string]string{"Authorization": "Bearer " + token}, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Total   int `json:"total"`
			Matches []struct {
				Name string `json:"name"`
			} `json:"matches"`
			List []struct {
				Name string `json:"name"`
			} `json:"list"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		names := data.Matches
		if len(names) == 0 {
			names = data.List
		}
		for _, it := range names {
			if h := HostKey(it.Name); h != "" {
				out = append(out, PassiveHit{
					Host:     h,
					Source:   "zoomeye",
					Evidence: "ZoomEye 域名关联（根域 " + root + "）",
				})
			}
		}
	}
	return limitHits(out, opts.MaxPerSource), nil
}

// censysHosts Censys：host search，Key 形如 "api_id:api_secret"。
func censysHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	parts := strings.SplitN(opts.CensysKey, ":", 2)
	if len(parts) != 2 {
		return nil, newSourceError(0, "Censys Key 需为 api_id:api_secret 格式")
	}
	basic := base64.StdEncoding.EncodeToString([]byte(parts[0] + ":" + parts[1]))
	out := []PassiveHit{}
	for _, root := range roots {
		payload, _ := json.Marshal(map[string]any{
			"query":  root,
			"page":   1,
			"fields": []string{"hostnames"},
		})
		body, status, err := FetchExternalPost(ctx, censysEndpoint+"/hosts/search", UA,
			map[string]string{"Authorization": "Basic " + basic}, payload, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, newPassiveStatusError(status)
		}
		var data struct {
			Result struct {
				Hits []struct {
					Hostnames []string `json:"hostnames"`
				} `json:"hits"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		for _, hit := range data.Result.Hits {
			for _, name := range hit.Hostnames {
				if h := HostKey(name); h != "" {
					out = append(out, PassiveHit{
						Host:     h,
						Source:   "censys",
						Evidence: "Censys 证书/主机关联（根域 " + root + "）",
					})
				}
			}
		}
	}
	return limitHits(out, opts.MaxPerSource), nil
}

// netlasHosts Netlas 测绘：GET /forensic/domain/search?domain=根域，X-API-Key 鉴权。
// 对标调研：Netlas 支持 domain / ip / 语法检索，这里用根域反查关联子域。
func netlasHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	seen := map[string]bool{}
	for _, root := range roots {
		rawURL := netlasEndpoint + "/forensic/domain/search?domain=" + url.QueryEscape(root) +
			"&size=" + Itoa(min(opts.MaxPerSource, 100))
		body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA,
			map[string]string{"X-API-Key": opts.NetlasKey, "Accept": "application/json"}, opts.Timeout)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		var data struct {
			Items []struct {
				Data struct {
					Domain string `json:"domain"`
				} `json:"data"`
				Domain string `json:"domain"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			continue
		}
		for _, it := range data.Items {
			name := it.Data.Domain
			if name == "" {
				name = it.Domain
			}
			h := HostKey(name)
			if h == "" || seen[h] || RegistrableRoot(h) != root {
				continue
			}
			seen[h] = true
			out = append(out, PassiveHit{Host: h, Source: "netlas",
				Evidence: "Netlas 测绘（根域 " + root + "）"})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

// zeroZeroHosts 零零信安（0.zone）测绘：GET /api/v1/domain/{root}，X-Auth-Token 鉴权。
// 响应兼容 data[].domain 与 data[].name 两种字段。
func zeroZeroHosts(ctx context.Context, roots []string, opts cyberspaceOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	seen := map[string]bool{}
	for _, root := range roots {
		rawURL := zeroZeroEndpoint + "/api/v1/domain/" + url.QueryEscape(root)
		body, status, err := FetchExternalWithHeaders(ctx, rawURL, UA,
			map[string]string{"X-Auth-Token": opts.ZeroZeroKey, "Accept": "application/json"}, opts.Timeout)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		var data struct {
			Data []struct {
				Domain string `json:"domain"`
				Name   string `json:"name"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			continue
		}
		for _, it := range data.Data {
			name := it.Domain
			if name == "" {
				name = it.Name
			}
			h := HostKey(name)
			if h == "" || seen[h] || RegistrableRoot(h) != root {
				continue
			}
			seen[h] = true
			out = append(out, PassiveHit{Host: h, Source: "zerozero",
				Evidence: "零零信安测绘（根域 " + root + "）"})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

type sourceError struct {
	status int
	msg    string
}

func (e *sourceError) Error() string {
	if e.msg == "" {
		return "数据源返回 HTTP " + Itoa(e.status)
	}
	return e.msg
}

func newSourceError(status int, msg string) error {
	return &sourceError{status: status, msg: msg}
}

func cleanHosts(list []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if i := strings.Index(raw, "://"); i >= 0 {
			raw = raw[i+3:]
		}
		if i := strings.Index(raw, "/"); i >= 0 {
			raw = raw[:i]
		}
		if i := strings.LastIndex(raw, ":"); i > 0 && !strings.Contains(raw[i:], ".") {
			raw = raw[:i]
		}
		raw = strings.Trim(raw, "[]")
		h := HostKey(raw)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}
