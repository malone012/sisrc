package assetintel

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
)

// 免费被动 DNS 源：CIRCL（dnsdb-api.circl.lu）与 BufferOver（dns.bufferover.run）。
// 两者都无需 API key、纯被动，是 theHarvester / Subfinder / Findomain 常用的高性价比源。
var (
	circlEndpoint      = "https://dnsdb-api.circl.lu"
	bufferOverEndpoint = "https://dns.bufferover.run"
)

// circlHosts 查询 CIRCL 被动 DNS：GET /dns/{root}/any 返回历史 RRset。
func circlHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	seen := map[string]bool{}
	for _, root := range roots {
		rawURL := circlEndpoint + "/dns/" + url.QueryEscape(root) + "/any"
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		// CIRCL 返回 JSON 数组，每个元素含 rdata（可能是数组）。
		var rows []struct {
			RData any `json:"rdata"`
		}
		if err := json.Unmarshal([]byte(body), &rows); err != nil {
			// 有些版本返回按行 JSON，退化成文本抽取。
			for _, name := range hostTokensForRoot(body, root) {
				if seen[name] {
					continue
				}
				seen[name] = true
				out = append(out, PassiveHit{Host: name, Source: "circl",
					Evidence: "CIRCL 被动 DNS（根域 " + root + "）"})
			}
			continue
		}
		for _, row := range rows {
			for _, name := range stringsFromAny(row.RData) {
				h := HostKey(strings.TrimSuffix(strings.TrimSpace(name), "."))
				if h == "" || seen[h] || RegistrableRoot(h) != root {
					continue
				}
				seen[h] = true
				out = append(out, PassiveHit{Host: h, Source: "circl",
					Evidence: "CIRCL 被动 DNS（根域 " + root + "）"})
			}
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

// bufferOverHosts 查询 BufferOver：GET /dns?q=.{root} 返回 { FDNS_A: ["ip,domain", ...] }。
func bufferOverHosts(ctx context.Context, roots []string, opts intelOptions) ([]PassiveHit, error) {
	out := []PassiveHit{}
	seen := map[string]bool{}
	for _, root := range roots {
		rawURL := bufferOverEndpoint + "/dns?q=" + url.QueryEscape("."+root)
		body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		var data struct {
			FDNSA []string `json:"FDNS_A"`
			RDNS  []string `json:"RDNS"`
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			continue
		}
		for _, entry := range append(data.FDNSA, data.RDNS...) {
			// 形如 "1.2.3.4,host.example.com"，取逗号后的域名。
			parts := strings.Split(entry, ",")
			candidate := strings.TrimSpace(parts[len(parts)-1])
			h := HostKey(strings.TrimSuffix(candidate, "."))
			if h == "" || seen[h] || RegistrableRoot(h) != root {
				continue
			}
			seen[h] = true
			out = append(out, PassiveHit{Host: h, Source: "bufferover",
				Evidence: "BufferOver 被动 DNS（根域 " + root + "）"})
		}
	}
	return limitHits(out, opts.MaxPerSource*len(roots)), nil
}

// stringsFromAny 把 rdata 字段（字符串或字符串数组）统一成字符串切片。
func stringsFromAny(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// hostTokensForRoot 从一段文本里抽属于 root 的主机（CIRCL 旧格式兜底）。
func hostTokensForRoot(text, root string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, tok := range seHostTokRe.FindAllString(text, -1) {
		h := HostKey(strings.Trim(tok, ".-"))
		if h == "" || seen[h] || RegistrableRoot(h) != root {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}
