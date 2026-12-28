package assetintel

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"time"
)

// RDAP 主体反查：RDAP 是 WHOIS 的现代替代，rdap.org 会按 TLD 自动引导到对应注册局。
// 从域名的 entities[].vcardArray 提取注册组织 / 邮箱 / 姓名，作为「主体身份」线索；
// 邮箱域名若指向另一可注册域，作为同主体候选根域交给被动发现再做一轮（仍走主体分流）。
var rdapEndpoint = "https://rdap.org"

type rdapOptions struct {
	Timeout    time.Duration
	MaxDomains int
}

func defaultRdapOptions() rdapOptions {
	return rdapOptions{
		Timeout:    time.Duration(envInt("SISRC_ASSETINTEL_RDAP_TIMEOUT_MS", 8000)) * time.Millisecond,
		MaxDomains: envInt("SISRC_ASSETINTEL_RDAP_MAX", 8),
	}
}

// RegistrantInfo 是从 RDAP 提取的主体身份线索。
type RegistrantInfo struct {
	Domain   string
	Org      string
	Name     string
	Email    string
	EmailDom string
}

// rdapDomainInfo 查询单个域名的 RDAP，提取主体身份。
func rdapDomainInfo(ctx context.Context, domain string, opts rdapOptions) (RegistrantInfo, error) {
	rawURL := rdapEndpoint + "/domain/" + url.QueryEscape(HostKey(domain))
	body, status, err := FetchExternal(ctx, rawURL, UA, opts.Timeout)
	if err != nil {
		return RegistrantInfo{}, err
	}
	if status < 200 || status >= 300 {
		return RegistrantInfo{}, newPassiveStatusError(status)
	}
	info := RegistrantInfo{Domain: domain}
	// vcardArray 在 entities 内且是嵌套数组，解析成泛化 map 更稳妥。
	var root map[string]any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return RegistrantInfo{}, err
	}
	entities, _ := root["entities"].([]any)
	// 优先看 registrant，其次 abuse / administrative。
	for _, want := range []string{"registrant", "administrative", "abuse", "tech"} {
		for _, e := range entities {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			roles, _ := em["roles"].([]any)
			hasRole := false
			for _, r := range roles {
				if s, ok := r.(string); ok && strings.EqualFold(s, want) {
					hasRole = true
					break
				}
			}
			if !hasRole {
				continue
			}
			fillRegistrantFromVCard(&info, em["vcardArray"])
		}
		if info.Org != "" || info.Email != "" || info.Name != "" {
			break
		}
	}
	// 有些注册局把 vcard 直接挂在顶层。
	if info.Org == "" && info.Email == "" && info.Name == "" {
		fillRegistrantFromVCard(&info, root["vcardArray"])
	}
	if info.Email != "" {
		if at := strings.LastIndex(info.Email, "@"); at >= 0 {
			info.EmailDom = HostKey(strings.TrimSpace(info.Email[at+1:]))
		}
	}
	return info, nil
}

// fillRegistrantFromVCard 从 vcardArray ["vcard", [[field,{},type,value],...]] 提取字段。
func fillRegistrantFromVCard(info *RegistrantInfo, raw any) {
	arr, ok := raw.([]any)
	if !ok || len(arr) < 2 {
		return
	}
	fields, ok := arr[1].([]any)
	if !ok {
		return
	}
	for _, f := range fields {
		parts, ok := f.([]any)
		if !ok || len(parts) < 4 {
			continue
		}
		key, _ := parts[0].(string)
		val := vcardValue(parts[3])
		if val == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "org":
			if info.Org == "" {
				info.Org = Clean(val, 120)
			}
		case "fn":
			if info.Name == "" {
				info.Name = Clean(val, 80)
			}
		case "email":
			if info.Email == "" {
				info.Email = Clean(val, 160)
			}
		}
	}
}

func vcardValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		//  org 常是数组，取第一个非空的字符串。
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// CollectRDAP 并发查询多个根域的主体身份，返回去重的主体线索。
func CollectRDAP(ctx context.Context, domains []string, opts rdapOptions, warn func(string)) []RegistrantInfo {
	if len(domains) == 0 {
		return []RegistrantInfo{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.MaxDomains <= 0 {
		opts.MaxDomains = 8
	}
	if len(domains) > opts.MaxDomains {
		domains = domains[:opts.MaxDomains]
	}
	results := make([]RegistrantInfo, len(domains))
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Add(1)
		go func(idx int, domain string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()
			info, err := rdapDomainInfo(reqCtx, domain, opts)
			if err != nil {
				if warn != nil {
					warn("RDAP 查询「" + domain + "」失败：" + Clean(err.Error(), 50))
				}
				return
			}
			results[idx] = info
		}(i, d)
	}
	wg.Wait()

	seen := map[string]bool{}
	out := []RegistrantInfo{}
	for _, info := range results {
		if info.Domain == "" || (info.Org == "" && info.Email == "" && info.Name == "") {
			continue
		}
		key := strings.ToLower(info.Org + "\x00" + info.Email)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, info)
	}
	return out
}
