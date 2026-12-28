package assetintel

import (
	"fmt"
	"net"
	"strings"
)

type Item struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Identifier  string `json:"identifier"`
	Host        string `json:"host"`
	URL         string `json:"url"`
	APKURL      string `json:"apk_url,omitempty"`
	Status      string `json:"status"`
	HTTPStatus  int    `json:"http_status"`
	Title       string `json:"title"`
	Server      string `json:"server"`
	Fingerprint string `json:"fingerprint"`
	Confidence  string `json:"confidence"`
	Evidence    string `json:"evidence"`
	Source      string `json:"source"`
	IPs         string `json:"ips"`
	FaviconHash string `json:"favicon_hash,omitempty"`
}

var ItemFields = []string{
	"kind", "name", "identifier", "host", "url", "status", "http_status",
	"title", "server", "fingerprint", "confidence", "evidence", "source", "ips",
}

func MakeItem(overrides map[string]any) Item {
	item := Item{
		Status: "found", HTTPStatus: 0, Confidence: "medium", Source: "homepage",
	}
	for k, v := range overrides {
		switch k {
		case "kind":
			item.Kind = toString(v)
		case "name":
			item.Name = toString(v)
		case "identifier":
			item.Identifier = toString(v)
		case "host":
			item.Host = toString(v)
		case "url":
			item.URL = toString(v)
		case "apk_url":
			item.APKURL = toString(v)
		case "status":
			item.Status = toString(v)
		case "http_status":
			item.HTTPStatus = toInt(v)
		case "title":
			item.Title = toString(v)
		case "server":
			item.Server = toString(v)
		case "fingerprint":
			item.Fingerprint = toString(v)
		case "confidence":
			item.Confidence = toString(v)
		case "evidence":
			item.Evidence = toString(v)
		case "source":
			item.Source = toString(v)
		case "ips":
			item.IPs = toString(v)
		}
	}
	return item
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		return ""
	}
}

func toInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	default:
		return 0
	}
}

func LeadItem(lead Lead, host, ips, confidence, evidenceSuffix string) Item {
	return MakeItem(map[string]any{
		"kind": lead.Kind, "name": firstNonEmpty(lead.Name, lead.Identifier),
		"identifier": lead.Identifier, "host": host, "url": lead.URL,
		"status": lead.Status, "confidence": confidence,
		"evidence": lead.Evidence + evidenceSuffix, "source": lead.Source, "ips": ips,
	})
}

func PendingWebItem(host, evidence, source string) Item {
	return MakeItem(map[string]any{
		"kind": "web", "name": host, "identifier": host, "host": host,
		"url": "https://" + host + "/", "status": "pending",
		"confidence": "medium", "evidence": evidence, "source": source,
	})
}

func ICPItem(icp, evidence, source, name, confidence, url string) Item {
	return MakeItem(map[string]any{
		"kind": "icp", "name": name, "identifier": icp, "host": "", "url": url,
		"status": "found", "confidence": confidence, "evidence": evidence, "source": source,
	})
}

func AIPendingItem(kind, name string) Item {
	return MakeItem(map[string]any{
		"kind": kind, "name": Clean(name, 60),
		"identifier": "ai:" + kind + ":" + name, "status": "pending",
		"confidence": "pending", "source": "ai",
		"evidence": "AI 提示的候选名称，未核实；请按检索式核对主体",
	})
}

type ProbeRow struct {
	Host     string
	IPs      []string
	Error    string
	Page     *Page
	Apex     string
	ICPOF    [2]string
	StoreOf  string
	HasICPOF bool
}

type Page struct {
	HTML       string
	Status     int
	Headers    map[string]string
	FinalURL   string
	CertNames  []string
	FaviconURL string
}

func HostItems(rows []ProbeRow, keywords []string, aiHosts map[string]bool, aiKeywords []string) ([]Item, []string) {
	kw := keywords
	if aiKeywords != nil {
		kw = aiKeywords
	}
	items := []Item{}
	dropped := []string{}
	for _, r := range rows {
		host := r.Host
		role := HostRole(host)
		if len(aiHosts) > 0 && aiHosts[host] {
			if r.Page == nil {
				dropped = append(dropped, host)
				continue
			}
			conf, _, _ := Match(kw, Title(r.Page.HTML), r.Page.HTML)
			if conf == "low" {
				dropped = append(dropped, host)
				continue
			}
		}
		if r.Page == nil {
			reason := r.Error
			if reason == "" {
				reason = "无响应"
			}
			items = append(items, MakeItem(map[string]any{
				"kind": role, "name": host, "identifier": host, "host": host,
				"status": "dead", "confidence": "low", "source": "dns",
				"ips": strings.Join(r.IPs, ", "), "evidence": "未连通：" + reason,
			}))
			continue
		}
		html := r.Page.HTML
		t := Title(html)
		conf, why, _ := Match(keywords, t, html)
		headers := r.Page.Headers
		finalURL := r.Page.FinalURL
		if finalURL == "" {
			finalURL = "https://" + host + "/"
		}
		common := map[string]any{
			"identifier": host, "host": host, "status": "alive",
			"http_status": r.Page.Status, "title": t,
			"server":      Clean(headers["server"], 60),
			"fingerprint": Fingerprint(headers, t), "confidence": conf,
			"evidence": why, "source": "homepage", "ips": strings.Join(r.IPs, ", "),
			"url": finalURL,
		}
		items = append(items, MakeItem(withField(common, "kind", "web")))
		items[len(items)-1].Name = firstNonEmpty(t, host)
		if role != "web" {
			extra := withField(common, "kind", role)
			extra["name"] = RoleLabels[role]
			if extra["name"] == "" {
				extra["name"] = role
			}
			first := host
			if i := strings.Index(host, "."); i >= 0 {
				first = host[:i]
			}
			extra["evidence"] = "子域前缀 " + first + " 指向" + role + "用途；" + why
			items = append(items, MakeItem(extra))
		}
	}
	return items, dropped
}

func withField(m map[string]any, key string, val any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	out[key] = val
	return out
}

var pendingHints = []struct{ kind, tpl string }{
	{"app", "应用宝未搜到匹配应用；可再用华为 / 小米应用商店搜「{name}」，注意核对开发者主体"},
	{"mp", "微信「搜一搜」搜「{name}」→ 公众号，核对认证主体与简介"},
	{"miniprogram", "微信「搜一搜」→ 小程序，搜「{name}」，核对主体与类目"},
	{"icp", "看站点页脚 / 关于我们里的 ICP 备案号；应用宝详情页上也有 App 备案号，" +
		"填一个备案号即可反查同主体域名。按名称反查要写工商全名" +
		"（「XX股份有限公司」，简称查不到）；自动查不到时可在 beian.miit.gov.cn " +
		"或 www.icpapi.com 手工查（后者需在浏览器过一次安全校验）"},
}

func ExtraItems(webRows []ProbeRow, items []Item, kinds map[string]bool, name string) []Item {
	out := []Item{}

	type group struct {
		net   string
		hosts []string
	}
	var groups []group
	index := map[string]int{}
	for _, r := range webRows {
		for _, ip := range r.IPs {
			addr := net.ParseIP(ip)
			if addr == nil {
				continue
			}
			var key string
			if addr.To4() != nil {
				key = ip24Network(ip)
			} else {
				key = ip + "/128"
			}
			if key == "" {
				continue
			}
			if i, ok := index[key]; ok {
				groups[i].hosts = append(groups[i].hosts, r.Host)
				continue
			}
			index[key] = len(groups)
			groups = append(groups, group{net: key, hosts: []string{r.Host}})
		}
	}
	if len(groups) > 12 {
		groups = groups[:12]
	}
	for _, g := range groups {
		hosts := Dedupe(g.hosts)
		suffix := ""
		if len(g.hosts) > 6 {
			suffix = "…"
		}
		out = append(out, MakeItem(map[string]any{
			"kind": "ip", "name": g.net, "identifier": g.net, "ips": g.net,
			"status": "alive", "confidence": "medium", "source": "dns",
			"evidence": "解析归并：" + strings.Join(hosts[:min(len(hosts), 6)], "、") + suffix,
		}))
	}

	have := map[string]bool{}
	for _, it := range items {
		have[it.Kind] = true
	}
	for _, it := range out {
		have[it.Kind] = true
	}
	for _, h := range pendingHints {
		if kinds[h.kind] && !have[h.kind] {
			out = append(out, MakeItem(map[string]any{
				"kind": h.kind, "name": "待人工核实", "identifier": "pending:" + h.kind,
				"status": "pending", "confidence": "pending", "source": "manual",
				"evidence": strings.ReplaceAll(h.tpl, "{name}", name),
			}))
		}
	}
	return out
}

func ip24Network(ip string) string {
	addr := net.ParseIP(ip)
	if addr == nil || addr.To4() == nil {
		return ""
	}
	v4 := addr.To4()
	return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
}

func DedupeItems(items []Item, cap int) []Item {
	if cap <= 0 {
		cap = MaxLeads * 4
	}
	uniq := []Item{}
	seen := map[string]bool{}
	for _, it := range items {
		key := it.Kind + "\x00" + Norm(it.Identifier)
		if seen[key] {
			continue
		}
		seen[key] = true
		uniq = append(uniq, it)
	}
	if len(uniq) > cap {
		uniq = uniq[:cap]
	}
	return uniq
}
