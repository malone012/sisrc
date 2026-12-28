package assetintel

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	aRe    = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a>`)
	hrefRe = regexp.MustCompile(`(?i)href\s*=\s*["']([^"']+)["']`)
	icpRe  = regexp.MustCompile(
		`(?:[京沪粤浙苏鲁川渝鄂湘皖闽赣豫冀晋辽吉黑桂琼贵云陕甘青宁新藏蒙])\s*` +
			`ICP\s*[备证]\s*\d{4,}\s*号?(?:\s*[-－–]\s*\d+\s*[A-Za-z]?)?`)
	emailRe = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)`)
	cloudRe = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9.-]{2,60})\.(` +
		`oss-[a-z0-9-]+\.aliyuncs\.com|cos\.[a-z0-9-]+\.myqcloud\.com|` +
		`s3[.-][a-z0-9-]+\.amazonaws\.com|obs\.[a-z0-9-]+\.myhuaweicloud\.com|` +
		`bcebos\.com)`)
	digitGapRe = regexp.MustCompile(`(\d)\s+(\d)`)
	apkRe      = regexp.MustCompile(`(?i)\.apk(?:[?#]|$)`)
)

var storeHosts = []string{
	"apps.apple.com", "itunes.apple.com", "appgallery.huawei.com",
	"sj.qq.com", "app.mi.com", "play.google.com",
}

var docHints = []string{
	"/openapi", "/open-api", "/developer", "/developers", "/docs",
	"/swagger", "/api-doc", "/apis", "/openplatform", "/open-platform",
}

var AppHints = []string{"下载", "客户端", "app", "android", "ios", "应用市场", "扫码下载"}

var mpHints = []string{"公众号", "微信公众号", "订阅号", "服务号"}

var miniHints = []string{"小程序", "wxaurl"}

type Lead struct {
	Kind       string `json:"kind"`
	Identifier string `json:"identifier"`
	Name       string `json:"name"`
	Evidence   string `json:"evidence"`
	Source     string `json:"source"`
	Status     string `json:"status"`
	URL        string `json:"url"`
}

func ICPNumbers(html string) []string {
	text := strings.ReplaceAll(StripTags(html), "&nbsp;", " ")
	for {
		next := digitGapRe.ReplaceAllString(text, "$1$2")
		if next == text {
			break
		}
		text = next
	}
	out := []string{}
	seen := map[string]bool{}
	for _, blob := range []string{text, html} {
		for _, m := range icpRe.FindAllString(blob, -1) {
			num := strings.Join(strings.Fields(m), "")
			num = strings.ReplaceAll(num, "－", "-")
			num = strings.ReplaceAll(num, "–", "-")
			num = strings.ToUpper(num)
			if num != "" && !seen[num] {
				seen[num] = true
				out = append(out, num)
			}
		}
	}
	return out
}

type Anchor struct {
	Href string
	Text string
}

func Anchors(html string) []Anchor {
	out := []Anchor{}
	matches := aRe.FindAllStringSubmatch(html, -1)
	if len(matches) > 1200 {
		matches = matches[:1200]
	}
	for _, m := range matches {
		href := ""
		if hm := hrefRe.FindStringSubmatch(m[1]); hm != nil {
			href = strings.TrimSpace(hm[1])
		}
		if href == "" {
			continue
		}
		out = append(out, Anchor{Href: href, Text: Clean(StripTags(m[2]), 60)})
	}
	return out
}

func ClassifyLink(href, text string) string {
	h := Norm(href)
	t := Norm(text)
	blob := h + " " + t
	if h == "" || strings.HasPrefix(h, "javascript:") ||
		strings.HasPrefix(h, "mailto:") || strings.HasPrefix(h, "#") {
		return ""
	}
	if apkRe.MatchString(h) {
		return "app"
	}
	for _, s := range storeHosts {
		if strings.Contains(h, s) {
			return "app"
		}
	}
	if strings.Contains(h, "mp.weixin.qq.com") || containsAny(blob, mpHints) {
		return "mp"
	}
	if containsAny(h, miniHints) || strings.Contains(t, "小程序") {
		return "miniprogram"
	}
	if containsAny(h, docHints) {
		return "api"
	}
	return ""
}

func LeadsFromHTML(baseURL, host, html string) []Lead {
	leads := []Lead{}
	seen := map[string]bool{}

	add := func(kind, identifier, name, evidence, source, status string) {
		identifier = Clean(identifier, 200)
		if identifier == "" {
			return
		}
		key := kind + "\x00" + strings.ToLower(identifier)
		if seen[key] {
			return
		}
		seen[key] = true
		leadURL := ""
		if source == "homepage" {
			leadURL = baseURL
		}
		leads = append(leads, Lead{
			Kind: kind, Identifier: identifier, Name: Clean(name, 80),
			Evidence: Clean(evidence, 240), Source: source, Status: status,
			URL: leadURL,
		})
	}

	for _, a := range Anchors(html) {
		joined := JoinURL(baseURL, a.Href)
		kind := ClassifyLink(a.Href, a.Text)
		if kind == "" {
			continue
		}
		label := a.Text
		if label == "" {
			label = joined
		}
		hrefHead := a.Href
		if utf8Len(hrefHead) > 60 {
			hrefHead = string([]rune(hrefHead)[:60])
		}
		add(kind, joined, label,
			"来自 "+host+" 首页链接「"+firstNonEmpty(a.Text, hrefHead)+"」",
			"homepage", "found")
		if kind == "app" && apkRe.MatchString(Norm(joined)) {
			head := a.Href
			if utf8Len(head) > 80 {
				head = string([]rune(head)[:80])
			}
			label2 := a.Text
			if label2 == "" {
				label2 = "Android 安装包"
			}
			add("app", joined, label2, "直链 APK："+head, "homepage", "found")
		}
	}

	for i, icp := range ICPNumbers(html) {
		if i >= 3 {
			break
		}
		add("icp", icp, "ICP 备案号", "首页页脚的备案号，可用于反查主体", "text", "found")
	}

	mailDomains := map[string]bool{}
	hostKey := HostKey(host)
	root := hostKey
	if i := strings.Index(hostKey, "."); i >= 0 {
		root = hostKey[i+1:]
	}
	emailMatches := emailRe.FindAllStringSubmatch(html, -1)
	if len(emailMatches) > 40 {
		emailMatches = emailMatches[:40]
	}
	for _, dom := range emailMatches {
		if len(dom) < 2 {
			continue
		}
		d := strings.ToLower(dom[1])
		hk := HostKey(d)
		if hk == hostKey || (root != "" && strings.HasSuffix(hk, root)) {
			mailDomains[d] = true
		}
	}
	sortedMail := make([]string, 0, len(mailDomains))
	for d := range mailDomains {
		sortedMail = append(sortedMail, d)
	}
	sort.Strings(sortedMail)
	if len(sortedMail) > 3 {
		sortedMail = sortedMail[:3]
	}
	for _, d := range sortedMail {
		add("mail", d, "企业邮箱域", "首页正文出现邮箱 @"+d, "text", "found")
	}

	cloudMatches := cloudRe.FindAllStringSubmatch(html, -1)
	if len(cloudMatches) > 6 {
		cloudMatches = cloudMatches[:6]
	}
	for _, m := range cloudMatches {
		if len(m) < 3 {
			continue
		}
		add("cloud", m[1]+"."+m[2], "云存储",
			"首页引用了 "+m[2]+" 资源", "text", "found")
	}
	return leads
}

func JoinURL(base, ref string) string {
	if ref == "" {
		return base
	}
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

func containsAny(s string, list []string) bool {
	for _, x := range list {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
