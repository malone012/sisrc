package assetintel

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

var challengeMarks = []string{
	"just a moment", "attention required", "checking your browser",
	"cf-browser-verification", "cf_chl_opt", "enable javascript and cookies",
	"enable javascript to continue", "请开启 javascript", "请启用 javascript",
	"安全验证", "滑动验证", "access denied", "verifying you are human",
}

var mailPrefix = map[string]bool{
	"mail": true, "webmail": true, "owa": true, "exchange": true,
	"smtp": true, "imap": true, "mx": true,
}

var vpnPrefix = map[string]bool{
	"vpn": true, "sslvpn": true, "oa": true, "sso": true,
	"idc": true, "idp": true, "cas": true, "portal-auth": true,
}

var apiPrefix = map[string]bool{
	"api": true, "open": true, "openapi": true, "developer": true,
	"gateway": true, "gw": true, "openplatform": true,
}

var techWords = []string{
	"nginx", "apache", "iis", "tomcat", "weblogic", "jetty", "openresty",
	"cloudflare", "akamai", "spring", "php", "asp.net", "jsp", "node",
	"vue", "react", "shiro", "struts", "thinkphp", "wordpress", "dedecms",
}

var RoleLabels = map[string]string{
	"mail": "邮件服务", "vpn": "远程接入 / OA", "api": "接口入口",
}

func Title(html string) string {
	m := titleRe.FindStringSubmatch(html)
	if m == nil {
		return ""
	}
	return Clean(StripTags(m[1]), 80)
}

func IsChallenge(titleText, body string) bool {
	head := Norm(titleText)
	text := Norm(string([]rune(body)[:min(4000, len([]rune(body)))]))
	for _, m := range challengeMarks {
		if strings.Contains(head, m) || strings.Contains(text, m) {
			return true
		}
	}
	return false
}

func Match(nameKW []string, titleText, body string) (string, string, int) {
	if IsChallenge(titleText, body) {
		return "low", "页面是安全验证 / 反爬挑战页，正文关键词不代表站点归属", 0
	}
	t := Norm(titleText)
	b := Norm(body)
	hits := 0
	inTitle := ""
	for _, kw := range nameKW {
		k := Norm(kw)
		if k == "" {
			continue
		}
		n := strings.Count(b, k)
		hits += min(n, 5)
		if strings.Contains(t, k) && inTitle == "" {
			inTitle = kw
		}
	}
	switch {
	case inTitle != "":
		return "high", "标题命中「" + inTitle + "」", max(hits, 1)
	case hits >= 3:
		return "high", "正文命中关键词 " + strconv.Itoa(hits) + " 次", hits
	case hits >= 1:
		return "medium", "正文命中关键词 " + strconv.Itoa(hits) + " 次", hits
	}
	return "low", "页面未出现名称关键词", 0
}

func Related(text string, keywords []string) bool {
	t := Norm(text)
	if t == "" {
		return false
	}
	for _, kw := range keywords {
		k := Norm(kw)
		if utf8Len(k) >= 2 && (strings.Contains(t, k) || strings.Contains(k, t)) {
			return true
		}
	}
	return false
}

func HostRole(host string) string {
	first := strings.ToLower(strings.TrimSpace(host))
	if i := strings.Index(first, "."); i >= 0 {
		first = first[:i]
	}
	switch {
	case mailPrefix[first]:
		return "mail"
	case vpnPrefix[first]:
		return "vpn"
	case apiPrefix[first]:
		return "api"
	}
	return "web"
}

func Fingerprint(headers map[string]string, titleText string) string {
	parts := []string{}
	server := Clean(headers["server"], 40)
	if server != "" {
		parts = append(parts, server)
	}
	xp := Clean(headers["x-powered-by"], 30)
	if xp != "" && !containsStr(parts, xp) {
		parts = append(parts, xp)
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	blobParts := make([]string, 0, len(keys)+1)
	for _, k := range keys {
		blobParts = append(blobParts, k+":"+headers[k])
	}
	blobParts = append(blobParts, titleText)
	blob := Norm(strings.Join(blobParts, " "))
	lower := make([]string, 0, len(parts))
	for _, p := range parts {
		lower = append(lower, strings.ToLower(p))
	}
	for _, word := range techWords {
		if strings.Contains(blob, word) && !containsStr(lower, word) {
			parts = append(parts, word)
			break
		}
	}
	if len(parts) > 3 {
		parts = parts[:3]
	}
	return strings.Join(parts, " · ")
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
