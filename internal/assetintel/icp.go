package assetintel

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var icpSubRe = regexp.MustCompile(`(?i)-\s*\d+\s*[A-Z]?\s*$`)

var (
	icpEntityRe     = regexp.MustCompile(`(?s)备案主体\s*</td>\s*<td[^>]*>(.*?)</td>`)
	icpNatureRe     = regexp.MustCompile(`(?s)备案类型\s*</td>\s*<td[^>]*>(.*?)</td>`)
	rowRe           = regexp.MustCompile(`(?s)<tr[^>]*>(.*?)</tr>`)
	cellRe          = regexp.MustCompile(`(?s)<td[^>]*>(.*?)</td>`)
	companyEntityRe = regexp.MustCompile(`(?s)<h1>\s*(.*?)\s*域名备案查询`)
)

type ICPInfo struct {
	ICP     string      `json:"icp"`
	Entity  string      `json:"entity"`
	Nature  string      `json:"nature"`
	Domains []ICPDomain `json:"domains"`
}

type ICPDomain struct {
	Domain string `json:"domain"`
	Sub    string `json:"sub"`
	ICP    string `json:"icp,omitempty"`
}

type CompanyInfo struct {
	Entity  string         `json:"entity"`
	Domains []CompanyEntry `json:"domains"`
}

type CompanyEntry struct {
	Domain string `json:"domain"`
	ICP    string `json:"icp"`
}

func ICPBase(no string) string {
	s := strings.ToUpper(strings.Join(strings.Fields(no), ""))
	s = strings.ReplaceAll(s, "－", "-")
	s = strings.ReplaceAll(s, "–", "-")
	out := icpSubRe.ReplaceAllString(s, "")
	if out == "" {
		return s
	}
	return out
}

func ParseICPPage(html, icp string) ICPInfo {
	out := ICPInfo{ICP: icp, Domains: []ICPDomain{}}
	if html == "" {
		return out
	}
	if m := icpEntityRe.FindStringSubmatch(html); m != nil {
		out.Entity = strings.Trim(StripTags(m[1]), " ·-|")
	}
	if m := icpNatureRe.FindStringSubmatch(html); m != nil {
		out.Nature = strings.Trim(StripTags(m[1]), " ·-|")
	}
	idx := strings.Index(html, "子备案号")
	if idx < 0 {
		return out
	}
	seg := html[idx:]
	if end := strings.Index(seg, "</table>"); end > 0 {
		seg = seg[:end]
	}
	sub := ""
	seen := map[string]bool{}
	for _, tr := range rowRe.FindAllStringSubmatch(seg, -1) {
		for _, cell := range cellRe.FindAllStringSubmatch(tr[1], -1) {
			txt := strings.TrimSpace(StripTags(cell[1]))
			if txt == "" {
				continue
			}
			low := strings.ToLower(txt)
			if domainRe.MatchString(low) {
				if !seen[low] {
					seen[low] = true
					out.Domains = append(out.Domains, ICPDomain{Domain: low, Sub: sub})
				}
				continue
			}
			if strings.Contains(low, "icp") || strings.Contains(low, "b2-") {
				sub = txt
			}
		}
	}
	return out
}

func ParseCompanyPage(html string) CompanyInfo {
	out := CompanyInfo{Domains: []CompanyEntry{}}
	if html == "" {
		return out
	}
	if m := companyEntityRe.FindStringSubmatch(html); m != nil {
		out.Entity = strings.TrimSpace(StripTags(m[1]))
	}
	idx := strings.Index(html, "备案域名")
	if idx < 0 {
		return out
	}
	seg := html[idx:]
	if end := strings.Index(seg, "</table>"); end > 0 {
		seg = seg[:end]
	}
	icp := ""
	seen := map[string]bool{}
	for _, tr := range rowRe.FindAllStringSubmatch(seg, -1) {
		for _, cell := range cellRe.FindAllStringSubmatch(tr[1], -1) {
			txt := strings.TrimSpace(StripTags(cell[1]))
			if txt == "" {
				continue
			}
			low := strings.ToLower(txt)
			if domainRe.MatchString(low) {
				if !seen[low] {
					seen[low] = true
					out.Domains = append(out.Domains, CompanyEntry{Domain: low, ICP: icp})
				}
				continue
			}
			if strings.Contains(low, "icp") || strings.Contains(low, "b2-") {
				icp = txt
			}
		}
	}
	return out
}

var icpCache = struct {
	mu  sync.Mutex
	hit map[string]icpCacheEntry
}{hit: map[string]icpCacheEntry{}}

type icpCacheEntry struct {
	at   time.Time
	html string
}

func icpPage(ctx context.Context, rawURL string) (string, string) {
	icpCache.mu.Lock()
	hit, ok := icpCache.hit[rawURL]
	icpCache.mu.Unlock()
	if ok && time.Since(hit.at).Seconds() < ICPCacheTTL {
		return hit.html, ""
	}
	html, errText := "", ""
	for attempt := 0; attempt < 3; attempt++ {
		body, code, err := FetchExternal(ctx, rawURL, UA, 12*time.Second)
		if err == nil {
			if code == 200 {
				html = body
				break
			}
			errText = "HTTP " + strconv.Itoa(code)
			if code == 404 {
				break
			}
		} else {
			errText = NetReason(err)
		}
		if attempt < 2 {
			wait := 800 * time.Millisecond
			if attempt == 1 {
				wait = 2500 * time.Millisecond
			}
			select {
			case <-ctx.Done():
				return "", errText
			case <-time.After(wait):
			}
		}
	}
	if html != "" {
		icpCache.mu.Lock()
		if len(icpCache.hit) > 64 {
			icpCache.hit = map[string]icpCacheEntry{}
		}
		icpCache.hit[rawURL] = icpCacheEntry{at: time.Now(), html: html}
		icpCache.mu.Unlock()
	}
	return html, errText
}

func ICPLookup(ctx context.Context, no string) (ICPInfo, string) {
	base := ICPBase(no)
	if base == "" {
		return ICPInfo{}, "备案号为空，跳过反查"
	}
	html, errText := icpPage(ctx, ICPLookupURL(base))
	if html == "" {
		if errText == "" {
			errText = "页面为空"
		}
		return ICPInfo{}, "备案号 " + base + " 反查失败（" + errText + "）"
	}
	info := ParseICPPage(html, base)
	if len(info.Domains) == 0 && info.Entity == "" {
		return ICPInfo{}, "备案号 " + base + " 在备案平台没有查到记录（号码是否写错？）"
	}
	if len(info.Domains) > ICPMaxDomains {
		info.Domains = info.Domains[:ICPMaxDomains]
	}
	return info, ""
}

func ICPLookupURL(base string) string {
	return "https://icplishi.com/" + urlQuote(base) + "/"
}

func ICPNumbersText(raw string) []string {
	out := []string{}
	for _, no := range ICPNumbers(raw) {
		base := ICPBase(no)
		if base != "" && !containsString(out, base) {
			out = append(out, base)
		}
	}
	return out
}

func urlQuote(s string) string {
	const safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-~"
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%")
		const hexdigits = "0123456789ABCDEF"
		b.WriteByte(hexdigits[c>>4])
		b.WriteByte(hexdigits[c&0xF])
	}
	return b.String()
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
