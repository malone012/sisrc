package assetintel

import (
	"net"
	"regexp"
	"strings"
	"unicode"
)

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)

var tagRe = regexp.MustCompile(`<[^>]+>`)

func Clean(value string, limit int) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if utf8Len(s) > limit {
		return string([]rune(s)[:limit]) + "…"
	}
	return s
}

func utf8Len(s string) int {
	return len([]rune(s))
}

func Norm(text string) string {
	return strings.ToLower(strings.TrimSpace(text))
}

func StripTags(text string) string {
	return strings.Join(strings.Fields(tagRe.ReplaceAllString(text, " ")), " ")
}

func HostKey(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func HostOK(host string) bool {
	h := HostKey(host)
	if h == "" || strings.ContainsAny(h, "/ @") {
		return false
	}
	if net.ParseIP(h) != nil {
		return false
	}
	if n := utf8Len(h); n < 4 || n > 253 {
		return false
	}
	if !domainRe.MatchString(h) {
		return false
	}
	return !strings.HasSuffix(h, ".local") &&
		!strings.HasSuffix(h, ".internal") &&
		!strings.HasSuffix(h, ".lan")
}

func RegistrableRoot(host string) string {
	h := HostKey(host)
	if strings.HasPrefix(h, "www.") {
		h = h[4:]
	}
	if h == "" || !HostOK(h) {
		return ""
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return ""
	}
	if len(parts) >= 3 {
		switch strings.Join(parts[len(parts)-2:], ".") {
		case "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn":
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func Dedupe(values []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// SubjectRoots 从已知域名集合提取「主体域名」基准（注册根域）。
// 例如已知 pika.hscsec.cn / a.excp.com，主体根为 hscsec.cn、excp.com。
func SubjectRoots(domains []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, d := range domains {
		r := RegistrableRoot(d)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

// SameSubject 判定新发现主机是否仍属于给定的主体根域集合。
// 注册根域相同（或 host 本身就是某个主体根域的子域）即视为同主体。
// 主体根域集合为空时无法判定，返回 (true, false) 表示「无基准、不拦截」。
func SameSubject(host string, subjectRoots []string) (same bool, judged bool) {
	if len(subjectRoots) == 0 {
		return true, false
	}
	r := RegistrableRoot(host)
	if r == "" {
		return false, true
	}
	for _, s := range subjectRoots {
		if r == s {
			return true, true
		}
	}
	return false, true
}
