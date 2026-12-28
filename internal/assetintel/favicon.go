package assetintel

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	linkRe     = regexp.MustCompile(`(?is)<link\b([^>]*?)\/?>`)
	linkRelRe  = regexp.MustCompile(`(?i)\brel\s*=\s*["']([^"']+)["']`)
	linkHrefRe = regexp.MustCompile(`(?i)\bhref\s*=\s*["']([^"']+)["']`)
)

// FaviconFromHTML 从首页 HTML 里抽取 favicon 绝对 URL。
// 优先带 icon 关键字的 link，其次回落默认 /favicon.ico。
func FaviconFromHTML(html, baseURL string) string {
	best := ""
	matches := linkRe.FindAllStringSubmatch(html, -1)
	if len(matches) > 200 {
		matches = matches[:200]
	}
	for _, m := range matches {
		rel := ""
		if rm := linkRelRe.FindStringSubmatch(m[1]); rm != nil {
			rel = strings.ToLower(rm[1])
		}
		if !strings.Contains(rel, "icon") {
			continue
		}
		href := ""
		if hm := linkHrefRe.FindStringSubmatch(m[1]); hm != nil {
			href = strings.TrimSpace(hm[1])
		}
		if href == "" || strings.HasPrefix(href, "data:") || strings.HasPrefix(href, "javascript:") {
			continue
		}
		abs := JoinURL(baseURL, href)
		if abs == "" {
			continue
		}
		best = abs
		if strings.Contains(rel, "shortcut") || strings.Contains(rel, "apple-touch-icon") {
			break
		}
	}
	if best != "" {
		return best
	}
	if u, err := url.Parse(baseURL); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + "/favicon.ico"
	}
	return ""
}

// Mmh3Hash32 实现 MurmurHash3 x86_32（seed=0），与 Python mmh3.hash 一致。
// favicon 的 mmh3 hash 是资产归并/同源识别的经典指纹（见 EHole / favirecon）。
func Mmh3Hash32(data []byte) uint32 {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	h := uint32(0)
	n := len(data)
	blocks := n / 4
	for i := 0; i < blocks; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 |
			uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[blocks*4:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
	}
	h ^= uint32(n)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

func faviconHashHex(data []byte) string {
	return itoaUint(uint64(Mmh3Hash32(data)))
}

func itoaUint(v uint64) string {
	if v == 0 {
		return "0"
	}
	buf := [20]byte{}
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
