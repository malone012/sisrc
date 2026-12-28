package assetintel

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"
)

const storeUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

var storeSkip = []string{"控件", "插件", "驱动", "卸载", "仅用做移除"}

var pkgBrandSkip = map[string]bool{
	"android": true, "google": true, "tencent": true, "alibaba": true,
	"baidu": true, "microsoft": true, "apple": true, "huawei": true,
	"xiaomi": true, "oppo": true, "vivo": true, "mobile": true, "app": true,
	"com": true, "cn": true, "www": true, "test": true, "demo": true,
}

var nextDataRe = regexp.MustCompile(`(?s)<script id="__NEXT_DATA__"[^>]*>(.*?)</script>`)

var pkgBrandRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

type StoreEntry struct {
	Raw map[string]any
}

func ParseStoreHTML(html string) []map[string]any {
	m := nextDataRe.FindStringSubmatch(html)
	if m == nil {
		return []map[string]any{}
	}
	var data any
	if err := json.Unmarshal([]byte(m[1]), &data); err != nil {
		return []map[string]any{}
	}
	found := []map[string]any{}
	collectStoreItems(data, &found)
	out := []map[string]any{}
	seen := map[string]bool{}
	for _, it := range found {
		pkg := Clean(storeStr(it, "pkg_name"), 120)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, it)
	}
	return out
}

func collectStoreItems(obj any, out *[]map[string]any) {
	switch t := obj.(type) {
	case map[string]any:
		if _, ok := t["pkg_name"].(string); ok {
			if _, ok := t["name"].(string); ok {
				*out = append(*out, t)
				return
			}
		}
		for _, v := range t {
			collectStoreItems(v, out)
		}
	case []any:
		for _, v := range t {
			collectStoreItems(v, out)
		}
	}
}

func PkgDomains(pkg string) []string {
	parts := []string{}
	for _, p := range strings.Split(strings.TrimSpace(pkg), ".") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) < 2 {
		return []string{}
	}
	brand := strings.ToLower(parts[1])
	if utf8Len(brand) < 4 || pkgBrandSkip[brand] || !pkgBrandRe.MatchString(brand) {
		return []string{}
	}
	return []string{brand + ".com", brand + ".cn"}
}

func StoreItem(it map[string]any, keywords []string) (Item, bool) {
	name := Clean(storeStr(it, "name"), 60)
	dev := Clean(storeStr(it, "developer"), 60)
	if dev == "" {
		dev = Clean(storeStr(it, "operator"), 60)
	}
	pkg := Clean(storeStr(it, "pkg_name"), 120)
	if name == "" || pkg == "" {
		return Item{}, false
	}
	for _, k := range storeSkip {
		if strings.Contains(name, k) {
			return Item{}, false
		}
	}
	devHit := Related(dev, keywords)
	if !Related(name, keywords) && !devHit {
		return Item{}, false
	}
	ver := Clean(storeStr(it, "version_name"), 24)
	ev := "应用宝在架：开发者 " + firstNonEmpty(dev, "未标注")
	if ver != "" {
		ev += "，版本 " + ver
	}
	if Clean(storeStr(it, "ios_url"), 200) != "" {
		ev += "；另有 App Store 版本"
	}
	apkURL := Clean(storeStr(it, "download_url"), 500)
	if apkURL == "" {
		// sj.qq.com blanks download_url for third-party apps, but exposes md_5 /
		// apk_size / version_name. The official dd.myapp.com CDN serves the APK
		// at /sjy.00010/sjy.00004/16891/apk/<MD5>.apk?fsname=<pkg>_<ver>.apk.
		if md5 := strings.ToUpper(Clean(storeStr(it, "md_5"), 64)); md5 != "" {
			apkURL = "https://dd.myapp.com/sjy.00010/sjy.00004/16891/apk/" + md5 + ".apk"
			if ver := Clean(storeStr(it, "version_name"), 24); ver != "" {
				apkURL += "?fsname=" + pkg + "_" + ver + ".apk"
			}
		}
	}
	if apkURL != "" {
		ev += "；APK 路径：" + apkURL
	}
	confidence := "medium"
	if devHit {
		confidence = "high"
	}
	return MakeItem(map[string]any{
		"kind": "app", "name": name, "identifier": pkg, "host": "",
		"url": "https://sj.qq.com/appdetail/" + pkg, "apk_url": apkURL,
		"status": "found", "http_status": 0,
		"title": "", "server": "", "fingerprint": "",
		"confidence": confidence, "evidence": ev, "source": "store", "ips": "",
	}), true
}

func StoreSearch(ctx context.Context, name string, keywords []string) ([]Item, string) {
	rawURL := FetchExternalURL("https://sj.qq.com/search", map[string]string{"q": name})
	body, code, err := FetchStoreExternal(ctx, rawURL, storeUA, 15*time.Second)
	if err != nil {
		return nil, "应用宝检索失败（" + NetReason(err) + "）"
	}
	if code != 200 {
		return nil, "应用宝检索返回 HTTP " + Itoa(code)
	}
	rows := ParseStoreHTML(body)
	if len(rows) == 0 {
		return nil, "应用宝页面里没解析到应用条目（页面结构可能变了）"
	}
	out := []Item{}
	for _, it := range rows {
		one, ok := StoreItem(it, keywords)
		if ok {
			out = append(out, one)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri := 0
		if !Related(out[i].Name, []string{name}) {
			ri = 1
		}
		rj := 0
		if !Related(out[j].Name, []string{name}) {
			rj = 1
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > StoreSearchLimit {
		out = out[:StoreSearchLimit]
	}
	return out, ""
}

type StoreDetailInfo struct {
	ICP       string
	Entity    string
	Developer string
}

func ParseStoreDetail(html, pkg string) StoreDetailInfo {
	m := nextDataRe.FindStringSubmatch(html)
	if m == nil {
		return StoreDetailInfo{}
	}
	var data any
	if err := json.Unmarshal([]byte(m[1]), &data); err != nil {
		return StoreDetailInfo{}
	}
	found := []map[string]any{}
	collectICPObjects(data, &found)
	rows := []map[string]any{}
	for _, f := range found {
		if Clean(storeStr(f, "pkg_name"), 120) != "" {
			rows = append(rows, f)
		}
	}
	hit := []map[string]any{}
	for _, f := range rows {
		if pkg != "" && Clean(storeStr(f, "pkg_name"), 120) == pkg {
			hit = append(hit, f)
		}
	}
	if len(hit) == 0 {
		for _, f := range rows {
			if Clean(storeStr(f, "pkg_name"), 120) != "com.tencent.android.qqdownloader" {
				hit = append(hit, f)
			}
		}
	}
	if len(hit) == 0 {
		return StoreDetailInfo{}
	}
	one := hit[0]
	dev := Clean(storeStr(one, "developer"), 80)
	if dev == "" {
		dev = Clean(storeStr(one, "operator"), 80)
	}
	return StoreDetailInfo{
		ICP:       Clean(storeStr(one, "icp_number"), 40),
		Entity:    Clean(storeStr(one, "icp_entity"), 80),
		Developer: dev,
	}
}

func collectICPObjects(obj any, out *[]map[string]any) {
	switch t := obj.(type) {
	case map[string]any:
		if v, ok := t["icp_number"]; ok {
			if s, ok := v.(string); ok && s != "" {
				*out = append(*out, t)
			}
		}
		for _, v := range t {
			collectICPObjects(v, out)
		}
	case []any:
		for _, v := range t {
			collectICPObjects(v, out)
		}
	}
}

func StoreDetail(ctx context.Context, pkg string) (StoreDetailInfo, string) {
	if pkg == "" {
		return StoreDetailInfo{}, ""
	}
	body, code, err := FetchStoreExternal(ctx, StoreDetailURL(pkg), storeUA, 15*time.Second)
	if err != nil {
		return StoreDetailInfo{}, "应用 " + pkg + " 详情页打不开（" + NetReason(err) + "）"
	}
	if code != 200 {
		return StoreDetailInfo{}, "应用 " + pkg + " 详情页返回 HTTP " + Itoa(code)
	}
	return ParseStoreDetail(body, pkg), ""
}

func StoreDetailURL(pkg string) string {
	return "https://sj.qq.com/appdetail/" + urlQuote(pkg)
}

func storeStr(it map[string]any, key string) string {
	if v, ok := it[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
