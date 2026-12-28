package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/dukeimp/sisrc/internal/db"
)

var (
	assetFindDNSProviderRe    = regexp.MustCompile(`(^|\s)(dns|intel_dns_|intel_hackertarget|intel_rapiddns|intel_viewdns|intel_dnsdumpster)`)
	assetFindSearchProviderRe = regexp.MustCompile(`intel_(bing|baidu|360|ddg|sogou|pubwww)`)
)

// syncAssets imports every deduplicated result of an asset-discovery job into
// the main asset inventory, mapping provider-specific evidence to the matching
// asset category (root domain / subdomain / IP / service / endpoint / app).
// Unlike importItems it is not limited to 100 IDs and does not fail the whole
// batch on non-URL results such as open ports, endpoints or AI name leads.
func (m *assetFindManager) syncAssets(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	jobID := r.PathValue("id")
	if _, err := pg.AssetFindJob(r.Context(), jobID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "资产发现任务不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "读取资产发现任务失败："+err.Error())
		return
	}
	summary, err := syncAssetFindJobAssets(r.Context(), pg, jobID)
	if err != nil {
		writeAssetFindMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

type assetFindSyncSummary struct {
	OK       bool           `json:"ok"`
	Total    int            `json:"total"`
	Synced   int            `json:"synced"`
	Already  int            `json:"already"`
	Skipped  int            `json:"skipped"`
	ByType   map[string]int `json:"by_type"`
	Warnings []string       `json:"warnings,omitempty"`
}

func syncAssetFindJobAssets(ctx context.Context, pg *db.DB, jobID string) (assetFindSyncSummary, error) {
	summary := assetFindSyncSummary{
		OK: true, ByType: map[string]int{}, Warnings: []string{},
	}
	assets := pg.Assets()
	for offset := 0; ; offset += 500 {
		items, total, err := pg.ListAssetFindItems(ctx, jobID, db.AssetFindItemFilter{Limit: 500, Offset: offset})
		if err != nil {
			return summary, err
		}
		summary.Total = total
		for index := range items {
			item := &items[index]
			categories := assetFindDiscoveryCategories(*item)
			if item.AssetID != nil {
				// 已入库的结果仍补充来源分类，保证重复同步可幂等补齐标签。
				if len(categories) > 0 {
					_ = updateAssetFindDiscoveryMeta(ctx, pg, *item.AssetID, categories, item.Providers)
				}
				summary.Already++
				continue
			}
			assetID, category, err := syncAssetFindItemToAssets(assets, *item)
			if err != nil {
				summary.Skipped++
				if len(summary.Warnings) < 20 {
					summary.Warnings = append(summary.Warnings, fmt.Sprintf("%s：%s", item.Value, err.Error()))
				}
				continue
			}
			if err = pg.MarkAssetFindItemImported(ctx, jobID, item.ID, assetID); err != nil {
				return summary, err
			}
			if len(categories) > 0 {
				_ = updateAssetFindDiscoveryMeta(ctx, pg, assetID, categories, item.Providers)
			}
			summary.Synced++
			summary.ByType[category]++
		}
		if len(items) < 500 || offset+len(items) >= total {
			break
		}
	}
	return summary, nil
}

func syncAssetFindItemToAssets(assets *db.AssetStore, item db.AssetFindItem) (int64, string, error) {
	switch item.Kind {
	case "root_domain":
		id, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: item.Value})
		return id, "root_domain", err
	case "subdomain":
		addresses := assetFindStringSlice(item.DNS["addresses"])
		recordType, records := assetFindDNSRecords(addresses)
		id, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain: item.Value, RecordType: recordType, RecordValue: records,
		})
		return id, "subdomain", err
	case "ip":
		id, err := assets.UpsertIP(db.UpsertIPReq{
			IP: item.Value, BoundDomains: assetFindStringSlice(item.DNS["bound_domains"]),
		})
		return id, "ip", err
	case "web":
		return syncAssetFindWebToAssets(assets, item)
	default:
		return 0, "", fmt.Errorf("不支持的结果类型 %q", item.Kind)
	}
}

func assetFindPrimaryEvidence(item db.AssetFindItem) map[string]any {
	for _, ev := range item.Evidence {
		switch assetFindString(ev["type"]) {
		case "appstore", "active_port", "active_endpoint", "ai_lead":
			return ev
		}
	}
	for _, ev := range item.Evidence {
		if len(ev) > 0 {
			return ev
		}
	}
	return map[string]any{}
}

func assetFindHasProvider(item db.AssetFindItem, prefix string) bool {
	for _, p := range item.Providers {
		if p == prefix || strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func assetFindSchemeFromProto(proto string, port int) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	if port == 443 || port == 8443 || port == 9443 {
		return "https"
	}
	return "http"
}

func syncAssetFindWebToAssets(assets *db.AssetStore, item db.AssetFindItem) (int64, string, error) {
	primary := assetFindPrimaryEvidence(item)
	evType := assetFindString(primary["type"])

	// 应用宝 / AI 线索提供的应用、小程序、公众号名称 -> 应用资产。
	if evType == "appstore" || (assetFindHasProvider(item, "intel_appstore") && assetFindString(primary["pkg"]) != "") {
		pkg := assetFindString(primary["pkg"])
		name := assetFindString(primary["app"])
		if name == "" {
			name = pkg
		}
		if name == "" {
			return 0, "", fmt.Errorf("应用名称为空")
		}
		id, err := assets.UpsertApp(db.UpsertAppReq{
			Name: name, BundleID: pkg, Category: "移动应用",
			Description: assetFindString(primary["evidence"]), ICP: assetFindString(primary["icp"]),
		})
		return id, "app", err
	}
	if evType == "ai_lead" && assetFindHasProvider(item, "intel_") {
		name := assetFindString(primary["name"])
		if name == "" {
			if parts := strings.SplitN(item.Value, ":", 2); len(parts) == 2 {
				name = strings.TrimSpace(parts[1])
			}
		}
		if name == "" {
			return 0, "", fmt.Errorf("线索名称为空")
		}
		category := assetFindString(primary["category"])
		if category == "" {
			category = "移动应用"
		}
		id, err := assets.UpsertApp(db.UpsertAppReq{
			Name: name, Category: category, Description: "资产发现 AI 线索，待核实",
		})
		return id, "app", err
	}

	// 主动接口扫描结果 host:port/path -> 接口资产。
	if evType == "active_endpoint" || assetFindHasProvider(item, "active_endpoints") {
		raw := strings.TrimPrefix(strings.TrimPrefix(item.Value, "https://"), "http://")
		_, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			return 0, "", fmt.Errorf("接口地址无效：%w", err)
		}
		port, _ := strconv.Atoi(portStr)
		scheme := assetFindSchemeFromProto(assetFindString(primary["proto"]), port)
		method := assetFindString(primary["method"])
		if method == "" {
			method = http.MethodGet
		}
		u, err := url.Parse("http://" + raw)
		if err != nil {
			return 0, "", fmt.Errorf("接口地址无效：%w", err)
		}
		u.Scheme = scheme
		id, err := assets.UpsertEndpoint(db.UpsertEndpointReq{URL: u.String(), Method: method})
		return id, "endpoint", err
	}

	// 主动端口扫描结果 host:port -> HTTP 服务或其他 TCP 服务。
	if evType == "active_port" || assetFindHasProvider(item, "active_ports") {
		host, portStr, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(item.Value, "https://"), "http://"))
		if err != nil {
			return 0, "", fmt.Errorf("端口地址无效：%w", err)
		}
		port, _ := strconv.Atoi(portStr)
		status := int(assetFindNumber(primary["status"]))
		proto := assetFindString(primary["proto"])
		if status > 0 || strings.EqualFold(proto, "http") || strings.EqualFold(proto, "https") {
			scheme := assetFindSchemeFromProto(proto, port)
			var statusPtr *int
			if status > 0 {
				statusPtr = &status
			}
			id, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: scheme + "://" + host + ":" + portStr, StatusCode: statusPtr,
			})
			return id, "service", err
		}
		service := assetFindString(primary["service"])
		if service == "" {
			service = "tcp"
		}
		domain, ip := host, ""
		if net.ParseIP(host) != nil {
			domain, ip = "", host
		}
		id, err := assets.UpsertOtherService(db.UpsertOtherServiceReq{
			Domain: domain, IP: ip, Port: port, ServiceName: service,
		})
		return id, "service", err
	}

	// 标准 HTTP(S) URL -> HTTP 服务资产。
	u, err := url.Parse(item.Value)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
		statusCode := int(assetFindNumber(item.HTTP["status_code"]))
		contentLength := int64(assetFindNumber(item.HTTP["content_length"]))
		var statusPtr *int
		if statusCode > 0 {
			statusPtr = &statusCode
		}
		var lengthPtr *int64
		if contentLength >= 0 {
			lengthPtr = &contentLength
		}
		ip := ""
		if addresses := assetFindStringSlice(item.DNS["addresses"]); len(addresses) > 0 {
			ip = addresses[0]
		}
		id, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: item.Value, StatusCode: statusPtr, ContentLength: lengthPtr,
			PageTitle: assetFindString(item.HTTP["title"]), IP: ip,
		})
		return id, "service", err
	}
	return 0, "", fmt.Errorf("无法识别的结果格式")
}

// assetFindDiscoveryCategories mirrors the asset-discovery page's evidence-based
// category switcher so synced assets can be browsed by the same categories.
func assetFindDiscoveryCategories(item db.AssetFindItem) []string {
	provs := strings.Join(item.Providers, " ")
	raw, _ := json.Marshal(item.Evidence)
	ev := strings.ToLower(string(raw))
	out := make([]string, 0, 5)
	if assetFindDNSProviderRe.MatchString(provs) || strings.Contains(ev, `"type":"dns"`) {
		out = append(out, "dns")
	}
	if strings.Contains(provs, "intel_ct_") || strings.Contains(provs, "intel_certspotter") ||
		strings.Contains(provs, "intel_crtsh") || strings.Contains(ev, `"type":"ct"`) ||
		strings.Contains(ev, `"type":"cert`) {
		out = append(out, "cert")
	}
	if strings.Contains(provs, "intel_appstore") || strings.Contains(ev, `"type":"appstore"`) ||
		strings.Contains(ev, `"kind":"app"`) || strings.Contains(ev, "移动端") {
		out = append(out, "mobile")
	}
	if strings.Contains(provs, "intel_miniprogram") || strings.Contains(ev, "小程序") ||
		strings.Contains(ev, "miniprogram") {
		out = append(out, "mini")
	}
	if strings.Contains(provs, "intel_search_") || assetFindSearchProviderRe.MatchString(provs) {
		out = append(out, "search")
	}
	return out
}

// updateAssetFindDiscoveryMeta merges discovery categories/providers into the
// asset's extra JSONB without overwriting unrelated metadata.
func updateAssetFindDiscoveryMeta(ctx context.Context, pg *db.DB, assetID int64, categories, providers []string) error {
	catJSON, err := json.Marshal(categories)
	if err != nil {
		return err
	}
	provJSON, err := json.Marshal(providers)
	if err != nil {
		return err
	}
	_, err = pg.ExecContext(ctx, `
UPDATE assets SET extra = COALESCE(extra, '{}'::jsonb) ||
  jsonb_build_object(
    'discovery_categories', (
      SELECT COALESCE(jsonb_agg(DISTINCT v), '[]'::jsonb) FROM (
        SELECT jsonb_array_elements_text(COALESCE(extra->'discovery_categories', '[]'::jsonb)) AS v
        UNION SELECT jsonb_array_elements_text($2::jsonb) AS v
      ) t
    ),
    'discovery_providers', (
      SELECT COALESCE(jsonb_agg(DISTINCT v), '[]'::jsonb) FROM (
        SELECT jsonb_array_elements_text(COALESCE(extra->'discovery_providers', '[]'::jsonb)) AS v
        UNION SELECT jsonb_array_elements_text($3::jsonb) AS v
      ) t
    )
  )
WHERE id = $1`, assetID, string(catJSON), string(provJSON))
	return err
}
