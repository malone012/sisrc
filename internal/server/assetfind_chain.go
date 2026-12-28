package server

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dukeimp/sisrc/internal/assetcheck"
	"github.com/dukeimp/sisrc/internal/assetintel"
	"github.com/dukeimp/sisrc/internal/db"
)

// activeCheckResult carries the typed outputs of a chained active run.
type activeCheckResult struct {
	Subdomains []assetcheck.SubdomainRow
	Ports      []assetcheck.PortRow
	Endpoints  []assetcheck.EndpointRow
}

// runChainedActiveCheck runs the three-stage active detector on the domains
// discovered passively, and waits for it to finish (bounded by a deadline).
// The active engine writes its own asset_check_* rows; this function only
// returns the in-memory result for merging into the passive job's view.
func (m *assetFindManager) runChainedActiveCheck(ctx context.Context, jobID string, hosts []string) (*activeCheckResult, string) {
	clean := []string{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			clean = append(clean, h)
		}
	}
	if len(clean) == 0 {
		return nil, "主动检测跳过：没有可探测的域名"
	}
	// Cap the target set so a full discovery stays bounded.
	if len(clean) > assetFindMaxWebHosts {
		clean = clean[:assetFindMaxWebHosts]
	}

	pg := m.server.m.pg
	store := &assetCheckStore{pg: pg, jid: jobID}
	check, err := assetcheck.Start(ctx, func(jid string) assetcheck.Store {
		store.jid = jid
		return store
	}, assetcheck.StartOptions{
		SID:     0,
		Targets: clean,
		Checks:  []string{"subdomain", "ports", "service", "fingerprint", "endpoints"},
	})
	if err != nil {
		return nil, "主动检测启动失败：" + err.Error()
	}

	// Poll until the engine finishes or the caller/timeout ends the wait.
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, finished, subs, ports, endpoints := check.Snapshot()
		if finished || status == "done" || status == "error" {
			return &activeCheckResult{Subdomains: subs, Ports: ports, Endpoints: endpoints}, ""
		}
		select {
		case <-waitCtx.Done():
			return &activeCheckResult{Subdomains: subs, Ports: ports, Endpoints: endpoints},
				"主动检测超时，部分结果可能未合并"
		case <-ticker.C:
		}
	}
}

// mergeActiveResults writes the active detector's outputs into the same
// assetfind job, tagged with provider names so the page can tell passive and
// active results apart while sharing one filter/import pipeline.
func (m *assetFindManager) mergeActiveResults(ctx context.Context, jobID string,
	acc *assetFindAccumulator, res *activeCheckResult) (int, error) {
	if res == nil {
		return 0, nil
	}
	pg := m.server.m.pg
	save := func(item *db.AssetFindItem) error { return pg.UpsertAssetFindItem(ctx, item) }
	merged := 0

	// Active subdomains -> subdomain items tagged "active_subdomain".
	for _, s := range res.Subdomains {
		host := strings.ToLower(strings.TrimSpace(s.Host))
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		item := acc.ensure(jobID, "subdomain", host)
		assetFindAddProvider(item, "active_subdomain")
		assetFindAddEvidence(item, map[string]any{
			"type": "active_subdomain", "ips": s.IPs, "source": s.Source,
			"observed_at": time.Now().UTC(),
		})
		if err := save(item); err != nil {
			return merged, err
		}
		merged++
	}

	// Open ports -> web items tagged "active_ports", carrying port evidence.
	for _, p := range res.Ports {
		host := strings.ToLower(strings.TrimSpace(p.Host))
		if host == "" {
			continue
		}
		port := p.PortNum
		if port <= 0 {
			port, _ = strconv.Atoi(strings.TrimSpace(p.Port))
		}
		if port <= 0 {
			continue
		}
		value := net.JoinHostPort(host, strconv.Itoa(port))
		item := acc.ensure(jobID, "web", value)
		assetFindAddProvider(item, "active_ports")
		assetFindAddEvidence(item, map[string]any{
			"type": "active_port", "port": port, "proto": p.Proto,
			"service": p.Service, "fingerprint": p.Fingerprint,
			"banner": truncateActive(p.Banner, 200), "status": p.Status,
			"observed_at": time.Now().UTC(),
		})
		item.HTTP = map[string]any{
			"status": p.Status, "service": p.Service,
			"fingerprint": p.Fingerprint, "port": port,
		}
		if err := save(item); err != nil {
			return merged, err
		}
		merged++
	}

	// Discovered endpoints -> web items tagged "active_endpoints".
	for _, ep := range res.Endpoints {
		host := strings.ToLower(strings.TrimSpace(ep.Host))
		if host == "" {
			continue
		}
		path := ep.Path
		if path == "" {
			path = "/"
		}
		value := fmt.Sprintf("%s:%d%s", host, ep.Port, path)
		item := acc.ensure(jobID, "web", value)
		assetFindAddProvider(item, "active_endpoints")
		assetFindAddEvidence(item, map[string]any{
			"type": "active_endpoint", "port": ep.Port, "proto": ep.Proto,
			"method": ep.Method, "source": ep.Source, "status": ep.Status,
			"note": truncateActive(ep.Note, 200), "observed_at": time.Now().UTC(),
		})
		item.HTTP = map[string]any{"status": ep.Status, "method": ep.Method, "path": path}
		if err := save(item); err != nil {
			return merged, err
		}
		merged++
	}

	return merged, nil
}

func truncateActive(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// intelDefaultOptions returns the OSINT source set the UI defaults to:
// certificate logs, DNS, search engines and open sources on;测绘 / GitHub /
// code hosting off (they need API keys).
func intelDefaultOptions() assetintel.PassiveOptions {
	o := assetintel.DefaultPassiveOptions()
	o.EnableCT = true
	o.EnableDNS = true
	o.EnableSearch = true
	o.EnableSearchMulti = true
	o.EnableOpen = true
	o.EnableCyber = false
	o.EnableGithub = false
	o.EnableCodeSearch = false
	return o
}

// runQuick implements intel-first discovery: accepts domains or organisation
// names, collects OSINT hits, persists them as assetfind items, then chains the
// active detector on the discovered web hosts and merges everything together.
func (m *assetFindManager) runQuick(ctx context.Context, job db.AssetFindJob,
	acc *assetFindAccumulator, warnings []string,
	progress func(status, phase string, done int, finished bool) error,
	fail func(runErr error)) {

	pg := m.server.m.pg
	save := func(item *db.AssetFindItem) error { return pg.UpsertAssetFindItem(ctx, item) }
	addWarn := func(msg string) {
		if msg != "" {
			warnings = assetFindAppendWarning(warnings, msg)
		}
	}
	done := 0

	// progress closure needs to capture the updated warnings slice
	prog := func(status, phase string, done int, finished bool) error {
		return pg.UpdateAssetFindProgress(ctx, job.ID, status, phase, done, warnings, "", finished)
	}
	_ = progress // keep signature; use prog so warnings stay in sync

	if err := prog("running", "intel", 0, false); err != nil {
		fail(err)
		return
	}

	// Separate domain inputs from free-form names.
	roots := []string{}
	names := []string{}
	for _, raw := range job.Targets {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if assetintel.HostOK(v) {
			roots = append(roots, strings.ToLower(v))
		} else {
			names = append(names, v)
		}
	}
	// If the user typed only domains but gave a meaningful task name (e.g.
	// "光大银行" + cebbank.com), use the name for app-store / LLM name leads
	// too, so 移动端 / 小程序 categories are not silently empty.
	if len(names) == 0 {
		n := strings.TrimSpace(job.Name)
		if n != "" && !strings.HasPrefix(n, "资产发现 · ") {
			names = append(names, n)
		}
	}

	// Record what the user typed as root_domain evidence.
	for _, raw := range job.Targets {
		item := acc.ensure(job.ID, "root_domain", raw)
		assetFindAddEvidence(item, map[string]any{"type": "input", "value": raw, "observed_at": time.Now().UTC()})
		if err := save(item); err != nil {
			fail(err)
			return
		}
	}

	// Names -> AI leads -> candidate domains (graceful if no model configured).
	if len(names) > 0 {
		providers := m.server.assetIntelProviders()
		if len(providers) > 0 {
			for _, name := range names {
				leads, warn := assetintel.LLMLeadsFan(ctx, providers, name, nil, roots)
				addWarn(warn)
				if leads.OK {
					for _, d := range leads.Domains {
						if h := assetintel.HostKey(d); h != "" && assetintel.HostOK(h) {
							roots = append(roots, h)
						}
					}
					// Persist AI name leads so the 移动端 / 小程序 / 公众号
					// category tabs have real content to show.
					leadGroups := [][3]string{
						{"intel_appstore", "移动端", "AI 线索提示的移动应用名称，待核实"},
						{"intel_miniprogram", "小程序", "AI 线索提示的小程序名称，待核实"},
						{"intel_account", "公众号", "AI 线索提示的公众号名称，待核实"},
					}
					keys := []string{"apps", "miniprograms", "accounts"}
					for gi, key := range keys {
						for _, nm := range leads.Get(key) {
							nm = strings.TrimSpace(nm)
							if nm == "" {
								continue
							}
							item := acc.ensure(job.ID, "web", leadGroups[gi][1]+": "+nm)
							assetFindAddProvider(item, leadGroups[gi][0])
							assetFindAddEvidence(item, map[string]any{
								"type": "ai_lead", "category": leadGroups[gi][1], "name": nm,
								"evidence": leadGroups[gi][2], "observed_at": time.Now().UTC(),
							})
							if err := save(item); err != nil {
								fail(err)
								return
							}
						}
					}
				}
			}
		} else {
			addWarn("未配置模型，名称线索跳过；请直接输入域名")
		}
	}
	// App store (应用宝) discovery: for each organisation name, search the
	// store, record matching apps, derive candidate domains from package names
	// and pull ICP filing from the detail page as extra evidence.
	if len(names) > 0 {
		if err := prog("running", "appstore", done, false); err != nil {
			fail(err)
			return
		}
		appCount := 0
		for _, name := range names {
			apps, storeWarn := assetintel.StoreSearch(ctx, name, []string{name})
			addWarn(storeWarn)
			detailN := len(apps)
			if detailN > assetintel.StoreDetailLimit {
				detailN = assetintel.StoreDetailLimit
			}
			for i, app := range apps {
				// Persist the app itself as an assetfind item (web kind, tagged
				// intel_appstore) so it shows up in the combined result table.
				item := acc.ensure(job.ID, "web", app.URL)
				assetFindAddProvider(item, "intel_appstore")
				evidence := map[string]any{
					"type": "appstore", "app": app.Name, "pkg": app.Identifier,
					"developer": storeDeveloper(app.Evidence), "confidence": app.Confidence,
					"apk_url": app.APKURL, "detail_url": app.URL,
					"evidence": app.Evidence, "observed_at": time.Now().UTC(),
				}
				// Detail page: ICP filing + entity (bounded to avoid long runs).
				if i < detailN {
					if det, dw := assetintel.StoreDetail(ctx, app.Identifier); dw == "" {
						if det.ICP != "" {
							evidence["icp"] = det.ICP
							evidence["entity"] = det.Entity
							entityNote := ""
							if det.Entity != "" {
								entityNote = "（备案主体 " + det.Entity + "）"
							}
							evidence["evidence"] = strings.TrimSpace(app.Evidence + "；备案号 " + det.ICP + entityNote)
						}
					} else {
						addWarn("应用「" + app.Name + "」详情获取失败：" + dw)
					}
				}
				assetFindAddEvidence(item, evidence)
				if err := save(item); err != nil {
					fail(err)
					return
				}
				appCount++
				// Package name -> candidate domains (e.g. com.foo.bar -> foo.com).
				for _, d := range assetintel.PkgDomains(app.Identifier) {
					if h := assetintel.HostKey(d); h != "" && assetintel.HostOK(h) {
						roots = append(roots, h)
					}
				}
			}
		}
		if appCount > 0 {
			addWarn(fmt.Sprintf("应用宝检索到 %d 个应用", appCount))
		}
	}

	roots = uniqueStrings(roots)
	if len(roots) == 0 {
		addWarn("没有可采集的域名；请输入根域名或在模型设置中配置 LLM")
		_ = prog("completed", "completed", job.Total, true)
		return
	}

	// OSINT collection with the UI's default source set.
	opts := intelDefaultOptions()
	hits := assetintel.CollectPassive(ctx, roots, opts, addWarn)
	hosts := map[string]bool{}
	for _, h := range hits {
		host := assetintel.HostKey(h.Host)
		if host == "" {
			continue
		}
		kind := "subdomain"
		if containsAssetFindString(job.Targets, host) {
			kind = "root_domain"
		}
		item := acc.ensure(job.ID, kind, host)
		assetFindAddProvider(item, "intel_"+h.Source)
		assetFindAddEvidence(item, map[string]any{
			"type": "intel", "source": h.Source, "evidence": h.Evidence,
			"observed_at": time.Now().UTC(),
		})
		if err := save(item); err != nil {
			fail(err)
			return
		}
		if assetintel.HostOK(host) {
			hosts[host] = true
		}
	}
	if err := prog("running", "intel_done", done, false); err != nil {
		fail(err)
		return
	}

	// Chain the active detector on discovered hosts.
	if len(hosts) == 0 {
		addWarn("情报源未发现可探测的域名，跳过主动检测")
		_ = prog("completed", "completed", job.Total, true)
		return
	}
	if err := prog("running", "active_check", done, false); err != nil {
		fail(err)
		return
	}
	hostList := make([]string, 0, len(hosts))
	for h := range hosts {
		hostList = append(hostList, h)
	}
	sort.Strings(hostList)
	active, chainWarn := m.runChainedActiveCheck(ctx, job.ID, hostList)
	addWarn(chainWarn)
	if active != nil {
		merged, err := m.mergeActiveResults(ctx, job.ID, acc, active)
		if err != nil {
			addWarn("主动检测结果合并失败：" + err.Error())
		} else {
			addWarn(fmt.Sprintf("主动检测已合并 %d 条结果", merged))
		}
	}
	done++
	_ = prog("completed", "completed", job.Total, true)
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// storeDeveloper extracts the developer name from the StoreItem evidence text.
func storeDeveloper(evidence string) string {
	if i := strings.Index(evidence, "开发者 "); i >= 0 {
		rest := evidence[i+len("开发者 "):]
		if j := strings.IndexAny(rest, "，;；"); j >= 0 {
			return strings.TrimSpace(rest[:j])
		}
		return strings.TrimSpace(rest)
	}
	return ""
}
