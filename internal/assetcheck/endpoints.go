package assetcheck

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

)

type epCollector struct {
	order []string
	rows  map[string]*EndpointRow
}

func newEPCollector() *epCollector {
	return &epCollector{rows: map[string]*EndpointRow{}}
}

func (c *epCollector) len() int { return len(c.rows) }

func (c *epCollector) put(path, source string, status int, note string, extra map[string]any) {
	path = epOK(path)
	if path == "" || len(c.rows) >= MAX_ENDPOINTS_PER_HOST {
		return
	}
	old, ok := c.rows[path]
	if !ok {
		row := &EndpointRow{
			Path: path, Method: "GET", Source: source, Status: status, Note: note,
		}
		applyExtra(row, extra)
		c.rows[path] = row
		c.order = append(c.order, path)
		return
	}
	if status != 0 {
		old.Status = status
		if note != "" {
			old.Note = note
		}
		applyExtra(old, extra)
	}
}

func applyExtra(row *EndpointRow, extra map[string]any) {
	if extra == nil {
		return
	}
	getS := func(k string) string {
		if v, ok := extra[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
		return ""
	}
	getI := func(k string) int {
		if v, ok := extra[k]; ok {
			if n, ok := v.(int); ok {
				return n
			}
		}
		return 0
	}
	getF := func(k string) float64 {
		if v, ok := extra[k]; ok {
			if f, ok := v.(float64); ok {
				return f
			}
		}
		return 0
	}
	if v, ok := extra["resp_head"]; ok {
		row.RespHead, _ = v.(string)
	}
	if v, ok := extra["resp_body"]; ok {
		row.RespBody, _ = v.(string)
	}
	if v, ok := extra["note"]; ok {
		row.Note, _ = v.(string)
	}
	row.RespSize = getI("resp_size")
	row.RespCtype = getS("resp_ctype")
	row.RespTrunc = getI("resp_truncated")
	row.RespAt = getF("resp_at")
	row.RedirectTo = getS("redirect_to")
	row.RedirectSt = getI("redirect_status")
	if v, ok := extra["secrets_json"]; ok {
		row.Secrets, _ = v.(string)
	}
	row.SecretsAt = getF("secrets_at")
	row.RDHead = getS("rd_head")
	row.RDBody = getS("rd_body")
	row.RDSize = getI("rd_size")
	row.RDCtype = getS("rd_ctype")
	row.RDTrunc = getI("rd_truncated")
	row.RDAt = getF("rd_at")
}

func (c *epCollector) list() []EndpointRow {
	n := len(c.order)
	if n > MAX_ENDPOINTS_PER_HOST {
		n = MAX_ENDPOINTS_PER_HOST
	}
	out := make([]EndpointRow, 0, n)
	for _, p := range c.order[:n] {
		out = append(out, *c.rows[p])
	}
	return out
}

type epTarget struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Status int    `json:"status"`
}

func epTargetRank(t epTarget) (int, int, int) {
	tier := 3
	switch {
	case t.Status >= 200 && t.Status < 400:
		tier = 0
	case t.Status == 401 || t.Status == 403:
		tier = 1
	case t.Status != 0:
		tier = 2
	}
	pref := 3
	switch {
	case t.Port == 443:
		pref = 0
	case t.Port == 80:
		pref = 1
	case WEB_PORTS[t.Port]:
		pref = 2
	}
	return tier, pref, t.Port
}

func endpointLimits(portSlots map[string]int) (portsPerHost, hosts, targets int) {
	slots := make(map[string]int, len(portSlots))
	total := 0
	maxPer := 1
	for h, n := range portSlots {
		if n <= 0 {
			continue
		}
		if n < 1 {
			n = 1
		}
		slots[h] = n
		total += n
		if n > maxPer {
			maxPer = n
		}
	}
	portsPerHost = maxPer
	if portsPerHost > HARD_CAP_PORTS_PER_HOST {
		portsPerHost = HARD_CAP_PORTS_PER_HOST
	}
	if portsPerHost < 2 {
		portsPerHost = 2
	}
	hosts = len(slots)
	if hosts > HARD_CAP_HOSTS {
		hosts = HARD_CAP_HOSTS
	}
	if hosts < 1 {
		hosts = 1
	}
	targets = total
	if targets > HARD_CAP_TARGETS {
		targets = HARD_CAP_TARGETS
	}
	if targets < hosts {
		targets = hosts
	}
	return portsPerHost, hosts, targets
}

func EndpointTargets(job *Job, portRows []PortRow) []epTarget {
	only := job.OnlyHosts
	strict := map[string][]epTarget{}
	loose := map[string][]epTarget{}
	for _, row := range portRows {
		host := strings.ToLower(strings.TrimSpace(row.Asset))
		port := row.PortNum
		if host == "" || port == 0 {
			continue
		}
		if len(only) > 0 && !only[host] {
			continue
		}
		proto := strings.ToUpper(row.Proto)
		banner := strings.ToLower(row.Banner)
		var t epTarget
		var bucket map[string][]epTarget
		if row.Status > 0 && (proto == "HTTP" || proto == "HTTPS") {
			t = epTarget{Host: host, Port: port, Proto: proto, Status: row.Status}
			bucket = strict
		} else if WEB_PORTS[port] || strings.Contains(banner, "http/") {
			p := "HTTP"
			if TLS_PORTS[port] {
				p = "HTTPS"
			}
			t = epTarget{Host: host, Port: port, Proto: p}
			bucket = loose
		} else {
			continue
		}
		slots := bucket[host]
		dup := false
		for _, s := range slots {
			if s.Port == port {
				dup = true
				break
			}
		}
		if !dup {
			bucket[host] = append(slots, t)
		}
	}
	pool := strict
	if len(pool) == 0 {
		pool = loose
	}
	slotCount := make(map[string]int, len(pool))
	for h, s := range pool {
		slotCount[h] = len(s)
	}
	portsPerHost, hostCap, targetCap := endpointLimits(slotCount)
	for host, slots := range pool {
		sort.SliceStable(slots, func(i, j int) bool {
			ai, ap, an := epTargetRank(slots[i])
			bi, bp, bn := epTargetRank(slots[j])
			if ai != bi {
				return ai < bi
			}
			if ap != bp {
				return ap < bp
			}
			return an < bn
		})
		if len(slots) > 1 {
			head := slots[:1]
			rest := make([]epTarget, 0, len(slots)-1)
			tail := make([]epTarget, 0, 1)
			for _, t := range slots[1:] {
				if t.Port == 80 || t.Port == 443 {
					tail = append(tail, t)
				} else {
					rest = append(rest, t)
				}
			}
			pool[host] = append(append(head, rest...), tail...)
		}
	}
	hosts := make([]string, 0, len(pool))
	for h := range pool {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	kept := hosts
	if len(kept) > hostCap {
		kept = kept[:hostCap]
		job.AddNote("本轮发现 " + strconv.Itoa(len(hosts)) + " 台 Web 服务，接口扫描取了前 " +
			strconv.Itoa(len(kept)) + " 台；缩小资产范围可覆盖其余主机。")
	}
	picked := make([]epTarget, 0, targetCap)
	for idx := 0; idx < portsPerHost; idx++ {
		for _, host := range kept {
			slots := pool[host]
			if idx < len(slots) {
				picked = append(picked, slots[idx])
				if len(picked) >= targetCap {
					break
				}
			}
		}
		if len(picked) >= targetCap {
			break
		}
	}
	sort.SliceStable(picked, func(i, j int) bool {
		if picked[i].Host != picked[j].Host {
			return picked[i].Host < picked[j].Host
		}
		return picked[i].Port < picked[j].Port
	})
	if len(only) > 0 {
		got := map[string]bool{}
		for _, t := range picked {
			got[t.Host] = true
		}
		missed := make([]string, 0, len(only))
		for h := range only {
			if !got[h] {
				missed = append(missed, h)
			}
		}
		if len(missed) > 0 {
			sort.Strings(missed)
			sample := strings.Join(missed[:minInt(3, len(missed))], "、")
			if len(missed) > 3 {
				sample += "…"
			}
			job.AddNote("优质资产里有 " + strconv.Itoa(len(missed)) +
				" 台没拿到 HTTP 入口（也没有标准 Web 端口开放），本轮跳过：" + sample + "。")
		}
	}
	return picked
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type portReader interface {
	AssetSetPorts(ctx context.Context, sid int64) ([]AssetSetPort, error)
}

func StoredPortRows(ctx context.Context, db portReader, sid int64) []PortRow {
	ports, err := db.AssetSetPorts(ctx, sid)
	if err != nil {
		return nil
	}
	out := make([]PortRow, 0, len(ports))
	for _, r := range ports {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" || r.Port == 0 {
			continue
		}
		proto := strings.ToUpper(r.Proto)
		if proto == "" {
			proto = "TCP"
		}
		label := strconv.Itoa(r.Port) + "/" + proto
		if r.Service != "" {
			label += " · " + r.Service
		}
		out = append(out, PortRow{
			Asset: host, Host: host, PortNum: r.Port, Proto: proto,
			Service: r.Service, Port: label, Fingerprint: r.Fingerprint,
			Status: r.HTTPStatus, Source: "stored",
		})
	}
	return out
}

func scanOneHost(ctx context.Context, job *Job, sc *scanCtx, t epTarget) []EndpointRow {
	host, port, proto := t.Host, t.Port, t.Proto
	base := baseURL(host, port, proto)
	col := newEPCollector()

	page, ok := sc.fetchBody(ctx, base+"/", MAX_HTML_BYTES, "text/html,*/*")
	if !ok || page.Status == 0 {
		alt := "HTTP"
		if strings.EqualFold(proto, "HTTPS") {
			alt = "HTTPS"
		}
		altBase := baseURL(host, port, alt)
		if retry, ok2 := sc.fetchBody(ctx, altBase+"/", MAX_HTML_BYTES, "text/html,*/*"); ok2 && retry.Status != 0 {
			page, base, proto = retry, altBase, alt
		}
	}
	html := ""
	if page != nil {
		html = page.Body
	}
	jsURLs := make([]string, 0, MAX_JS_FILES)
	// 带参数 / 带路径变量的接口：路径与参数名都来自页面与 JS，填好默认值后逐条实测。
	// 一条路径都不猜，所以对目标更温和、也不容易触发 WAF 封 IP。
	paramPaths := make([]string, 0, MAX_JS_PARAM_PROBE)
	addParamPath := func(p string) {
		if p == "" || len(paramPaths) >= MAX_JS_PARAM_PROBE || containsStr(paramPaths, p) {
			return
		}
		paramPaths = append(paramPaths, p)
	}
	if html != "" {
		for _, p := range JSProbePaths(html, MAX_JS_PARAM_PROBE) {
			addParamPath(p)
		}
		for _, p := range ExtractEndpoints(html, 120) {
			col.put(p, "inline", 0, "", nil)
		}
		jsURLs = make([]string, 0, MAX_JS_FILES)
		for _, m := range ScriptSrcRe.FindAllStringSubmatch(html, -1) {
			if len(jsURLs) >= MAX_JS_FILES {
				break
			}
			src := strings.TrimSpace(m[1])
			if src == "" || strings.HasPrefix(src, "data:") || strings.HasPrefix(src, "blob:") {
				continue
			}
			abs := resolveURL(base+"/", src)
			u, err := url.Parse(abs)
			if err != nil {
				continue
			}
			if u.Hostname() != "" && !strings.EqualFold(u.Hostname(), host) {
				continue
			}
			if !containsStr(jsURLs, abs) {
				jsURLs = append(jsURLs, abs)
			}
		}
		for _, js := range jsURLs {
			res, ok := sc.fetchBody(ctx, js, MAX_JS_BYTES, "application/javascript,*/*")
			if !ok || res == nil {
				continue
			}
			for _, p := range ExtractEndpoints(res.Body, 120) {
				col.put(p, "js", 0, "", nil)
			}
			for _, p := range JSProbePaths(res.Body, MAX_JS_PARAM_PROBE) {
				addParamPath(p)
			}
		}
	}

	token := randToken(8)
	baselines := map[string]bool{}
	for _, probe := range []string{"/__aisrc_" + token, "/api/__aisrc_" + token} {
		if sig := sc.probePath(ctx, base, probe).Sig; sig != "" {
			baselines[sig] = true
		}
	}

	var mu sync.Mutex

	// 接口路径字典：来自「系统设置 → 字典配置」，默认空。
	// 空就一条都不探，接口只从页面与 JS 里来；填多少探多少，请求量完全由使用者掌握。
	if dict := job.EndpointDict; len(dict) > 0 {
		var wg sync.WaitGroup
		for _, p := range dict {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(path string) {
				defer wg.Done()
				res := sc.probePath(ctx, base, path)
				if !HIT_STATUS[res.Status] {
					return
				}
				if res.Soft || (res.Sig != "" && baselines[res.Sig]) {
					job.Bump("soft404", 1, false)
					return
				}
				note := hitNote(res.Status, res.CType)
				if res.RedirectTo != "" {
					note = "跳转 → " + redirectText(res.RedirectStatus)
				}
				mu.Lock()
				col.put(path, "dict", res.Status, note, res.resExtra(sc.secretsJSON(res)))
				if docBody, hasDoc := sc.takeBody(path); hasDoc {
					for _, dp := range docEndpoints(docBody) {
						col.put(dp, "doc", 0, "OpenAPI 文档", nil)
					}
				}
				mu.Unlock()
			}(p)
		}
		wg.Wait()
	}

	jsPaths := make([]string, 0, len(col.order))
	for _, p := range col.order {
		row := col.rows[p]
		if row.Source == "js" || row.Source == "inline" {
			jsPaths = append(jsPaths, p)
		}
	}
	sort.SliceStable(jsPaths, func(i, j int) bool { return len(jsPaths[i]) < len(jsPaths[j]) })
	if len(jsPaths) > MAX_JS_PROBE {
		jsPaths = jsPaths[:MAX_JS_PROBE]
	}
	var wg2 sync.WaitGroup
	for _, p := range jsPaths {
		wg2.Add(1)
		go func(path string) {
			defer wg2.Done()
			res := sc.probePath(ctx, base, path)
			if res.Status == 0 {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			cur, ok := col.rows[path]
			if !ok {
				return
			}
			cur.Status = res.Status
			if res.RedirectTo != "" {
				cur.Note = "跳转 → " + redirectText(res.RedirectStatus)
			} else if HIT_STATUS[res.Status] {
				cur.Note = hitNote(res.Status, res.CType)
			} else {
				cur.Note = "未命中"
			}
			applyExtra(cur, res.resExtra(sc.secretsJSON(res)))
		}(p)
	}
	wg2.Wait()
	// 参数化接口逐条实测：串行发，不并喷，避免短时间内在同一主机上堆出并发尖峰。
	for _, p := range paramPaths {
		if ctx.Err() != nil {
			break
		}
		res := sc.probePath(ctx, base, p)
		if res.Status == 0 {
			continue
		}
		if res.Soft || (res.Sig != "" && baselines[res.Sig]) {
			job.Bump("soft404", 1, false)
			continue
		}
		if !HIT_STATUS[res.Status] {
			continue
		}
		note := hitNote(res.Status, res.CType)
		if res.RedirectTo != "" {
			note = "跳转 → " + redirectText(res.RedirectStatus)
		}
		col.put(p, "js", res.Status, note, res.resExtra(sc.secretsJSON(res)))
	}
	out := col.list()
	for i := range out {
		out[i].Host, out[i].Port, out[i].Proto = host, port, proto
	}
	return out
}

// docEndpoints 从 OpenAPI / Swagger 文档里取出全部接口路径（只取路径，方法不展开）。
func docEndpoints(body string) []string {
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return nil
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 120 {
		keys = keys[:120]
	}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if p := epOK(k); p != "" && !containsStr(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func redirectText(status int) string {
	if status == 0 {
		return "未跟随"
	}
	return strconv.Itoa(status)
}

func (c *scanCtx) takeBody(path string) (string, bool) {
	c.bodyMu.Lock()
	defer c.bodyMu.Unlock()
	v, ok := c.bodies[path]
	if !ok {
		return "", false
	}
	delete(c.bodies, path)
	return v, true
}

func (c *scanCtx) putBody(path, body string) {
	c.bodyMu.Lock()
	c.bodies[path] = body
	c.bodyMu.Unlock()
}

func (c *scanCtx) secretsJSON(res probeResult) string {
	if res.Packet == nil {
		return ""
	}
	findings := scanSecrets(res.Packet.RespBody, res.Packet.RespCtype)
	b, err := json.Marshal(findings)
	if err != nil {
		return ""
	}
	return string(b)
}

func ScanEndpoints(ctx context.Context, job *Job, targets []epTarget, ua string, delay float64) ([]EndpointRow, map[string]bool) {
	rows := make([]EndpointRow, 0, len(targets))
	scanned := map[string]bool{}
	threads := job.ThreadConfig.Endpoint
	if threads < 1 {
		threads = ENDPOINT_THREADS
	}
	if delay > 0 {
		job.AddMessage("接口扫描已启用降速（每次请求间隔 " +
			strconv.FormatFloat(delay, 'f', -1, 64) + "s）。")
	}
	client := newProbeClient(threads, 3.0, 6.0, ua)
	defer client.close()

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(t epTarget) {
			defer wg.Done()
			defer func() {
				_ = recover()
				job.Bump("", 1, true)
			}()
			if job.EpDeadlinePassed() {
				job.MarkTruncated()
				return
			}
			sc := &scanCtx{
				client: client, sem: make(chan struct{}, threads), job: job,
				bodies: map[string]string{}, redirectLeft: REDIRECT_FOLLOW_MAX,
				delay: delay,
			}
			found := scanOneHost(ctx, job, sc, t)
			mu.Lock()
			rows = append(rows, found...)
			scanned[t.Host] = true
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	if job.EpDeadlinePassed() {
		job.AddMessage("接口扫描达到时间上限，部分主机未扫完。")
	}
	return rows, scanned
}

func ExtractEndpoints(text string, limit int) []string {
	if text == "" {
		return nil
	}
	out := make([]string, 0, 16)
	seen := map[string]bool{}
	for _, rx := range epPatterns {
		for _, m := range rx.FindAllStringSubmatch(text, -1) {
			raw := m[1]
			if strings.HasPrefix(strings.ToLower(raw), "http://") ||
				strings.HasPrefix(strings.ToLower(raw), "https://") {
				if u, err := url.Parse(raw); err == nil {
					raw = u.Path
					if u.RawQuery != "" {
						raw += "?" + u.RawQuery
					}
				}
			}
			path := epOK(raw)
			if path == "" || seen[path] {
				continue
			}
			seen[path] = true
			out = append(out, path)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func epOK(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	if i := strings.Index(p, "#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.Index(p, "?"); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return ""
	}
	if len(p) > 120 || strings.ContainsAny(p, " \"<>`\\\t\r\n") {
		return ""
	}
	low := strings.ToLower(p)
	for _, ext := range EP_SKIP_EXT {
		if strings.HasSuffix(low, ext) {
			return ""
		}
	}
	segs := make([]string, 0, 8)
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 || len(segs) > 8 {
		return ""
	}
	if len(segs) < 2 {
		hit := false
		for _, h := range EP_HINTS {
			if strings.Contains(low, h) {
				hit = true
				break
			}
		}
		if !hit {
			return ""
		}
	}
	return p
}

func hitNote(status int, contentType string) string {
	switch {
	case status == 401 || status == 403:
		return "需鉴权"
	case status == 301 || status == 302 || status == 303 || status == 307 || status == 308:
		return "跳转"
	case status == 405:
		return "方法不符（存在）"
	case strings.Contains(strings.ToLower(contentType), "json"):
		return "JSON 响应"
	}
	return "可访问"
}

// pathVarRe 匹配 JS 里的路径 / 参数模板变量：{id}、:id、${id}、<id>。
var pathVarRe = regexp.MustCompile(`\$\{[A-Za-z0-9_]+\}|\{[A-Za-z0-9_]+\}|:[A-Za-z][A-Za-z0-9_]*|<[A-Za-z0-9_]+>`)

// JSProbePaths 从页面 / 脚本正文里抽出「带参数或带路径变量」的接口，
// 把模板变量与空参数填成可访问的默认值，返回可以直接发起 GET 的路径（含 query）。
//
// 一条路径都不猜——只用 JS 里真实出现过的路径与参数名拼出 URL，
// 所以请求量小、命中率高，也不会刷一屏高频 404 把 IP 送进 WAF 黑名单。
func JSProbePaths(text string, limit int) []string {
	if text == "" || limit <= 0 {
		return nil
	}
	out := make([]string, 0, limit)
	seen := map[string]bool{}
	for _, rx := range epPatterns {
		for _, m := range rx.FindAllStringSubmatch(text, -1) {
			raw := strings.TrimSpace(m[1])
			if raw == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(raw), "http://") ||
				strings.HasPrefix(strings.ToLower(raw), "https://") {
				u, err := url.Parse(raw)
				if err != nil {
					continue
				}
				raw = u.Path
				if u.RawQuery != "" {
					raw += "?" + u.RawQuery
				}
			}
			p := paramProbePath(raw)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// paramProbePath 把一条 JS 里的接口补成可访问的 URL 路径。
// 只收「带 query 或带路径变量」的：纯静态路径由 jsPaths 那一步统一探，避免重复发包。
func paramProbePath(raw string) string {
	p := strings.TrimSpace(raw)
	if i := strings.Index(p, "#"); i >= 0 {
		p = p[:i]
	}
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return ""
	}
	if len(p) > 160 || strings.ContainsAny(p, " \"<>`\\\t\r\n") {
		return ""
	}
	path, query := p, ""
	if i := strings.Index(p, "?"); i >= 0 {
		path, query = p[:i], p[i+1:]
	}
	// 扩展名判断只看路径本身，别被 ?v=1 这类参数后缀带偏。
	low := strings.ToLower(path)
	for _, ext := range EP_SKIP_EXT {
		if strings.HasSuffix(low, ext) {
			return ""
		}
	}
	hasVar := pathVarRe.MatchString(path)
	path = pathVarRe.ReplaceAllString(path, "1")
	if path == "" || path == "/" || len(path) > 160 {
		return ""
	}
	if query == "" {
		if !hasVar {
			return ""
		}
		return path
	}
	if q := fillQueryValues(query); q != "" {
		return path + "?" + q
	}
	return ""
}

// fillQueryValues 把参数里的空值与模板变量填成 1，其余原样保留（结构与参数名都不改）。
func fillQueryValues(q string) string {
	parts := strings.Split(q, "&")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		k, v, has := strings.Cut(part, "=")
		if k == "" {
			continue
		}
		if !has || strings.TrimSpace(v) == "" || pathVarRe.MatchString(v) {
			v = "1"
		}
		out = append(out, k+"="+v)
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "&")
}
