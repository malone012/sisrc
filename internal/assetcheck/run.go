package assetcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

)

type StartOptions struct {
	SID             int64
	Targets         []string
	Checks          []string
	PortMode        string
	CustomPorts     string
	ExtraHosts      []string
	ThreadsOverride int
	HostPorts       map[string][]int
	BackfillJobID   string
}

func Start(ctx context.Context, newStore func(string) Store, opt StartOptions) (*Job, error) {
	jid := randToken(12)
	db := newStore(jid)

	hostPorts := normalizeHostPorts(opt.HostPorts)
	ledgerMode := len(hostPorts) > 0

	cfg := ReadPortConfig(ctx, db)
	mode := LegacyMode(strings.TrimSpace(opt.PortMode))
	if !PortIsMode(mode) {
		mode = cfg.Mode
	}
	customPorts := opt.CustomPorts
	if mode == "custom" {
		customPorts = strings.TrimSpace(customPorts)
		if customPorts == "" {
			customPorts = cfg.CustomText
		}
	}
	filterPrinter := cfg.FilterPrinter
	var parsedPorts []int
	if ledgerMode {
		parsedPorts = nil
	} else {
		parsedPorts = ParsePorts(mode, customPorts, filterPrinter)
		if len(parsedPorts) == 0 {
			return nil, errText("自定义端口为空或格式不正确，例如 80,443,8000-8100；" +
				"也可以到「系统设置 · 端口扫描配置」里填一份")
		}
	}

	picked := pickChecks(opt.Checks)
	doSubdomain := containsStr(picked, "subdomain")
	doPorts := containsStr(picked, "ports") || containsStr(picked, "service") ||
		containsStr(picked, "fingerprint")
	doEndpoints := containsStr(picked, "endpoints") || containsStr(picked, "premium")
	ports := []int(nil)
	if doPorts {
		ports = parsedPorts
	}

	if ledgerMode {
		doSubdomain = false
		picked = removeStr(picked, "subdomain")
		doPorts = true
		ports = nil
		if len(picked) == 0 {
			picked = removeStr(append([]string{}, DEFAULT_CHECKS...), "subdomain")
			if len(picked) == 0 {
				picked = []string{"ports"}
			}
		}
		if !containsStr(picked, "ports") && !containsStr(picked, "service") &&
			!containsStr(picked, "fingerprint") {
			picked = append(picked, "ports")
		}
	}

	onlyHosts := map[string]bool{}
	if containsStr(picked, "premium") && !containsStr(picked, "endpoints") {
		endpoints, _ := db.AssetSetEndpoints(ctx, opt.SID)
		onlyHosts = premiumHostsFromStore(endpoints)
		if len(onlyHosts) == 0 {
			return nil, errText("还没有优质资产：上一轮接口扫描里没有能从 JS / 接口文档读出" +
				"接口的主机；先跑一次「接口扫描」再回来。")
		}
	}

	roots := []string(nil)
	if doSubdomain {
		roots = RootsFromTargets(opt.Targets)
	}
	subdomainSkipped := doSubdomain && len(roots) == 0
	if subdomainSkipped {
		doSubdomain = false
		picked = removeStr(picked, "subdomain")
		if len(picked) == 0 {
			return nil, errText("目标清单里只有 IP / CIDR，没有可枚举的域名；" +
				"请改用端口扫描或接口扫描")
		}
	}

	seeds := make([]string, 0, 32)
	if items, err := db.AssetSetItems(ctx, opt.SID, true); err == nil {
		for _, it := range items {
			seeds = append(seeds, it.Host)
		}
	}
	var candidates []SubdomainCandidate
	if doSubdomain {
		candidates = SubdomainCandidates(roots, seeds, WordDictSubdomain(ctx, db))
	}

	totalLimit := MAX_TARGETS
	if mode == "full" {
		totalLimit = MAX_TARGETS_FULL
	}
	subLimit := MAX_SUBDOMAIN_TARGETS
	if mode == "full" {
		subLimit = 2
	}
	baseLimit := totalLimit
	if doSubdomain {
		baseLimit = totalLimit - subLimit
	}
	if baseLimit < 1 {
		baseLimit = 1
	}

	var targets []string
	dropped, truncated := 0, 0
	if ledgerMode {
		targets = make([]string, 0, len(hostPorts))
		for h := range hostPorts {
			if h != "" {
				targets = append(targets, h)
			}
		}
		sort.Strings(targets)
		if len(targets) > MAX_LEDGER_HOSTS {
			truncated = len(targets) - MAX_LEDGER_HOSTS
			targets = targets[:MAX_LEDGER_HOSTS]
		}
		kept := make(map[string][]int, len(targets))
		for _, h := range targets {
			if v, ok := hostPorts[h]; ok {
				kept[h] = v
			}
		}
		hostPorts = kept
	} else {
		targets, dropped = TargetsFromList(opt.Targets, opt.ExtraHosts)
		if len(targets) > baseLimit {
			truncated = len(targets) - baseLimit
			targets = targets[:baseLimit]
		}
	}
	if len(targets) == 0 && len(candidates) == 0 {
		return nil, errText("目标清单里没有可检测的目标（IP / CIDR / 域名）")
	}

	portSeconds := PORT_SECONDS
	if mode == "full" {
		portSeconds = PORT_SECONDS_FULL
	}
	ledgerPairs := 0
	if ledgerMode {
		for _, h := range targets {
			ledgerPairs += len(hostPorts[h])
		}
	}
	portLabel := ""
	switch {
	case ledgerMode:
		portLabel = "台账精确探测 " + strconv.Itoa(ledgerPairs) + " 个端口"
	case mode == "full":
		portLabel = "全端口 1-65535"
	default:
		name := PORT_PRESET_CN[mode]
		if mode == "custom" {
			name = "自定义"
		}
		if name == "" {
			name = mode
		}
		portLabel = name + " " + strconv.Itoa(len(ports)) + " 个"
		if filterPrinter {
			portLabel += "（已过滤打印机）"
		}
	}

	threads := ReadThreads(ctx, db)
	if opt.ThreadsOverride > 0 {
		v := opt.ThreadsOverride
		hi := threadBounds["scan_threads"].hi
		if v > hi {
			v = hi
		}
		if v < 8 {
			v = 8
		}
		threads.Scan = v
	}
	hasEnum := doSubdomain && len(candidates) > 0
	phase := "已完成"
	switch {
	case hasEnum:
		phase = "子域名枚举"
	case doPorts:
		phase = "端口扫描"
	case doEndpoints:
		phase = "接口扫描"
	}

	now := Now()
	total := len(targets) * len(ports)
	if ledgerMode {
		total = ledgerPairs
	} else if hasEnum {
		total = len(candidates)
	}
	summary := (&jsonMap{}).
		Set("hosts", len(targets)).
		Set("ports", pickInt(ledgerMode, ledgerPairs, len(ports))).
		Set("open", 0).Set("saved", 0).Set("saved_subdomains", 0).
		Set("subdomains", 0).Set("dns_checked", 0).Set("dns_blocked", 0).
		Set("dns_fake", 0).Set("requests", 0).Set("blocked", 0).Set("skipped", 0).
		Set("elapsed_ms", 0).Set("endpoints", 0).Set("endpoint_hosts", 0).
		Set("premium", 0).Set("saved_endpoints", 0).Set("soft404", 0)

	portLabelOut := ""
	if doPorts {
		portLabelOut = portLabel
	}
	deadline := now + portSeconds
	if doSubdomain {
		deadline = now + SUBDOMAIN_SECONDS
	}
	job := &Job{
		ID: jid, Status: "running", Checks: picked, SID: opt.SID,
		BackfillJobID: opt.BackfillJobID,
		PortMode:      mode, PortLabel: portLabelOut, FilterPrinter: filterPrinter,
		PortCount: pickInt(ledgerMode, ledgerPairs, len(ports)),
		HostPorts: hostPorts,
		Threads:   threads.Scan, ThreadConfig: threads,
		EndpointDict: ReadEndpointDict(ctx, db),
		DoSubdomain:  doSubdomain, DoPorts: doPorts, DoEndpoints: doEndpoints,
		DoPremium:      containsStr(picked, "premium"),
		OnlyHosts:      onlyHosts,
		SubdomainRoots: roots, SubdomainCandidates: len(candidates),
		SubdomainSkipped: subdomainSkipped,
		Phase:            phase, Targets: targets, Total: total, Done: 0,
		StartedAt: now, Deadline: deadline, Summary: summary,
	}
	if rootList := roots; rootList == nil {
		job.SubdomainRoots = []string{}
	}

	var notes []string
	if subdomainSkipped {
		notes = append(notes, "目标清单里没有域名（只有 IP / CIDR），已跳过子域名枚举，直接从端口扫描开始。")
	}
	if len(onlyHosts) > 0 {
		notes = append(notes, "优质资产检测：只复扫当前 "+strconv.Itoa(len(onlyHosts))+
			" 台优质资产的接口，不重扫端口、不动其它主机。")
	}
	if truncated > 0 {
		notes = append(notes, "基础目标超过 "+strconv.Itoa(baseLimit)+" 台，已截取前 "+
			strconv.Itoa(baseLimit)+" 台。")
	}
	if dropped > 0 {
		notes = append(notes, strconv.Itoa(dropped)+" 条目标条目不是可连接目标。")
	}
	job.Note = strings.Join(notes, " ")

	job.register()
	_ = db.SaveJobStart(ctx, job)
	go Run(context.Background(), db, job, opt.SID, targets, candidates, ports,
		mode, totalLimit, subLimit, hostPorts)
	return job, nil
}

func pickInt(cond bool, a, b int) int {
	if cond {
		return a
	}
	return b
}

type errText string

func (e errText) Error() string { return string(e) }

func IsParamErr(err error) bool {
	var e errText
	return errors.As(err, &e)
}

func pickChecks(checks []string) []string {
	out := make([]string, 0, len(checks))
	for _, c := range checks {
		if _, ok := CHECK_NAMES[c]; ok && !containsStr(out, c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return append([]string{}, DEFAULT_CHECKS...)
	}
	return out
}

func removeStr(list []string, v string) []string {
	out := make([]string, 0, len(list))
	for _, x := range list {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

func normalizeHostPorts(in map[string][]int) map[string][]int {
	out := make(map[string][]int, len(in))
	for k, v := range in {
		host := strings.ToLower(strings.TrimSpace(k))
		ports := make([]int, 0, len(v))
		seen := map[int]bool{}
		for _, p := range v {
			if p < 1 || p > 65535 || seen[p] {
				continue
			}
			seen[p] = true
			ports = append(ports, p)
		}
		if host == "" || len(ports) == 0 {
			continue
		}
		sort.Ints(ports)
		out[host] = ports
	}
	return out
}

func premiumHosts(rows []EndpointRow) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" {
			continue
		}
		u := EndpointURL(host, r.Path, r.Proto, r.Port)
		if EndpointPriority(r.Path, u, r.Status) <= 4 {
			out[host] = true
		}
	}
	return out
}

func premiumHostsFromStore(eps []AssetSetEndpoint) map[string]bool {
	out := map[string]bool{}
	for _, ep := range eps {
		host := strings.ToLower(strings.TrimSpace(ep.Host))
		if host == "" {
			continue
		}
		u := EndpointURL(host, ep.Path, ep.Proto, ep.Port)
		if EndpointPriority(ep.Path, u, ep.HTTPStatus) <= 4 {
			out[host] = true
		}
	}
	return out
}

func Run(ctx context.Context, db Store, job *Job, sid int64, targets []string,
	candidates []SubdomainCandidate, ports []int, mode string, totalLimit, subLimit int,
	hostPorts map[string][]int) {
	defer func() {
		if r := recover(); r != nil {
			job.mu.Lock()
			job.Status = "error"
			job.Message = "panic: " + strings.TrimSpace(fmt.Sprint(r))
			job.mu.Unlock()
			finish(job)
			_ = db.SaveJobFinish(ctx, job)
		}
	}()
	err := runStages(ctx, db, job, sid, targets, candidates, ports, mode, totalLimit, subLimit, hostPorts)
	if err != nil {
		job.mu.Lock()
		job.Status = "error"
		job.Message = err.Error()
		job.mu.Unlock()
	}
	finish(job)
	_ = db.SaveJobFinish(ctx, job)
	if job.BackfillJobID != "" && job.Status != "error" {
		_, _ = db.AssetfindUpdateFromPorts(ctx, job.BackfillJobID, sid)
	}
}

func finish(job *Job) {
	job.mu.Lock()
	if job.Status == "running" {
		job.Status = "done"
	}
	job.Phase = "已完成"
	end := Now()
	job.Finished = &end
	job.Summary.Set("elapsed_ms", int((end-job.StartedAt)*1000))
	job.Deadline = 0
	job.EpDeadline = 0
	truncated := job.Truncated
	skipped := job.summaryIntLocked("skipped")
	if truncated {
		job.Message = joinSpace(job.Message, "端口扫描达到本轮时间上限，已跳过 "+
			strconv.Itoa(skipped)+" 个端口；建议缩小资产范围或分批重跑。")
	}
	job.mu.Unlock()
}

func runStages(ctx context.Context, db Store, job *Job, sid int64, targets []string,
	candidates []SubdomainCandidate, ports []int, mode string, totalLimit, subLimit int,
	hostPorts map[string][]int) error {
	ua := ScanUA(ctx, db)

	if job.DoSubdomain {
		found := Enumerate(ctx, db, job, candidates)
		job.SetSubdomains(found)
		job.SetSummary("subdomains", len(found))
		writes := make([]AssetSetSubdomainWrite, 0, len(found))
		for _, s := range found {
			writes = append(writes, AssetSetSubdomainWrite{
				Host: s.Host, IPs: s.IPs, Source: s.Source,
			})
		}
		if n, err := db.AssetSetSaveSubdomains(ctx, sid, writes, job.StartedAt); err == nil {
			job.SetSummary("saved_subdomains", n)
		}

		checked := job.SummaryInt("dns_checked")
		fake := job.SummaryInt("dns_fake")
		if checked >= 20 && len(found) == 0 && fake >= checked {
			job.AddNote("子域候选 " + strconv.Itoa(fake) + "/" + strconv.Itoa(checked) +
				" 全部只解析到 198.18.x.x（代理 fake-ip），公共 DNS 也查不到 A 记录：" +
				"本机 DNS 可能被代理接管，或该根域没有可用解析；建议关闭代理 / 改直连后重测。")
		}

		added := 0
		for _, s := range found {
			if added >= subLimit || len(targets) >= totalLimit {
				break
			}
			if !containsStr(targets, s.Host) {
				targets = append(targets, s.Host)
				added++
			}
		}
		job.mu.Lock()
		job.Targets = append([]string{}, targets...)
		job.mu.Unlock()
		job.SetSummary("hosts", len(targets))
		if len(found) > added {
			job.AddMessage("发现 " + strconv.Itoa(len(found)) + " 个子域，其中 " +
				strconv.Itoa(added) + " 台纳入端口扫描，其余子域已登记但未扫端口。")
		}
		if job.DoPorts {
			job.SetPhase("端口扫描")
			job.ResetProgress(len(targets) * len(ports))
		} else {
			job.SetPhase("已完成")
			job.ResetProgress(len(candidates))
		}
	}

	if job.DoPorts {
		portSeconds := PORT_SECONDS
		if mode == "full" {
			portSeconds = PORT_SECONDS_FULL
		}
		job.SetDeadline(Now() + portSeconds)

		resolved, blocked := resolveTargets(targets)
		for range blocked {
			job.Bump("skipped", len(ports), true)
		}
		active := make([]string, 0, len(targets))
		for _, h := range targets {
			if _, ok := resolved[h]; ok {
				active = append(active, h)
			}
		}
		if len(targets) > 0 && len(active) == 0 {
			job.mu.Lock()
			job.NoTarget = true
			job.mu.Unlock()
			if len(blocked) > 0 {
				sample := blocked[0].host + " → " + blocked[0].detail
				job.AddNote(strconv.Itoa(len(blocked)) + " 台没解析到公网 IP，如 " + sample + "。")
			}
			fake := false
			for _, b := range blocked {
				if IsFakeIP(b.detail) {
					fake = true
				}
			}
			if fake && !strings.Contains(job.Note, "fake-ip") {
				job.AddNote("这些域名当前只解析到代理 / TUN 的 fake-ip（198.18.x.x），" +
					"公共 DNS 也查不到 A 记录；若域名确实存在，关闭代理或设为直连后重测。")
			}
		}

		var queue []hostPort
		if len(hostPorts) > 0 {
			for _, h := range active {
				for _, p := range hostPorts[h] {
					queue = append(queue, hostPort{host: h, port: p})
				}
			}
		} else {
			sortedPorts := append([]int(nil), ports...)
			sortByWebRank(sortedPorts)
			for _, p := range sortedPorts {
				for _, h := range active {
					queue = append(queue, hostPort{host: h, port: p})
				}
			}
		}

		timeout := CONNECT_TIMEOUT
		if mode == "full" {
			timeout = CONNECT_TIMEOUT_FULL
		}
		threads := job.Threads
		pc := &portCtx{
			ips: resolved, client: newProbeClient(threads, 2.0, 3.0, ua),
			timeout: timeout, checks: checksSet(job.Checks),
		}
		PortPhase(ctx, job, queue, pc, threads)
		pc.client.close()

		job.mu.Lock()
		sort.SliceStable(job.Rows, func(a, b int) bool {
			if job.Rows[a].Asset != job.Rows[b].Asset {
				return job.Rows[a].Asset < job.Rows[b].Asset
			}
			return job.Rows[a].PortNum < job.Rows[b].PortNum
		})
		rows := append([]PortRow{}, job.Rows...)
		job.mu.Unlock()
		job.SetSummary("open", len(rows))

		job.mu.Lock()
		probed := job.Probed - job.summaryIntLocked("blocked")
		job.mu.Unlock()
		if probed >= 20 && len(rows)*10 >= probed*8 {
			job.AddNote("端口开放率异常（" + strconv.Itoa(len(rows)) + "/" +
				strconv.Itoa(probed) + "）：本机网络可能处于代理 / TUN（fake-ip）模式，" +
				"TCP 连接会被本地全部接受，端口结果不可信。建议关闭系统代理或改用直连网络后重测。")
		}
		writes := make([]AssetSetPortWrite, 0, len(rows))
		scannedHosts := make([]string, 0, len(queue))
		for _, q := range queue {
			scannedHosts = append(scannedHosts, q.host)
		}
		for _, r := range rows {
			writes = append(writes, AssetSetPortWrite{
				Host: r.Host, Port: r.PortNum, Proto: r.Proto, Service: r.Service,
				Fingerprint: r.Fingerprint, Banner: r.Banner, HTTPStatus: r.Status,
			})
		}
		if n, err := db.AssetSetSavePorts(ctx, sid, writes, job.StartedAt, scannedHosts); err == nil {
			job.SetSummary("saved", n)
		} else {
			job.AddNote("端口结果写库失败：" + err.Error())
		}
	}

	if job.DoEndpoints {
		stageRows := []PortRow(nil)
		if job.DoPorts {
			job.mu.Lock()
			stageRows = append([]PortRow{}, job.Rows...)
			job.mu.Unlock()
		} else {
			stageRows = StoredPortRows(ctx, db, sid)
			if len(stageRows) > 0 {
				job.mu.Lock()
				job.ReusedPorts = len(stageRows)
				job.mu.Unlock()
				job.AddNote("本轮没有重扫端口，接口的入口取自上一次端口扫描的 " +
					strconv.Itoa(len(stageRows)) + " 条结果。")
			}
		}
		stageTargets := EndpointTargets(job, stageRows)
		delay := EndpointDelay(ctx, db)

		runEndpoints := func() {
			job.ResetProgress(maxIntProbe(1, len(stageTargets)))
			if len(stageTargets) == 0 {
				job.AddMessage(endpointSkipReason(job, len(stageRows)))
				return
			}
			budget := ENDPOINT_SECONDS + ENDPOINT_SECONDS_PER_TARGET*float64(len(stageTargets))
			if budget > ENDPOINT_SECONDS_MAX {
				budget = ENDPOINT_SECONDS_MAX
			}
			job.SetEpDeadline(Now() + budget)
			rows, scanned := ScanEndpoints(ctx, job, stageTargets, ua, delay)
			job.mu.Lock()
			job.EndpointRows = rows
			job.mu.Unlock()
			job.SetSummary("endpoints", len(rows))
			job.SetSummary("endpoint_hosts", len(scanned))
			job.SetSummary("premium", len(premiumHosts(rows)))
			hosts := make([]string, 0, len(scanned))
			for h := range scanned {
				hosts = append(hosts, h)
			}
			sort.Strings(hosts)
			writes := make([]AssetSetEndpointWrite, 0, len(rows))
			for _, r := range rows {
				writes = append(writes, AssetSetEndpointWrite{
					Host: r.Host, Port: r.Port, Proto: r.Proto, Path: r.Path,
					Method: r.Method, Source: r.Source, HTTPStatus: r.Status,
					Note: r.Note, RespHead: r.RespHead, RespBody: r.RespBody,
					RespSize: r.RespSize, RespCtype: r.RespCtype,
					RespTruncated: r.RespTrunc, RespAt: r.RespAt,
					RedirectTo: r.RedirectTo, RedirectStatus: r.RedirectSt,
					RDHead: r.RDHead, RDBody: r.RDBody, RDSize: r.RDSize,
					RDCtype: r.RDCtype, RDTruncated: r.RDTrunc,
					RDAt: r.RDAt, SecretsJSON: r.Secrets, SecretsAt: r.SecretsAt,
				})
			}
			if n, err := db.AssetSetSaveEndpoints(ctx, sid, hosts, writes, job.StartedAt); err == nil {
				job.SetSummary("saved_endpoints", n)
			} else {
				job.AddNote("接口结果写库失败：" + err.Error())
			}
			if soft := job.SummaryInt("soft404"); soft > 0 {
				job.AddNote(strconv.Itoa(soft) + " 个路径回的是同一份页面（软 404 / SPA 兜底），已忽略。")
			}
			withRows := map[string]bool{}
			for _, r := range rows {
				withRows[r.Host] = true
			}
			silent := make([]string, 0, len(scanned))
			for h := range scanned {
				if !withRows[h] {
					silent = append(silent, h)
				}
			}
			if len(silent) > 0 {
				sort.Strings(silent)
				sample := strings.Join(silent[:minInt(3, len(silent))], "、")
				if len(silent) > 3 {
					sample += "…"
				}
				job.AddNote(strconv.Itoa(len(silent)) + " 台主机扫过但没命中接口（首页 403 / 路径全 404，" +
					"如 " + sample + "），可能是 WAF 拦截或网关不暴露文档。")
			}
		}

		job.SetPhase("接口扫描")
		runEndpoints()
	}

	return nil
}

func endpointSkipReason(job *Job, stageRowCount int) string {
	job.mu.Lock()
	noTarget := job.NoTarget
	doPorts := job.DoPorts
	truncated := job.Truncated
	hasRows := len(job.Rows) > 0
	job.mu.Unlock()
	if noTarget {
		return "本轮没有可扫描的主机（目标没解析到公网 IP），接口扫描没有入口。"
	}
	if !doPorts && stageRowCount == 0 {
		return "库里还没有端口扫描结果，接口扫描不知道哪些端口是 Web 服务；" +
			"先点「端口扫描」跑一轮，再回来扫接口。"
	}
	if !doPorts {
		return "上一轮端口结果里没有 Web 服务（没有 HTTP 响应、也没有标准 Web 端口开放），" +
			"接口扫描没有入口；先重扫一次端口再试。"
	}
	if !hasRows {
		if truncated {
			return "端口扫描时间用尽，还没扫到开放的 Web 端口。"
		}
		return "本轮没有扫到任何开放端口，接口扫描没有入口；可改用自定义端口重试。"
	}
	return "本轮开放端口里没有一个返回 HTTP 响应，接口扫描没有入口；" +
		"若目标确实跑着 Web 服务，可能端口不在常用端口内，改用自定义端口（如 8008,8082,9001）重试。"
}

func checksSet(checks []string) map[string]bool {
	out := make(map[string]bool, len(checks))
	for _, c := range checks {
		out[c] = true
	}
	return out
}

func resolveTargets(targets []string) (map[string]string, []resolveBlock) {
	type res struct {
		host, kind, detail string
	}
	results := make([]res, len(targets))
	var wg sync.WaitGroup
	for i, host := range targets {
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			if IsIP(host) {
				results[i] = res{host, "ok", host}
				return
			}
			resolved, _ := ResolveSync(host)
			if pub := PublicIPs(resolved); len(pub) > 0 {
				results[i] = res{host, "ok", pub[0]}
				return
			}
			detail := "解析失败"
			if len(resolved) > 0 && resolved[0] != "" {
				detail = resolved[0]
			}
			results[i] = res{host, "dns", detail}
		}(i, host)
	}
	wg.Wait()
	ips := make(map[string]string, len(targets))
	blocked := make([]resolveBlock, 0, 4)
	for _, r := range results {
		if r.kind == "ok" {
			ips[r.host] = r.detail
			continue
		}
		blocked = append(blocked, resolveBlock{host: r.host, detail: r.detail})
	}
	return ips, blocked
}

type resolveBlock struct {
	host   string
	detail string
}

func Enumerate(ctx context.Context, db Store, job *Job, candidates []SubdomainCandidate) []SubdomainRow {
	if len(candidates) == 0 {
		return nil
	}
	threads := job.ThreadConfig.DNS
	if threads < 1 {
		threads = DNS_THREADS
	}
	type indexed struct {
		i   int
		row SubdomainRow
	}
	found := make([]indexed, 0, 16)
	var mu sync.Mutex
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup
	for i, cand := range candidates {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, cand SubdomainCandidate) {
			defer wg.Done()
			defer func() { <-sem }()
			if job.InDeadline() {
				job.MarkTruncated()
				job.Bump("skipped", 1, true)
				return
			}
			resolved, _ := ResolveSync(cand.Host)
			job.Bump("dns_checked", 1, true)
			pub := PublicIPs(resolved)
			if len(pub) > 0 {
				if len(pub) > 4 {
					pub = pub[:4]
				}
				mu.Lock()
				found = append(found, indexed{i, SubdomainRow{
					Host: cand.Host, IPs: strings.Join(pub, ", "), Source: cand.Source,
				}})
				mu.Unlock()
				return
			}
			if len(resolved) > 0 {
				job.Bump("dns_blocked", 1, false)
				allFake := true
				for _, ip := range resolved {
					if !IsFakeIP(ip) {
						allFake = false
						break
					}
				}
				if allFake {
					job.Bump("dns_fake", 1, false)
				}
			}
		}(i, cand)
	}
	wg.Wait()
	sort.SliceStable(found, func(a, b int) bool { return found[a].i < found[b].i })
	out := make([]SubdomainRow, 0, len(found))
	for _, f := range found {
		out = append(out, f.row)
	}
	return out
}

func StartIPRange(ctx context.Context, newStore func(string) Store, sid int64, segments []string,
	checks []string, portMode, customPorts string, threadsOverride int) (*Job, error) {
	jid := randToken(12)
	db := newStore(jid)
	cfg := ReadPortConfig(ctx, db)
	mode := LegacyMode(strings.TrimSpace(portMode))
	if !PortIsMode(mode) {
		mode = cfg.Mode
	}
	if mode == "custom" {
		customPorts = strings.TrimSpace(customPorts)
		if customPorts == "" {
			customPorts = cfg.CustomText
		}
	}
	parsed := ParsePorts(mode, customPorts, cfg.FilterPrinter)
	if len(parsed) == 0 {
		return nil, errText("自定义端口为空或格式不正确，例如 80,443,8000-8100")
	}

	picked := make([]string, 0, len(checks))
	for _, c := range checks {
		if _, ok := CHECK_NAMES[c]; ok && !containsStr(picked, c) {
			picked = append(picked, c)
		}
	}
	if len(picked) == 0 {
		picked = []string{"ports", "service", "fingerprint"}
	}
	ips := SegmentIPs(segments)
	if len(ips) == 0 {
		return nil, errText("发现结果里没有可扫描的公网 IP 段")
	}
	fullCapped := 0
	if mode == "full" && len(ips) > MAX_ALIVE_HOSTS_FULL {
		fullCapped = len(ips) - MAX_ALIVE_HOSTS_FULL
		ips = ips[:MAX_ALIVE_HOSTS_FULL]
	}
	alivePorts := AlivePorts(parsed)

	threads := ReadThreads(ctx, db)
	if threadsOverride > 0 {
		v := threadsOverride
		if hi := threadBounds["scan_threads"].hi; v > hi {
			v = hi
		}
		if v < 8 {
			v = 8
		}
		threads.Scan = v
	}
	now := Now()
	label := PORT_PRESET_CN[mode]
	if mode == "custom" {
		label = "自定义"
	}
	portLabel := label + " " + strconv.Itoa(len(parsed)) + " 个"
	if mode == "full" {
		portLabel = "全端口 1-65535"
	}
	ipRange := true
	discTotal := len(ips)
	discChecked := 0
	summary := (&jsonMap{}).
		Set("hosts", len(ips)).
		Set("discovery_total", len(ips)).
		Set("discovery_checked", 0).
		Set("discovery_blocked", 0).
		Set("alive", 0).
		Set("ports", len(parsed)).
		Set("open", 0).Set("saved", 0).Set("blocked", 0).Set("skipped", 0).
		Set("probed", 0).Set("requests", 0).Set("elapsed_ms", 0)
	job := &Job{
		ID: jid, Status: "running", Checks: picked, SID: sid,
		PortMode: mode, PortLabel: portLabel, FilterPrinter: cfg.FilterPrinter,
		PortCount: len(parsed),
		Threads:   threads.Scan, ThreadConfig: threads,
		DoPorts: true, IPRange: &ipRange,
		DiscoveryPorts: append([]int{}, DISCOVERY_PORTS...),
		AlivePorts:     alivePorts, Segments: segments,
		SubdomainRoots: []string{},
		Phase:          "主机探活", Targets: ips,
		Total: len(ips), StartedAt: now, Deadline: now + DISCOVERY_SECONDS,
		AliveHosts: []string{}, DiscoveryTotal: &discTotal, DiscoveryChecked: &discChecked,
		Summary: summary,
	}
	if fullCapped > 0 {
		job.FullCapped = &fullCapped
	}
	job.Note = "IP 段扫描：先对每段地址探活，再只对存活主机扫端口。" +
		"探活上限 " + strconv.Itoa(len(ips)) + "/" + strconv.Itoa(MAX_DISCOVERY_IPS_TOTAL) + " 个地址，" +
		"存活主机上限 " + strconv.Itoa(MAX_ALIVE_HOSTS) + " 台；探活端口 " +
		strconv.Itoa(len(alivePorts)) + " 个（固定高命中端口 + 本轮待扫端口）。" +
		"这些地址来自发现阶段的 DNS 归并，归属请另行核验。"
	if fullCapped > 0 {
		job.Note += " 全端口模式只扫前 " + strconv.Itoa(MAX_ALIVE_HOSTS_FULL) + " 台，其余 " +
			strconv.Itoa(fullCapped) + " 个地址未扫。"
	}
	job.register()
	_ = db.SaveJobStart(ctx, job)
	go RunIPRange(context.Background(), db, job, sid, parsed, mode)
	return job, nil
}

func RunIPRange(ctx context.Context, db Store, job *Job, sid int64, ports []int, mode string) {
	defer func() {
		if r := recover(); r != nil {
			job.mu.Lock()
			job.Status = "error"
			job.Message = "panic: " + strings.TrimSpace(fmt.Sprint(r))
			job.mu.Unlock()
		}
		finish(job)
		_ = db.SaveJobFinish(ctx, job)
	}()
	ips := append([]string{}, job.Targets...)
	threads := job.Threads
	alive := Discover(ctx, db, job, ips, threads)
	job.mu.Lock()
	job.AliveHosts = alive
	job.Targets = alive
	job.mu.Unlock()
	job.SetSummary("alive", len(alive))
	job.SetSummary("hosts", len(alive))
	checked := job.SummaryInt("discovery_checked")
	job.mu.Lock()
	job.DiscoveryChecked = &checked
	job.mu.Unlock()

	if len(alive) == 0 {
		job.AddNote("本轮没有探活到有应答的地址，未做端口扫描。")
		return
	}
	job.SetPhase("端口扫描")
	portSeconds := PORT_SECONDS
	if mode == "full" {
		portSeconds = PORT_SECONDS_FULL
	}
	job.SetDeadline(Now() + portSeconds)
	extraPorts := make([]int, 0, 4)
	job.mu.Lock()
	for _, p := range job.AliveHitPorts {
		if !containsInt(ports, p) {
			extraPorts = append(extraPorts, p)
		}
	}
	job.mu.Unlock()
	if len(extraPorts) > 0 {
		merged := append([]int{}, ports...)
		for _, p := range extraPorts {
			if !containsInt(merged, p) {
				merged = append(merged, p)
			}
		}
		sortByWebRank(merged)
		ports = merged
		job.mu.Lock()
		job.PortCount = len(ports)
		job.mu.Unlock()
		job.SetSummary("ports", len(ports))
		sample := extraPorts
		if len(sample) > 5 {
			sample = sample[:5]
		}
		parts := make([]string, 0, len(sample))
		for _, p := range sample {
			parts = append(parts, strconv.Itoa(p))
		}
		job.AddNote("探活命中的非预设端口 " + strings.Join(parts, "、") + " 已补进本轮扫描。")
	}
	job.ResetProgress(len(alive) * len(ports))

	sortedPorts := append([]int(nil), ports...)
	sortByWebRank(sortedPorts)
	queue := make([]hostPort, 0, len(sortedPorts)*len(alive))
	for _, p := range sortedPorts {
		for _, ip := range alive {
			queue = append(queue, hostPort{host: ip, port: p})
		}
	}
	ips2 := make(map[string]string, len(alive))
	for _, ip := range alive {
		ips2[ip] = ip
	}
	timeout := CONNECT_TIMEOUT
	if mode == "full" {
		timeout = CONNECT_TIMEOUT_FULL
	}
	ua := ScanUA(ctx, db)
	pc := &portCtx{
		ips: ips2, client: newProbeClient(threads, 2.0, 3.0, ua),
		timeout: timeout, checks: checksSet(job.Checks),
	}
	PortPhase(ctx, job, queue, pc, threads)
	pc.client.close()

	job.mu.Lock()
	sort.SliceStable(job.Rows, func(a, b int) bool {
		if job.Rows[a].Asset != job.Rows[b].Asset {
			return job.Rows[a].Asset < job.Rows[b].Asset
		}
		return job.Rows[a].PortNum < job.Rows[b].PortNum
	})
	rows := append([]PortRow{}, job.Rows...)
	job.mu.Unlock()
	job.SetSummary("open", len(rows))
	writes := make([]AssetSetPortWrite, 0, len(rows))
	for _, r := range rows {
		writes = append(writes, AssetSetPortWrite{
			Host: r.Host, Port: r.PortNum, Proto: r.Proto, Service: r.Service,
			Fingerprint: r.Fingerprint, Banner: r.Banner, HTTPStatus: r.Status,
		})
	}
	if n, err := db.AssetSetSavePorts(ctx, sid, writes, job.StartedAt, alive); err == nil {
		job.SetSummary("saved", n)
	} else {
		job.AddNote("端口结果写库失败：" + err.Error())
	}
}

func Discover(ctx context.Context, db Store, job *Job, ips []string, threads int) []string {
	deadline := Now() + DISCOVERY_SECONDS
	probePorts := append([]int{}, DISCOVERY_PORTS...)
	job.mu.Lock()
	if len(job.AlivePorts) > 0 {
		probePorts = append([]int{}, job.AlivePorts...)
	}
	job.mu.Unlock()

	hits := map[string]int{}
	var mu sync.Mutex
	sem := make(chan struct{}, maxIntProbe(1, threads))
	var wg sync.WaitGroup
	stopped := false
	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			if Now() >= deadline {
				mu.Lock()
				stopped = true
				mu.Unlock()
				return
			}
			hit, port, ok := probeAlive(ip, deadline, probePorts)
			mu.Lock()
			job.Bump("discovery_checked", 1, false)
			if ok {
				hits[hit] = port
			}
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	if stopped {
		job.MarkTruncated()
	}
	ordered := make([]string, 0, len(hits))
	aliveMap := make(map[string]int, len(hits))
	for _, ip := range ips {
		if port, ok := hits[ip]; ok {
			ordered = append(ordered, ip)
			aliveMap[ip] = port
			if len(ordered) >= MAX_ALIVE_HOSTS {
				break
			}
		}
	}
	hitPorts := make([]int, 0, 4)
	seenPort := map[int]bool{}
	for _, ip := range ordered {
		p := aliveMap[ip]
		if !seenPort[p] {
			seenPort[p] = true
			hitPorts = append(hitPorts, p)
		}
	}
	sort.Ints(hitPorts)
	job.mu.Lock()
	job.AliveMap = aliveMap
	job.AliveHitPorts = hitPorts
	job.mu.Unlock()
	return ordered
}

func probeAlive(ip string, deadline float64, ports []int) (string, int, bool) {
	for _, port := range ports {
		if Now() >= deadline {
			break
		}
		conn, err := netDial(ip, port, DISCOVERY_TIMEOUT)
		if err != nil {
			continue
		}
		_ = conn.Close()
		return ip, port, true
	}
	return "", 0, false
}

func netDial(ip string, port int, timeout float64) (net.Conn, error) {
	return net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)),
		time.Duration(timeout*float64(time.Second)))
}
