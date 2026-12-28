package assetcheck

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestParsePortSpecMatchesPython(t *testing.T) {
	cases := []struct {
		in   string
		want []int
	}{
		{"80,443,8000-8010", append([]int{80, 443}, seq(8000, 8010)...)},
		{"80 443;8080\n9000", []int{80, 443, 8080, 9000}},
		{"0,65536,70000", nil},
		{"1-0", nil},
		{"8000-8002", []int{8000, 8001, 8002}},
		{"", nil},
		{"abc,def", nil},
	}
	for _, c := range cases {
		got := ParsePortSpec(c.in)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParsePortSpec(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func seq(a, b int) []int {
	out := make([]int, 0, b-a+1)
	for i := a; i <= b; i++ {
		out = append(out, i)
	}
	return out
}

func TestPortPresetCountsMatchPython(t *testing.T) {
	want := map[string]int{"web": 38, "top100": 100, "top1000": 1005, "rce": 48, "lite": 20}
	for mode, n := range want {
		if got := len(PresetPorts(mode)); got != n {
			t.Errorf("PresetPorts(%q) 有 %d 个端口，Python 版是 %d 个", mode, got, n)
		}
	}
	if got := len(DropPrinterPorts(PresetPorts("web"))); got != 37 {
		t.Errorf("过滤打印机后 Web 预设剩 %d 个，应为 37", got)
	}
}

func TestSpecTextRoundTrip(t *testing.T) {
	cases := []struct{ in, want string }{
		{"80,81,82,83,85", "80-83,85"},
		{"8000-8001", "8000,8001"},
		{"443", "443"},
		{"", ""},
	}
	for _, c := range cases {
		if got := SpecText(ParsePortSpec(c.in)); got != c.want {
			t.Errorf("SpecText(ParsePortSpec(%q)) = %q, want %q", c.in, got, c.want)
		}
	}
	long := SpecText(PresetPorts("top1000"))
	if !reflect.DeepEqual(ParsePortSpec(long), PresetPorts("top1000")) {
		t.Error("Top1000 的折叠文本解析回来后与原清单不一致")
	}
}

func TestRuleHostMatchesPython(t *testing.T) {
	want := map[string]string{
		"https://Example.COM:8443/a/b": "example.com",
		"*.foo.com":                    "foo.com",
		"1.2.3.4:8080":                 "1.2.3.4",
		"navimow app":                  "navimow app",
		"10.0.0.0/30":                  "10.0.0.0",
		"":                             "",
		"*.bar.com.":                   "bar.com",
		"bad_host!":                    "bad_host!",
		"1.2.3.4":                      "1.2.3.4",
	}
	for in, exp := range want {
		if got := RuleHost(in); got != exp {
			t.Errorf("RuleHost(%q) = %q, want %q", in, got, exp)
		}
	}
}

func TestTargetsFromListMatchesPython(t *testing.T) {
	got, dropped := TargetsFromList([]string{
		"https://Example.COM:8443/a", "*.foo.com", "navimow app",
		"1.2.3.4:8080", "10.0.0.0/30", "bad_host!", "",
	}, []string{"extra.com", "9.9.9.9"})
	want := []string{"example.com", "foo.com", "1.2.3.4", "10.0.0.0", "extra.com", "9.9.9.9"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TargetsFromList = %v, want %v", got, want)
	}
	if dropped != 3 {
		t.Errorf("丢弃条数 = %d, want 3", dropped)
	}
}

func TestRootsFromTargets(t *testing.T) {
	got := RootsFromTargets([]string{"https://Example.COM:8443/a", "*.foo.com",
		"navimow app", "1.2.3.4", "10.0.0.0/30"})
	if !reflect.DeepEqual(got, []string{"example.com", "foo.com"}) {
		t.Errorf("RootsFromTargets = %v", got)
	}
}

func TestSegmentIPsMatchesPython(t *testing.T) {
	got := SegmentIPs([]string{"1.2.3.0/30", "5.6.7.8", "8.8.8.8/32", "nope", "1.2.3.0/24"})
	if len(got) != 67 {
		t.Fatalf("SegmentIPs 展开 %d 个地址，Python 版是 67 个", len(got))
	}
	want := []string{"1.2.3.1", "1.2.3.2", "5.6.7.8", "8.8.8.8", "1.2.3.4", "1.2.3.7"}
	if !reflect.DeepEqual(got[:6], want) {
		t.Errorf("前 6 个地址 = %v, want %v", got[:6], want)
	}
}

func TestEPOkMatchesPython(t *testing.T) {
	want := map[string]string{
		"/api/v1/user":          "/api/v1/user",
		"//evil/x":              "",
		"/home":                 "",
		"/favicon.ico":          "",
		"/static/app.js":        "",
		"#frag":                 "",
		"?q=1":                  "",
		"/api/v1/users/1?x=2#y": "/api/v1/users/1",
		"/a/b/c/d/e/f/g/h/i":    "",
		"/APIV2/x":              "/APIV2/x",
		"/":                     "",
		"/api/中文/用户":            "/api/中文/用户",
		"/admin/list":           "/admin/list",
	}
	for in, exp := range want {
		if got := epOK(in); got != exp {
			t.Errorf("epOK(%q) = %q, want %q", in, got, exp)
		}
	}
}

func TestExtractEndpointsMatchesPython(t *testing.T) {
	html := `<html><script src="/static/app.js"></script>` +
		`<script>fetch('/api/v1/users').then(r=>r.json()); axios.get("/rest/user/list");` +
		` var url="/bff/order/1";</script></html>`
	got := ExtractEndpoints(html, 120)
	want := []string{"/api/v1/users", "/rest/user/list", "/bff/order/1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ExtractEndpoints = %v, want %v", got, want)
	}
}

func TestTitleAndCleanMatchesPython(t *testing.T) {
	if got := Title("<html><title>  Hello  <b>World</b>  </title></html>"); got != "Hello World" {
		t.Errorf("Title = %q", got)
	}
	if got := Clean("a\nb\tc   d", 5); got != "a b c…" {
		t.Errorf("Clean = %q, want %q", got, "a b c…")
	}
}

func TestBaseURLMatchesPython(t *testing.T) {
	cases := []struct {
		host  string
		port  int
		proto string
		want  string
	}{
		{"h", 80, "HTTP", "http://h"},
		{"h", 443, "HTTPS", "https://h"},
		{"h", 8008, "HTTPS", "https://h:8008"},
		{"h", 443, "HTTP", "http://h:443"},
	}
	for _, c := range cases {
		if got := baseURL(c.host, c.port, c.proto); got != c.want {
			t.Errorf("baseURL(%q,%d,%q) = %q, want %q", c.host, c.port, c.proto, got, c.want)
		}
	}
}

func TestServiceOfMatchesPython(t *testing.T) {
	cases := []struct {
		port    int
		banner  string
		headers map[string]string
		httpOK  bool
		want    string
	}{
		{22, "SSH-2.0-OpenSSH_8", map[string]string{}, false, "SSH"},
		{9999, "", map[string]string{"server": "Jenkins"}, true, "运维平台"},
		{9999, "", map[string]string{"content-type": "application/json"}, true, "API 服务"},
		{6379, "-ERR unknown", map[string]string{}, false, "Redis"},
		{1234, "", map[string]string{}, false, "TCP 服务"},
	}
	for _, c := range cases {
		if got := serviceOf(c.port, c.banner, c.headers, c.httpOK); got != c.want {
			t.Errorf("serviceOf(%d,%q,%v,%v) = %q, want %q",
				c.port, c.banner, c.headers, c.httpOK, got, c.want)
		}
	}
}

func TestFingerprintMatchesPython(t *testing.T) {
	cases := []struct {
		banner  string
		headers map[string]string
		title   string
		body    string
		want    string
	}{
		{"", map[string]string{"server": "nginx/1.20", "x-powered-by": "PHP/8"},
			"登录", "", "nginx/1.20 · PHP/8 · nginx"},
		{"SSH-2.0-OpenSSH_8.9", map[string]string{}, "", "", "SSH-2.0-OpenSSH_8.9 · OpenSSH"},
		{"", map[string]string{}, "", "", "未识别"},
		{"HTTP/1.1 200", map[string]string{"server": "Apache-Coyote/1.1"},
			"Tomcat Manager", "xxx", "Apache-Coyote/1.1 · HTTP/1.1 200 · Apache"},
	}
	for i, c := range cases {
		got := Fingerprint(c.banner, c.headers, c.title, c.body)
		if got != c.want {
			t.Errorf("case %d: Fingerprint = %q, want %q", i, got, c.want)
		}
	}
}

func TestScanSecretsMatchesPython(t *testing.T) {
	body := "<html><title>Demo</title>\n" +
		`<script>var token="AbCdEf1234567890AbCdEf1234567890"; var api_key: "sk-live-1234567890abcdef";` + "\n" +
		"fetch('/api/v1/users/list')</script>\n" +
		"contact: test@example.com, phone 13812345678, ip 10.1.2.3 and 8.8.8.8\n" +
		"password = \"P@ssw0rd!\"\n</html>"
	got := scanSecrets(body, "text/html")
	if len(got) != 6 {
		t.Fatalf("命中 %d 条，Python 版是 6 条", len(got))
	}
	type brief struct {
		Key, Preview, Confidence string
		Start, End               int
	}
	want := []brief{
		{"api_key", `api_key: "sk-live-1234567890abcdef`, "confirmed", 84, 118},
		{"email", "test@example.com", "confirmed", 167, 183},
		{"phone_cn", "13812345678", "confirmed", 191, 202},
		{"internal_ip", "10.1.2.3", "confirmed", 207, 215},
		{"public_ip", "8.8.8.8", "suspect", 220, 227},
		{"password_field", `password = "P@ssw0rd!`, "confirmed", 228, 249},
	}
	for i, w := range want {
		row := got[i]
		if row["key"] != w.Key || row["preview"] != w.Preview ||
			row["confidence"] != w.Confidence || row["start"] != w.Start || row["end"] != w.End {
			t.Errorf("第 %d 条 = %v, want %+v", i, row, w)
		}
	}
	if got[0]["match_hash"] != "195192f6ecba0aa00d095b82513ae6901bfb2a7b5700ddf35ed752ece5f16c11" {
		t.Errorf("match_hash = %v", got[0]["match_hash"])
	}
}

func TestScanSecretsJSONMatchesPython(t *testing.T) {
	js := `{"data":{"password":"hunter2","list":[{"token":"abc123"}]}}`
	got := scanSecrets(js, "application/json")
	if len(got) != 2 {
		t.Fatalf("JSON 字段命中 %d 条，Python 版是 2 条", len(got))
	}
	if got[0]["label"] != "敏感字段 data.password" ||
		got[1]["label"] != "敏感字段 data.list[0].token" {
		t.Errorf("字段路径 = %v / %v", got[0]["label"], got[1]["label"])
	}
	if got[0]["preview"] != "hunter2" || got[1]["preview"] != "abc123" {
		t.Errorf("preview = %v / %v", got[0]["preview"], got[1]["preview"])
	}
}

func TestScanSecretsSortsJSONLast(t *testing.T) {
	body := `{"password":"hunter2","host":"10.0.0.8","email":"a@b.com"}`
	got := scanSecrets(body, "application/json")
	if len(got) != 3 {
		t.Fatalf("命中 %d 条，Python 版是 3 条", len(got))
	}
	want := []struct {
		key   string
		start int
	}{
		{"internal_ip", 30},
		{"email", 49},
		{"sensitive_field", -1},
	}
	for i, w := range want {
		if got[i]["key"] != w.key || got[i]["start"] != w.start {
			t.Errorf("第 %d 条 = %v/%v, want %v/%v",
				i, got[i]["key"], got[i]["start"], w.key, w.start)
		}
	}
}


func TestJobViewKeys(t *testing.T) {
	job := &Job{
		ID: "abc", Status: "running", Checks: []string{"ports"},
		Targets: []string{"a.com"}, Summary: (&jsonMap{}).Set("hosts", 1),
		ThreadConfig: Threads{Scan: 128, DNS: 64, Endpoint: 16},
	}
	raw, err := json.Marshal(job.View())
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"job_id", "status", "checks", "port_mode", "port_label",
		"port_count", "targets", "total", "done", "started_at", "finished_at",
		"message", "note", "subdomain_skipped", "threads", "thread_config", "phase",
		"do_subdomain", "do_ports", "subdomain_roots", "subdomain_candidates",
		"subdomains", "rows", "summary", "ip_range", "alive_hosts", "segments",
		"discovery_total", "discovery_checked", "alive_ports", "full_capped",
		"discovery_ports"} {
		if _, ok := out[k]; !ok {
			t.Errorf("任务视图缺键 %q", k)
		}
	}
	if out["ip_range"] != nil || out["alive_hosts"] != nil || out["segments"] != nil {
		t.Errorf("域名任务的 IP 段字段应为 null，实际 %v / %v / %v",
			out["ip_range"], out["alive_hosts"], out["segments"])
	}
}

func TestEndpointLimits(t *testing.T) {
	pph, hosts, targets := endpointLimits(map[string]int{"a": 6, "b": 2})
	if pph != 6 || hosts != 2 || targets != 8 {
		t.Errorf("limits = (%d,%d,%d), want (6,2,8)", pph, hosts, targets)
	}
	if pph, _, _ := endpointLimits(map[string]int{"a": 1}); pph != 2 {
		t.Errorf("单端口主机 ports_per_host = %d, want 2", pph)
	}
	big := map[string]int{}
	for i := 0; i < 400; i++ {
		big[string(rune('a'+i%26))+string(rune('a'+i/26))] = 3
	}
	if _, h, _ := endpointLimits(big); h != HARD_CAP_HOSTS {
		t.Errorf("主机数上限 = %d, want %d", h, HARD_CAP_HOSTS)
	}
}

func TestParamProbePath(t *testing.T) {
	cases := map[string]string{
		"/api/user/1":                "",            // 纯静态路径：交给 jsPaths，不重复发
		"/api/user/{id}":             "/api/user/1", // 路径变量填 1
		"/api/user/${userId}/detail": "/api/user/1/detail",
		"/api/order/:orderId/items":  "/api/order/1/items",
		"/api/list?page=&size=10":    "/api/list?page=1&size=10",
		"/api/search?q=${kw}":        "/api/search?q=1",
		"/api/x?":                    "",
		"/static/app.js?v=1":         "",
		"https://other.com/api/y":    "",
		"#frag":                      "",
	}
	for in, exp := range cases {
		if got := paramProbePath(in); got != exp {
			t.Errorf("paramProbePath(%q) = %q, want %q", in, got, exp)
		}
	}
}

func TestJSProbePathsFromJS(t *testing.T) {
	// 注意：Go 里用反引号写 JS 时不能再加 \" 转义，否则正文里多出一个反斜杠，正则会当成普通字符。
	js := `axios.post('/api/order/create?id=&token=${tk}');` +
		`var u = '/api/static/list';` +
		`$.ajax({url:'/rest/v2/query?kw='+k+'&page=1'});`
	got := JSProbePaths(js, 10)
	want := []string{"/api/order/create?id=1&token=1", "/rest/v2/query?kw=1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("JSProbePaths = %v, want %v", got, want)
	}
	if got := JSProbePaths("", 10); got != nil {
		t.Errorf("空正文应返回 nil，实际 %v", got)
	}
}

func TestParseEndpointDict(t *testing.T) {
	in := "# 后台\nadmin\n/admin/  \n/api-docs # 文档\n\n  /admin  \n//evil.com/x\n/a b\n/x\"y\n"
	got := ParseEndpointDict(in)
	want := []string{"/admin", "/admin/", "/api-docs"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseEndpointDict = %v, want %v", got, want)
	}
	if got := ParseEndpointDict("  \n# only comment\n"); got != nil {
		t.Errorf("空字典应返回 nil，实际 %v", got)
	}
	if got := ParseEndpointDict("/a\n/a\n/a"); len(got) != 1 {
		t.Errorf("重复路径应去重，实际 %v", got)
	}
}
