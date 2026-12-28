package assetcheck

import (
	"context"
	"sort"
	"strconv"
	"strings"

)

const MAX_CUSTOM_PORTS = 65535

var PortPresets = func() map[string][]int {
	out := make(map[string][]int, len(portPresetRaw))
	for k, v := range portPresetRaw {
		out[k] = ParsePortSpec(v)
	}
	return out
}()

var PortLegacyModes = map[string]string{"common": "web"}

func PortIsMode(mode string) bool {
	_, ok := PORT_PRESET_CN[mode]
	return ok
}

func ParsePortSpec(text string) []int {
	set := map[int]bool{}
	for _, part := range splitPortSpec(text) {
		if part == "" {
			continue
		}
		if i := strings.Index(part, "-"); i >= 0 {
			a, b := part[:i], part[i+1:]
			lo, errA := strconv.Atoi(a)
			hi, errB := strconv.Atoi(b)
			if errA == nil && errB == nil && isDigits(a) && isDigits(b) {
				if 1 <= lo && lo <= hi && hi <= 65535 {
					top := hi
					if lo+MAX_CUSTOM_PORTS < top {
						top = lo + MAX_CUSTOM_PORTS
					}
					for p := lo; p <= top; p++ {
						set[p] = true
					}
				}
			}
		} else if isDigits(part) {
			p, err := strconv.Atoi(part)
			if err == nil && 1 <= p && p <= 65535 {
				set[p] = true
			}
		}
		if len(set) >= MAX_CUSTOM_PORTS {
			break
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	if len(out) > MAX_CUSTOM_PORTS {
		out = out[:MAX_CUSTOM_PORTS]
	}
	return out
}

func splitPortSpec(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' ||
			r == '\r' || r == '\v' || r == '\f'
	})
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func SpecText(ports []int) string {
	set := map[int]bool{}
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			set[p] = true
		}
	}
	if len(set) == 0 {
		return ""
	}
	nums := make([]int, 0, len(set))
	for p := range set {
		nums = append(nums, p)
	}
	sort.Ints(nums)
	parts := make([]string, 0, len(nums))
	start, prev := nums[0], nums[0]
	for _, p := range nums[1:] {
		if p == prev+1 {
			prev = p
			continue
		}
		parts = append(parts, foldRun(start, prev))
		start, prev = p, p
	}
	parts = append(parts, foldRun(start, prev))
	return strings.Join(parts, ",")
}

func foldRun(a, b int) string {
	if b-a >= 2 {
		return strconv.Itoa(a) + "-" + strconv.Itoa(b)
	}
	if a == b {
		return strconv.Itoa(a)
	}
	return strconv.Itoa(a) + "," + strconv.Itoa(b)
}

func PresetPorts(mode string) []int {
	if p, ok := PortPresets[mode]; ok {
		return append([]int(nil), p...)
	}
	return append([]int(nil), PortPresets["web"]...)
}

func DropPrinterPorts(ports []int) []int {
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if !containsInt(PRINTER_PORTS, p) {
			out = append(out, p)
		}
	}
	return out
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func ParsePorts(mode, custom string, filterPrinter bool) []int {
	mode = LegacyMode(mode)
	var ports []int
	switch mode {
	case "full":
		ports = make([]int, 0, 65535)
		for p := 1; p <= 65535; p++ {
			ports = append(ports, p)
		}
	case "custom":
		ports = ParsePortSpec(custom)
	default:
		ports = PresetPorts(mode)
	}
	if filterPrinter {
		return DropPrinterPorts(ports)
	}
	return ports
}

func LegacyMode(mode string) string {
	if v, ok := PortLegacyModes[mode]; ok {
		return v
	}
	return mode
}

type PortConfig struct {
	Mode          string
	FilterPrinter bool
	CustomText    string
	Custom        []int
}

func ReadPortConfig(ctx context.Context, db Store) PortConfig {
	raw := map[string]string{}
	if db != nil {
		raw = db.Settings(ctx)
	}
	mode := strings.ToLower(strings.TrimSpace(raw["port_mode"]))
	mode = LegacyMode(mode)
	if !PortIsMode(mode) {
		mode = "web"
	}
	customRaw := strings.TrimSpace(raw["port_custom"])
	cfg := PortConfig{
		Mode:          mode,
		FilterPrinter: !isFalsySetting(raw["port_filter_printer"]),
		Custom:        ParsePortSpec(customRaw),
	}
	if customRaw != "" {
		cfg.CustomText = SpecText(cfg.Custom)
	}
	return cfg
}

func isFalsySetting(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return false
	}
	return s == "0" || s == "false" || s == "False"
}

type Threads struct {
	Scan     int `json:"scan_threads"`
	DNS      int `json:"dns_threads"`
	Endpoint int `json:"endpoint_threads"`
}

type threadBound struct {
	lo, hi, def int
}

var threadBounds = map[string]threadBound{
	"scan_threads":     {8, 1024, SCAN_THREADS},
	"dns_threads":      {4, 512, DNS_THREADS},
	"endpoint_threads": {2, 512, ENDPOINT_THREADS},
}

func ReadThreads(ctx context.Context, db Store) Threads {
	raw := map[string]string{}
	if db != nil {
		raw = db.Settings(ctx)
	}
	pick := func(key string) int {
		b := threadBounds[key]
		v := b.def
		if s := strings.TrimSpace(raw[key]); s != "" {
			if f, err := strconv.ParseFloat(s, 64); err == nil {
				v = int(f)
			}
		}
		if v < b.lo {
			return b.lo
		}
		if v > b.hi {
			return b.hi
		}
		return v
	}
	return Threads{
		Scan:     pick("scan_threads"),
		DNS:      pick("dns_threads"),
		Endpoint: pick("endpoint_threads"),
	}
}

// ReadEndpointDict 读「接口路径字典」设置：每行一条路径，「#」开头视为注释。
//
// 默认是空的——不填就一条字典路径都不探，接口只从页面与 JS 里来。
// 填多少探多少（上限 MAX_ENDPOINT_DICT），请求量完全由使用者自己决定。
func ReadEndpointDict(ctx context.Context, db Store) []string {
	if db == nil {
		return nil
	}
	return ParseEndpointDict(db.Settings(ctx)["endpoint_paths"])
}

// ParseEndpointDict 把设置里的多行文本解析成路径清单：
// 去空白与注释、统一补前导 /、丢掉不像路径的行、去重、截到上限。
func ParseEndpointDict(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	out := make([]string, 0, 64)
	seen := map[string]bool{}
	for _, ln := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if i := strings.IndexAny(ln, " \t"); i > 0 {
			// 行尾允许「/admin # 后台」这种注释；中间带空格的一律当脏数据丢掉。
			if rest := strings.TrimSpace(ln[i:]); strings.HasPrefix(rest, "#") {
				ln = strings.TrimSpace(ln[:i])
			} else {
				continue
			}
		}
		if !strings.HasPrefix(ln, "/") {
			ln = "/" + ln
		}
		if strings.HasPrefix(ln, "//") || len(ln) > 160 || strings.ContainsAny(ln, "\"'<>`\\") {
			continue
		}
		if seen[ln] {
			continue
		}
		seen[ln] = true
		out = append(out, ln)
		if len(out) >= MAX_ENDPOINT_DICT {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func ScanUA(ctx context.Context, db Store) string {
	// 与攻击发包共用同一套 UA 字典，按 10 分钟时间片自动轮换。
	return currentUA(ctx, db)
}

func EndpointDelay(ctx context.Context, db Store) float64 {
	if db == nil {
		return 0
	}
	raw := db.Settings(ctx)
	s := strings.TrimSpace(raw["endpoint_delay"])
	if s == "" {
		return 0
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	if f < 0 {
		return 0
	}
	if f > 30 {
		return 30
	}
	return f
}
