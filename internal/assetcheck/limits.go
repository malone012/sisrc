package assetcheck

import "regexp"

const (
	MAX_TARGETS      = 64
	MAX_TARGETS_FULL = 4
	MAX_CIDR_IPS     = 32
	MAX_LEDGER_HOSTS = 1000
)

const (
	SCAN_THREADS = 128
	DNS_THREADS  = 64
	// ENDPOINT_THREADS 是「接口」这一步的总并发。原来 16，一条 60 条的字典
	// 要走 4 批、每批一个 RTT，接口一多就明显拖尾；32 起步后大批量目标基本一批打完。
	ENDPOINT_THREADS = 32

	SUBDOMAIN_SECONDS = 45.0
	PORT_SECONDS      = 150.0
	PORT_SECONDS_FULL = 300.0

	MAX_JOBS = 20

	CONNECT_TIMEOUT      = 1.0
	CONNECT_TIMEOUT_FULL = 0.6
	BANNER_TIMEOUT       = 0.6
)

const (
	DISCOVERY_PORTS_MAX           = 16
	DISCOVERY_TIMEOUT             = 0.6
	MAX_DISCOVERY_IPS_PER_SEGMENT = 64
	MAX_DISCOVERY_IPS_TOTAL       = 192
	MAX_ALIVE_HOSTS               = 64
	MAX_ALIVE_HOSTS_FULL          = 4
	DISCOVERY_SECONDS             = 60.0
)

const (
	MAX_SUBDOMAIN_CANDIDATES = 1200
	MAX_SUBDOMAIN_TARGETS    = 40
)

const MAX_BODY = 8192

const (
	MAX_JS_FILES                = 6
	MAX_JS_BYTES                = 256 * 1024
	MAX_HTML_BYTES              = 128 * 1024
	MAX_ENDPOINTS_PER_HOST      = 80
	ENDPOINT_SECONDS            = 120.0
	ENDPOINT_SECONDS_PER_TARGET = 6.0
	ENDPOINT_SECONDS_MAX        = 900.0
	MAX_JS_PROBE                = 30
	// MAX_JS_PARAM_PROBE 每台主机最多实测多少条「带参数 / 带路径变量」的 JS 接口。
	// 路径与参数都来自页面 JS，不是猜的。
	MAX_JS_PARAM_PROBE = 40
	// MAX_ENDPOINT_DICT 「接口路径字典」最多探多少条：字典由用户在设置里填，默认空。
	MAX_ENDPOINT_DICT = 500
)

const (
	RESP_HEAD_MAX = 2048
	RESP_BODY_MAX = 4096
)

const (
	MAX_REDIRECT_HOPS   = 4
	REDIRECT_FOLLOW_MAX = 120
)

const (
	HARD_CAP_HOSTS          = 300
	HARD_CAP_TARGETS        = 600
	HARD_CAP_PORTS_PER_HOST = 20
)

var REDIRECT_STATUS = intSet(301, 302, 303, 307, 308)

var DISCOVERY_PORTS = []int{22, 80, 443, 445, 8080, 8443, 53, 3389}

var EP_HINTS = []string{"api", "rest", "graphql", "v1", "v2", "v3", "admin", "user",
	"login", "auth", "app", "service", "internal", "gateway", "bff", "query",
	"list", "info", "config", "upload", "order", "pay", "token", "menu"}

var EP_SKIP_EXT = []string{".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif",
	".svg", ".ico", ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".map",
	".mp4", ".mp3", ".pdf", ".html", ".htm", ".jsonp"}

var WAF_SIGNATURES = []string{
	"waf", "web application firewall", "firewall", "blocked", "forbidden",
	"access denied", "请求被拦截", "被拦截", "拦截", "防护", "安全验证", "验证码",
	"captcha", "challenge", "cloudflare", "aliyun", "阿里云盾", "安全狗", "云锁",
	"宝塔", "安全大脑", "radware", "imperva", "incapsula", "sucuri", "akamai",
	"jsluid", "yunsuo", "safedog", "baidu cloud waf", "腾讯云waf", "denied",
	"your request", "request was blocked", "please slow down", "too many requests",
	"rate limit", "访问过于频繁", "异常访问",
}

var WAF_STATUS = intSet(403, 406, 412, 429, 501, 503)

var (
	ScriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)

	TitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

	tagRe = regexp.MustCompile(`<[^>]+>`)

	Soft404Re = regexp.MustCompile(`(?i)(404|not\s*found|page\s*not\s*found|` +
		`页面不存在|页面走丢|找不到页面|访问的页面不存在)`)

	hostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?` +
		`(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

	epPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)["'\x60](/(?:api|rest|graphql|openapi|admin|app|bff|` +
			`gateway|service|internal|v\d+)(?:/[\p{L}\p{N}_\-.~%{}$:*]+)+)["'\x60]`),
		// axios.get / axios.post 这类带方法后缀的写法：原式子把「一个字母 + 一个数字」当方法名，
		// 结果 axios.post 永远匹配不上，很多站点的写接口就是这样漏掉的。
		regexp.MustCompile(`(?i)(?:fetch|axios(?:\.\p{L}[\p{L}\p{N}_]*)?|\$\.(?:get|post|ajax|put|delete)|` +
			`XMLHttpRequest\.open)\s*\(\s*(?:["'][A-Z]+["']\s*,\s*)?["'\x60]([^"'\x60\s]{2,140})["'\x60]`),
		regexp.MustCompile(`(?:url|baseURL|baseUrl|api|path|action)\s*[:=]\s*["'\x60](/[^"'\x60\s]{1,140})["'\x60]`),
		regexp.MustCompile(`["'\x60](/[a-zA-Z][\p{L}\p{N}_\-]*(?:/[\p{L}\p{N}_\-.~%{}$:*]+){1,6})["'\x60]`),
	}
)
