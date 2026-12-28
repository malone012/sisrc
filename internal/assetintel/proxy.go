package assetintel

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// proxyForRequest 实现 http.ProxyFromEnvironment 在本场景需要的那部分语义，
// 但每次调用都重新读取环境变量。Go 标准库用 sync.Once 只在首次调用时读环境，
// 而平台的出口代理（egress）可能在进程启动之后才把 HTTP(S)_PROXY 导出——
// 用标准库会导致这种情况下探测依旧直连，正是「浏览器能开、系统判不通」的根因之一。
func proxyForRequest(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	host := req.URL.Hostname()
	if host == "" || isLocalHostForProxy(host) {
		return nil, nil
	}
	raw := ""
	switch strings.ToLower(req.URL.Scheme) {
	case "https":
		raw = firstSet(os.Getenv("HTTPS_PROXY"), os.Getenv("https_proxy"),
			os.Getenv("ALL_PROXY"), os.Getenv("all_proxy"))
	case "http":
		raw = firstSet(os.Getenv("HTTP_PROXY"), os.Getenv("http_proxy"),
			os.Getenv("ALL_PROXY"), os.Getenv("all_proxy"))
	default:
		return nil, nil
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if proxyBypassed(host, firstSet(os.Getenv("NO_PROXY"), os.Getenv("no_proxy"))) {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, err
	}
	return u, nil
}

func firstSet(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func isLocalHostForProxy(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func proxyBypassed(host, noProxy string) bool {
	if strings.TrimSpace(noProxy) == "" {
		return false
	}
	h := strings.ToLower(host)
	for _, part := range strings.Split(noProxy, ",") {
		rule := strings.ToLower(strings.TrimSpace(part))
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		// NO_PROXY 常见通配写法：*.example.com
		if strings.HasPrefix(rule, "*.") {
			suffix := strings.TrimPrefix(rule, "*.")
			if suffix != "" && (h == suffix || strings.HasSuffix(h, "."+suffix)) {
				return true
			}
			continue
		}
		if strings.Contains(rule, ":") && !strings.HasPrefix(rule, "[") {
			if hh, _, err := net.SplitHostPort(rule); err == nil {
				rule = hh
			}
		}
		rule = strings.Trim(strings.TrimPrefix(rule, "."), "[]")
		if rule == "" {
			continue
		}
		if h == rule || strings.HasSuffix(h, "."+rule) {
			return true
		}
	}
	return false
}

// proxyEnabled 判断探测某个 host 时是否会走代理。
func (p *Prober) proxyEnabled(host string) bool {
	if host == "" {
		return false
	}
	target := "https://" + host + "/"
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		target = "https://[" + host + "]/"
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	fn := proxyForRequest
	if p != nil && p.proxy != nil {
		fn = p.proxy
	}
	u, err := fn(req)
	return err == nil && u != nil
}
