package assetintel

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/transform"

	"github.com/dukeimp/sisrc/internal/assetcheck"
)

func DNSReason(err string) string {
	low := strings.ToLower(err)
	if low == "" {
		return ""
	}
	switch {
	case strings.Contains(low, "nodename"),
		strings.Contains(low, "name or service not known"),
		strings.Contains(low, "no answer"),
		strings.Contains(low, "no such host"):
		return "该域名没有 A 记录"
	case strings.Contains(low, "timeout"), strings.Contains(low, "timed out"):
		return "DNS 查询超时"
	}
	return Clean(err, 70)
}

func NetReason(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "502"), strings.Contains(low, "bad gateway"):
		return "出口网关返回 502（网络出口到该站点不通）"
	case strings.Contains(low, "timed out"), strings.Contains(low, "timeout"),
		strings.Contains(low, "deadline exceeded"):
		return "连接超时（TCP 未在时限内建立）"
	case strings.Contains(low, "certificate"), strings.Contains(low, "ssl"),
		strings.Contains(low, "tls"), strings.Contains(low, "handshake"):
		return "TLS 握手失败（证书或协议不兼容）"
	case strings.Contains(low, "name or service not known"), strings.Contains(low, "nodename"),
		strings.Contains(low, "no such host"),
		strings.Contains(low, "temporary failure in name resolution"):
		return "域名解析失败"
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝（端口未开放）"
	case strings.Contains(low, "reset"), strings.Contains(low, "disconnected"),
		strings.Contains(low, "closed"), strings.Contains(low, "eof"):
		return "连接被对端断开"
	}
	return Clean(text, 70)
}

func FirstPublic(host string) ([]string, string) {
	texts, err := assetcheck.ResolveHostIPs(host)
	reason := DNSReason(err)
	out := []string{}
	for _, text := range texts {
		ip := net.ParseIP(strings.TrimSpace(text))
		if ip == nil {
			continue
		}
		if assetcheck.ClassifyScanIP(ip) != "" {
			continue
		}
		out = append(out, ip.String())
	}
	if len(out) == 0 && reason == "" {
		reason = "解析到私网 / 保留地址，已跳过"
	}
	return out, reason
}

type pinKey struct{}

func withPin(ctx context.Context, ip, sni string) context.Context {
	return context.WithValue(ctx, pinKey{}, [2]string{ip, sni})
}

type Prober struct {
	client *http.Client
	sem    chan struct{}
	proxy  func(*http.Request) (*url.URL, error)
}

func NewProber() *Prober {
	return newProberWithProxy(proxyForRequest)
}

// NewProberWithProxyURL 强制所有对外探测走指定的出口代理（NO_PROXY 命中的
// 本机/内网地址除外）。proxyURL 为空时退回环境变量 / 直连。
// 传入项目 egress.ActiveProxy() 可保证探测与浏览器走同一出口。
func NewProberWithProxyURL(proxyURL string) *Prober {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return NewProber()
	}
	if !strings.Contains(proxyURL, "://") {
		proxyURL = "http://" + proxyURL
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil || parsed.Host == "" {
		return NewProber()
	}
	fixed := func(req *http.Request) (*url.URL, error) {
		if isLocalHostForProxy(req.URL.Hostname()) ||
			proxyBypassed(req.URL.Hostname(), firstSet(os.Getenv("NO_PROXY"), os.Getenv("no_proxy"))) {
			return nil, nil
		}
		return parsed, nil
	}
	return newProberWithProxy(fixed)
}

// newProberWithProxy 允许注入代理决策函数（单测可传 nil 强制直连）。
func newProberWithProxy(proxyFn func(*http.Request) (*url.URL, error)) *Prober {
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		// 走系统/出口代理：浏览器能访问的站点，探测也能经同一出口访问。
		// NO_PROXY（含内网段）自动直连，不影响内网资产。
		// 关键：若请求已 pin 到某个 IP（直连防重绑定模式），强制直连——
		// 否则 Transport 会对改写后的 IP 再做一次代理决策，出现「既 pin IP 又走代理」
		// 的冲突，导致 CONNECT 目标错误。
		Proxy: func(req *http.Request) (*url.URL, error) {
			if pinIP(req.Context()) != "" {
				return nil, nil
			}
			if proxyFn == nil {
				return nil, nil
			}
			return proxyFn(req)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ip := pinIP(ctx); ip != "" {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					port = ""
				}
				if port == "" {
					port = "443"
				}
				addr = net.JoinHostPort(ip, port)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ip := pinIP(ctx)
			sni := pinSNI(ctx)
			if ip != "" {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					port = ""
				}
				if port == "" {
					port = "443"
				}
				addr = net.JoinHostPort(ip, port)
			}
			raw, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host := sni
			if host == "" {
				if h, _, err := net.SplitHostPort(addr); err == nil {
					host = h
				}
			}
			conn := tls.Client(raw, &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS10,
			})
			if err := conn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return conn, nil
		},
		DisableKeepAlives:   false,
		MaxIdleConns:        4 * Concurrency,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     45 * time.Second,
	}
	return &Prober{
		client: &http.Client{
			Transport: transport,
			Timeout:   20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sem:   make(chan struct{}, Concurrency),
		proxy: proxyFn,
	}
}

func (p *Prober) Close() {
	if p == nil || p.client == nil {
		return
	}
	p.client.CloseIdleConnections()
}

func pinIP(ctx context.Context) string {
	if v, ok := ctx.Value(pinKey{}).([2]string); ok {
		return v[0]
	}
	return ""
}

func pinSNI(ctx context.Context) string {
	if v, ok := ctx.Value(pinKey{}).([2]string); ok {
		return v[1]
	}
	return ""
}

func (p *Prober) Follow(ctx context.Context, rawURL, firstHost, firstIP string, note *string) *Page {
	current := rawURL
	for i := 0; i <= MaxHops; i++ {
		u, err := url.Parse(current)
		if err != nil {
			setNote(note, "URL 无法解析")
			return nil
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil
		}
		host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
		if host == "" {
			return nil
		}
		ip := ""
		if host == firstHost {
			ip = firstIP
		}
		// 走代理时域名由代理解析，不需要也不应该依赖本地 DNS 结果；
		// 否则跳转目标在本地解析不出（fake-ip 被过滤）就会被误判不通。
		viaProxy := p.proxyEnabled(host)
		if ip == "" && !viaProxy {
			ips, _ := FirstPublic(host)
			if len(ips) == 0 {
				setNote(note, "跳转到 "+host+" 后解析失败")
				return nil
			}
			ip = ips[0]
		}
		if viaProxy {
			ip = "" // 强制 get() 不 pin、把域名交给代理
		}
		page, err := p.get(ctx, current, host, ip)
		if err != nil {
			setNote(note, NetReason(err))
			return nil
		}
		if page == nil {
			return nil
		}
		if isRedirect(page.Status) {
			if loc := page.Headers["location"]; loc != "" {
				next, err := JoinURLParsed(current, loc)
				if err == nil {
					current = next
					continue
				}
			}
		}
		return page
	}
	return nil
}

func (p *Prober) FetchHome(ctx context.Context, host, ip string, note *string) *Page {
	reasons := []string{}
	for _, scheme := range []string{"https", "http"} {
		one := ""
		page := p.Follow(ctx, scheme+"://"+host+"/", host, ip, &one)
		if page != nil {
			return page
		}
		if one != "" {
			reasons = append(reasons, scheme+": "+one)
		}
	}
	if len(reasons) > 0 {
		setNote(note, strings.Join(Dedupe(reasons), "；"))
	}
	return nil
}

// fetchHomeAcrossIPs 依次尝试多个 IP，返回第一个探活的页面；全部失败时
// 汇总每个 IP 的失败原因。抽成纯函数便于验证「第一个不通就试下一个」。
func fetchHomeAcrossIPs(ips []string, fetch func(ip string) (*Page, string)) (*Page, string) {
	reasons := ""
	for _, ip := range ips {
		page, one := fetch(ip)
		if page != nil {
			return page, ""
		}
		if one != "" {
			if reasons != "" {
				reasons += "；"
			}
			reasons += one
		}
	}
	return nil, reasons
}

func (p *Prober) Probe(ctx context.Context, host string) ProbeRow {
	ips, err := FirstPublic(host)
	row := ProbeRow{Host: host, IPs: ips, Error: err}
	viaProxy := p.proxyEnabled(host)
	// 走代理时域名由代理解析：本地 DNS 拿到 fake-ip（198.18.x.x）会被
	// ClassifyScanIP 判为私网而过滤掉，导致 ips 为空。此时不能提前放弃，
	// 让代理去解析即可——这正是「浏览器能访问但系统判不通」的典型场景。
	if len(ips) == 0 && !viaProxy {
		return row
	}
	note := ""
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		row.Error = "探测已取消"
		return row
	}
	if viaProxy {
		// 代理模式：不 pin IP，域名交给代理解析。本地若有真实 IP 仅作记录。
		row.Page = p.FetchHome(ctx, host, "", &note)
	} else {
		// 直连模式：逐个尝试已解析的公网 IP，第一个不通就换下一个，
		// 避免多 IP 站点因单个地址不可达被误判 dead。
		page, reasons := fetchHomeAcrossIPs(ips, func(ip string) (*Page, string) {
			one := ""
			pg := p.FetchHome(ctx, host, ip, &one)
			return pg, one
		})
		row.Page = page
		note = reasons
	}
	<-p.sem
	if row.Page == nil {
		if note == "" {
			if viaProxy {
				note = "经代理出口仍无 HTTP 响应（请检查出口代理是否可用）"
			} else {
				note = "已解析但 HTTP 无响应"
			}
		}
		row.Error = note
	} else if viaProxy && err != "" {
		// 本地 DNS 不可靠但经代理探测成功：清掉误导性的 DNS 报错。
		row.Error = ""
	}
	return row
}

func (p *Prober) ProbeMany(ctx context.Context, hosts []string, onRow func(ProbeRow)) []ProbeRow {
	out := make([]ProbeRow, len(hosts))
	done := make(chan int, len(hosts))
	for i, h := range hosts {
		go func(i int, h string) {
			out[i] = p.Probe(ctx, h)
			if onRow != nil {
				onRow(out[i])
			}
			done <- i
		}(i, h)
	}
	for range hosts {
		<-done
	}
	return out
}

func (p *Prober) WWWAlt(ctx context.Context, host string, pool *[]ProbeRow) ProbeRow {
	www := "www." + host
	if pool != nil {
		for _, r := range *pool {
			if r.Host == www {
				return r
			}
		}
	}
	alt := p.Probe(ctx, www)
	if pool != nil {
		*pool = append(*pool, alt)
	}
	return alt
}

func (p *Prober) ProbeWithWWW(ctx context.Context, host string, pool *[]ProbeRow) ProbeRow {
	row := p.Probe(ctx, host)
	if row.Page != nil || strings.HasPrefix(host, "www.") {
		return row
	}
	alt := p.WWWAlt(ctx, host, pool)
	if alt.Page != nil {
		alt.Apex = host
		return alt
	}
	return row
}

func (p *Prober) FetchExtra(ctx context.Context, rawURL, host, ip string) *Page {
	note := ""
	return p.Follow(ctx, rawURL, host, ip, &note)
}

func (p *Prober) get(ctx context.Context, rawURL, host, ip string) (*Page, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	// 判断本次请求是否走代理。必须以原始域名判断（NO_PROXY 按域名匹配），
	// 且用同一个函数，保证这里和 Transport.Proxy 的决策一致。
	viaProxy := false
	if p != nil && p.proxy != nil {
		probeReq, e := http.NewRequest(http.MethodGet, rawURL, nil)
		if e == nil {
			if pu, e := p.proxy(probeReq); e == nil && pu != nil {
				viaProxy = true
			}
		}
	}
	connectURL := *u
	reqCtx := ctx
	if viaProxy || ip == "" {
		// 走代理时让代理自己解析域名：不改写 Host 为 IP、不 pin。
		// 否则代理会对 IP 发 CONNECT，Tomcat/Nginx 等虚拟主机按 Host 分发会拿到错误站点；
		// HTTPS 的 CONNECT 目标也应是域名而非 IP。
		reqCtx = ctx
	} else {
		connectURL.Host = ip
		if port := u.Port(); port != "" {
			connectURL.Host = net.JoinHostPort(ip, port)
		}
		reqCtx = withPin(ctx, ip, host) // 直连才 pin，防 DNS 重绑定
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, connectURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	if port := u.Port(); port != "" {
		req.Host = host + ":" + port
	}
	req.Header.Set("User-Agent", UA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.6")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(MaxBody)))
	if err != nil {
		return nil, err
	}
	headers := map[string]string{}
	for k, v := range resp.Header {
		if len(v) > 0 {
			headers[strings.ToLower(k)] = v[0]
		}
	}
	certNames := []string{}
	if resp.TLS != nil {
		for _, cert := range resp.TLS.PeerCertificates {
			for _, name := range cert.DNSNames {
				if h := HostKey(name); HostOK(h) {
					certNames = append(certNames, h)
				}
			}
		}
	}
	html := decodeBody(raw, headers["content-type"])
	return &Page{
		HTML:       html,
		Status:     resp.StatusCode,
		Headers:    headers,
		FinalURL:   rawURL,
		CertNames:  Dedupe(certNames),
		FaviconURL: FaviconFromHTML(html, rawURL),
	}, nil
}

func decodeBody(raw []byte, contentType string) string {
	charset := ""
	if contentType != "" {
		if i := strings.Index(strings.ToLower(contentType), "charset="); i >= 0 {
			charset = strings.Trim(strings.TrimSpace(contentType[i+8:]), `"';`)
		}
	}
	switch strings.ToLower(charset) {
	case "gbk", "gb2312", "gb18030":
		if out, _, err := transform.String(simplifiedchinese.GBK.NewDecoder(), string(raw)); err == nil {
			return out
		}
	case "big5":
		if out, _, err := transform.String(traditionalchinese.Big5.NewDecoder(), string(raw)); err == nil {
			return out
		}
	}
	return strings.ToValidUTF8(string(raw), "")
}

func isRedirect(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

func setNote(note *string, text string) {
	if note != nil && text != "" {
		*note = text
	}
}

func JoinURLParsed(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return b.ResolveReference(r).String(), nil
}

func HostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return HostKey(u.Hostname())
}
