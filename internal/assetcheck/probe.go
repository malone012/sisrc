package assetcheck

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type httpResult struct {
	Status  int
	Headers map[string]string
	Body    string
	CType   string
	Head    string
	Size    int
	Trunc   bool
	Raw     []byte
}

type probeClient struct {
	hc *http.Client
	ua string
}

func newProbeClient(threads int, connectTO, readTO float64, ua string) *probeClient {
	if threads < 1 {
		threads = 1
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(connectTO * float64(time.Second)),
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: time.Duration(connectTO * float64(time.Second)),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		},
		Proxy:                 nil,
		MaxIdleConns:          threads + 8,
		MaxIdleConnsPerHost:   maxIntProbe(4, threads),
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: time.Duration(readTO * float64(time.Second)),
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     false,
	}
	return &probeClient{
		hc: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ua: ua,
	}
}

func maxIntProbe(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (c *probeClient) close() {
	if c != nil && c.hc != nil {
		if tr, ok := c.hc.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func (c *probeClient) do(ctx context.Context, rawURL, accept string, limit int, timeout time.Duration) (*httpResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("Accept", accept)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	res := &httpResult{
		Status:  resp.StatusCode,
		Headers: headerMap(resp.Header),
		CType:   resp.Header.Get("Content-Type"),
	}
	raw, truncated, err := readLimited(resp.Body, limit)
	res.Raw = raw
	res.Body = string(raw)
	res.Trunc = truncated
	res.Head = rawHead(resp)
	cl, _ := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Content-Length")))
	res.Size = cl
	if len(raw) > res.Size {
		res.Size = len(raw)
	}
	if err != nil && len(raw) == 0 {
		return res, err
	}
	return res, nil
}

func readLimited(r io.Reader, limit int) ([]byte, bool, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for len(buf) < limit {
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) >= limit {
				return buf[:limit], true, nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return buf, false, nil
			}
			return buf, false, err
		}
	}
	return buf[:limit], true, nil
}

func headerMap(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	return out
}

func rawHead(resp *http.Response) string {
	ver := resp.Proto
	if ver == "" {
		ver = "HTTP/1.1"
	}
	reason := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
	lines := []string{strings.TrimRight(ver+" "+strconv.Itoa(resp.StatusCode)+" "+reason, " ")}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			lines = append(lines, k+": "+v)
		}
	}
	out := strings.Join(lines, "\r\n")
	if len(out) > RESP_HEAD_MAX {
		out = out[:RESP_HEAD_MAX]
	}
	return out
}

func isTexty(contentType string) bool {
	ctype := strings.ToLower(contentType)
	if ctype == "" {
		return true
	}
	for _, k := range []string{"json", "xml", "html", "javascript", "ecmascript",
		"text/", "x-www-form-urlencoded", "graphql"} {
		if strings.Contains(ctype, k) {
			return true
		}
	}
	return false
}

func wafNote(status int, body string, headers map[string]string) string {
	if status == 0 {
		return ""
	}
	blob := strings.ToLower(clipBytes(body, 4096))
	var hb strings.Builder
	for k, v := range headers {
		hb.WriteString(k)
		hb.WriteString(":")
		hb.WriteString(v)
		hb.WriteString(" ")
	}
	headBlob := strings.ToLower(hb.String())
	if WAF_STATUS[status] {
		for _, sig := range WAF_SIGNATURES {
			if strings.Contains(blob, sig) || strings.Contains(headBlob, sig) {
				return "疑似被 WAF / 防护拦截（" + strconv.Itoa(status) + "，命中「" + sig + "」）"
			}
		}
	}
	for _, sig := range WAF_SIGNATURES {
		if !strings.Contains(blob, sig) {
			continue
		}
		for _, k := range []string{"blocked", "拦截", "denied", "captcha", "验证", "forbidden"} {
			if strings.Contains(blob, k) {
				return "疑似 WAF 拦截页（HTTP " + strconv.Itoa(status) + "，命中「" + sig + "」）"
			}
		}
	}
	return ""
}

func clipBytes(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

type packetData struct {
	RespHead  string  `json:"resp_head"`
	RespBody  string  `json:"resp_body"`
	RespSize  int     `json:"resp_size"`
	RespCtype string  `json:"resp_ctype"`
	RespTrunc int     `json:"resp_truncated"`
	RespAt    float64 `json:"resp_at"`
	Note      string  `json:"note"`
}

func buildPacket(res *httpResult, body []byte, truncated bool) *packetData {
	text := ""
	if isTexty(res.CType) {
		text = string(body)
	}
	total := res.Size
	if len(body) > total {
		total = len(body)
	}
	trunc := 0
	if truncated || total > len(body) {
		trunc = 1
	}
	ctype := res.CType
	if len(ctype) > 160 {
		ctype = ctype[:160]
	}
	return &packetData{
		RespHead:  res.Head,
		RespBody:  text,
		RespSize:  total,
		RespCtype: ctype,
		RespTrunc: trunc,
		RespAt:    Now(),
		Note:      wafNote(res.Status, text, res.Headers),
	}
}

type probeResult struct {
	Status         int
	CType          string
	Sig            string
	Soft           bool
	Packet         *packetData
	RedirectTo     string
	RedirectStatus int
	RDPacket       *packetData
}

type scanCtx struct {
	client       *probeClient
	sem          chan struct{}
	job          *Job
	bodyMu       sync.Mutex
	bodies       map[string]string
	redirectLeft int
	delay        float64
}

func (c *scanCtx) acquire(ctx context.Context) bool {
	if c.sem == nil {
		return true
	}
	select {
	case c.sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *scanCtx) release() {
	if c.sem != nil {
		select {
		case <-c.sem:
		default:
		}
	}
}

// isDocPath 判断这条路径像不像 API 文档（OpenAPI / Swagger / GraphQL）。
// 命中时多读一点正文并尝试展开成接口清单：把文档地址填进字典就能一次拿到全量接口。
func isDocPath(path string) bool {
	low := strings.ToLower(path)
	for _, k := range []string{"api-docs", "openapi", "swagger", "graphql", "api/doc"} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func (c *scanCtx) fetchBody(ctx context.Context, rawURL string, limit int, accept string) (*httpResult, bool) {
	if !c.acquire(ctx) {
		return nil, false
	}
	defer c.release()
	if c.delay > 0 {
		select {
		case <-time.After(time.Duration(c.delay * float64(time.Second))):
		case <-ctx.Done():
			return nil, false
		}
	}
	c.job.Bump("requests", 1, false)
	res, err := c.client.do(ctx, rawURL, accept, limit, probeTimeout(c.client))
	if err != nil && (res == nil || res.Status == 0) {
		return nil, false
	}
	return res, true
}

func probeTimeout(c *probeClient) time.Duration {
	if c == nil || c.hc == nil {
		return 9 * time.Second
	}
	tr, ok := c.hc.Transport.(*http.Transport)
	if !ok {
		return 9 * time.Second
	}
	total := tr.TLSHandshakeTimeout + tr.ResponseHeaderTimeout + 3*time.Second
	if total < 6*time.Second {
		total = 6 * time.Second
	}
	return total
}

func (c *scanCtx) probePath(ctx context.Context, base, path string) probeResult {
	miss := probeResult{}
	full := base + path
	wantDoc := isDocPath(path)
	accept := "application/json,*/*"
	limit := docLimit(wantDoc)
	res, ok := c.fetchBody(ctx, full, limit, accept)
	if !ok || res == nil {
		return miss
	}
	out := probeResult{Status: res.Status, CType: res.CType}
	body := res.Raw
	if wantDoc && res.Status == 200 && len(body) > 0 {
		c.putBody(path, string(clipBytes(string(body), 64*1024)))
	}
	if len(body) > 0 && res.Status < 400 {
		out.Sig = sigOf(body)
	}
	text := string(clipBytes(string(body), 1024))
	out.Soft = res.Status < 400 && strings.Contains(strings.ToLower(res.CType), "html") &&
		Soft404Re.MatchString(text)
	if len(body) > RESP_BODY_MAX {
		out.Packet = buildPacket(res, body[:RESP_BODY_MAX], res.Trunc || len(body) >= limit)
	} else {
		out.Packet = buildPacket(res, body, res.Trunc)
	}
	loc := strings.TrimSpace(res.Headers["location"])
	if REDIRECT_STATUS[res.Status] && loc != "" {
		out.RedirectTo, out.RedirectStatus, out.RDPacket =
			c.followRedirect(ctx, resolveURL(full, loc))
	}
	return out
}

func docLimit(wantDoc bool) int {
	if wantDoc {
		return 64 * 1024
	}
	return RESP_BODY_MAX
}

func sigOf(body []byte) string {
	if len(body) > 1024 {
		body = body[:1024]
	}
	sum := sha1.Sum(body)
	return hex.EncodeToString(sum[:])[:12]
}

var (
	normUUIDRe = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	normHexRe  = regexp.MustCompile(`(?i)\b[0-9a-f]{12,}\b`)
	normNumRe  = regexp.MustCompile(`[0-9]{5,}`)
)

func normSigOf(body []byte) string {
	if len(body) > 1024 {
		body = body[:1024]
	}
	s := string(body)
	s = normUUIDRe.ReplaceAllString(s, "<uuid>")
	s = normHexRe.ReplaceAllString(s, "<hex>")
	s = normNumRe.ReplaceAllString(s, "<num>")
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

type respSig struct {
	raw  string
	norm string
}

func respSigOf(body []byte) respSig {
	return respSig{raw: sigOf(body), norm: normSigOf(body)}
}

func sigMatch(a, b respSig) bool {
	if a.raw == "" || b.raw == "" {
		return false
	}
	return a.raw == b.raw || a.norm == b.norm
}

func (c *scanCtx) followRedirect(ctx context.Context, start string) (string, int, *packetData) {
	seen := map[string]bool{start: true}
	cur := start
	for i := 0; i < MAX_REDIRECT_HOPS; i++ {
		if c.redirectLeft <= 0 {
			return cur, 0, nil
		}
		c.redirectLeft--
		res, ok := c.fetchBody(ctx, cur, RESP_BODY_MAX, "text/html,*/*")
		if !ok || res == nil {
			return cur, 0, nil
		}
		loc := strings.TrimSpace(res.Headers["location"])
		if !REDIRECT_STATUS[res.Status] || loc == "" {
			body := res.Raw
			if len(body) > RESP_BODY_MAX {
				body = body[:RESP_BODY_MAX]
			}
			return cur, res.Status, buildPacket(res, body, res.Trunc)
		}
		nxt := resolveURL(cur, loc)
		if seen[nxt] {
			return nxt, res.Status, nil
		}
		seen[nxt] = true
		cur = nxt
	}
	return cur, 0, nil
}

func resolveURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

func (r probeResult) resExtra(secretsJSON string) map[string]any {
	extra := map[string]any{}
	if r.Packet != nil {
		extra["resp_head"] = r.Packet.RespHead
		extra["resp_body"] = r.Packet.RespBody
		extra["resp_size"] = r.Packet.RespSize
		extra["resp_ctype"] = r.Packet.RespCtype
		extra["resp_truncated"] = r.Packet.RespTrunc
		extra["resp_at"] = r.Packet.RespAt
		extra["note"] = r.Packet.Note
	}
	to := r.RedirectTo
	if len(to) > 600 {
		to = to[:600]
	}
	extra["redirect_to"] = to
	extra["redirect_status"] = r.RedirectStatus
	if secretsJSON != "" {
		extra["secrets_json"] = secretsJSON
		extra["secrets_at"] = Now()
	}
	if rd := r.RDPacket; rd != nil {
		extra["rd_head"] = rd.RespHead
		extra["rd_body"] = rd.RespBody
		extra["rd_size"] = rd.RespSize
		ctype := rd.RespCtype
		if len(ctype) > 160 {
			ctype = ctype[:160]
		}
		extra["rd_ctype"] = ctype
		if rd.RespTrunc != 0 {
			extra["rd_truncated"] = 1
		} else {
			extra["rd_truncated"] = 0
		}
		extra["rd_at"] = rd.RespAt
	}
	return extra
}
