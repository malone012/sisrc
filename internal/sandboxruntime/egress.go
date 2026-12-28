package sandboxruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/honeypot"
	"github.com/dukeimp/sisrc/internal/honeypotrules"
	"github.com/dukeimp/sisrc/internal/sandbox"
)

// EgressConfig binds the controlled egress gateway to the control plane.
type EgressConfig struct {
	Addr         string
	PolicyURL    string
	ReportURL    string
	TokenFile    string
	Protected    []string // CIDRs never reachable from task runners
	TLSCert      string
	TLSKey       string
	TLSClientCA  string
}

// EgressProxy is the audited egress boundary for WSL/Docker task Runners.
type EgressProxy struct {
	Cfg       EgressConfig
	token     string
	transport *http.Transport
	mu        sync.RWMutex
	avoided   map[string]bool
	protected []*net.IPNet
	client    *http.Client
}

func NewEgress(cfg EgressConfig) (*EgressProxy, error) {
	token := ""
	if cfg.TokenFile != "" {
		raw, err := readTokenFile(cfg.TokenFile)
		if err != nil {
			return nil, err
		}
		token = raw
	}
	var protected []*net.IPNet
	for _, cidr := range cfg.Protected {
		_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return nil, err
		}
		protected = append(protected, network)
	}
	clientTransport := &http.Transport{}
	if cfg.TLSCert != "" && cfg.TLSKey != "" && cfg.TLSClientCA != "" {
		tlsCfg, err := LoadClientTLS(cfg.TLSCert, cfg.TLSKey, cfg.TLSClientCA, "")
		if err != nil {
			return nil, err
		}
		clientTransport.TLSClientConfig = tlsCfg
	}
	p := &EgressProxy{
		Cfg: cfg, token: token, avoided: map[string]bool{}, protected: protected,
		transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		client:    &http.Client{Timeout: 8 * time.Second, Transport: clientTransport},
	}
	return p, nil
}

func (p *EgressProxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ready": true, "rules": honeypotrules.Count()})
	})
	mux.HandleFunc("/", p.serveProxy)
	return mux
}

func (p *EgressProxy) protectedHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	for _, network := range p.protected {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *EgressProxy) serveProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	if !r.URL.IsAbs() || r.URL.Hostname() == "" {
		http.Error(w, "absolute HTTP(S) proxy URL required", http.StatusBadRequest)
		return
	}
	host := strings.ToLower(r.URL.Hostname())
	port := requestPort(r.URL)
	target := r.URL.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	if rule, ok := honeypotrules.MatchURL(r.URL.String()); ok {
		log.Printf("[sandbox-egress] blocked precise rule %s for %s", rule.ID, target)
		w.Header().Set(honeypotrules.ProxyRuleBlockingHeader, "blocked")
		http.Error(w, rule.Reason, http.StatusUnavailableForLegalReasons)
		return
	}
	if p.isAvoided(target) {
		w.Header().Set(honeypotrules.ProxyRuleBlockingHeader, "avoided")
		http.Error(w, "target endpoint avoided by anti-honeypot", http.StatusUnavailableForLegalReasons)
		return
	}
	if p.protectedHost(host) {
		http.Error(w, "protected network destination", http.StatusForbidden)
		return
	}
	taskID, _ := strconv.ParseInt(strings.TrimSpace(r.Header.Get("X-Sisrc-Task-ID")), 10, 64)
	upstream := r.Clone(r.Context())
	upstream.RequestURI = ""
	upstream.Header = r.Header.Clone()
	stripProxyHeaders(upstream.Header)
	upstream.Header.Del("X-Sisrc-Task-ID")
	response, err := p.transport.RoundTrip(upstream)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	bodyPrefix, readErr := io.ReadAll(io.LimitReader(response.Body, honeypot.HoneypotBodyScanLimit+1))
	if readErr != nil {
		log.Printf("[sandbox-egress] response sampling failed: %v", readErr)
	}
	signals := honeypot.DetectHTTPHoneypotSignalsForURL(r.URL.String(), response.Header, bodyPrefix)
	if len(signals) > 0 {
		sig := signals[0]
		evidence := honeypot.BoundedHoneypotEvidence(response.StatusCode, response.Header, bodyPrefix)
		evidence.BodyTruncated = evidence.BodyTruncated || readErr != nil
		preview := string(evidence.Body)
		if len(preview) > 512 {
			preview = preview[:512]
		}
		reportErr := p.reportHoneypot(r.Context(), map[string]any{
			"task_id": taskID, "target_url": target, "signal": sig.Signal, "confidence": sig.Confidence,
			"evidence": map[string]any{"status": evidence.Status, "body_preview": preview,
				"body_truncated": evidence.BodyTruncated},
		})
		if sig.Confidence == sandbox.ConfidenceHigh {
			w.Header().Set(honeypotrules.ProxyRuleBlockingHeader, "isolated")
			if reportErr != nil {
				http.Error(w, "target asset isolated by anti-honeypot", http.StatusServiceUnavailable)
			} else {
				http.Error(w, "target asset isolated by anti-honeypot", http.StatusUnavailableForLegalReasons)
			}
			return
		}
		if reportErr != nil {
			log.Printf("[sandbox-egress] report review clue failed: %v", reportErr)
		}
	}
	copyHeaders(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, io.MultiReader(bytes.NewReader(bodyPrefix), response.Body))
}

func (p *EgressProxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitAuthority(r.Host, 443)
	if err != nil {
		http.Error(w, "invalid CONNECT authority", http.StatusBadRequest)
		return
	}
	target := "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	if rule, ok := honeypotrules.MatchHost(host); ok {
		w.Header().Set(honeypotrules.ProxyRuleBlockingHeader, "blocked")
		http.Error(w, rule.Reason, http.StatusUnavailableForLegalReasons)
		return
	}
	if p.isAvoided(target) || p.protectedHost(host) {
		http.Error(w, "destination denied by sandbox egress", http.StatusForbidden)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	upstream, err := p.transport.DialContext(r.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = buffered.WriteString("HTTP/1.1 502 Bad Gateway\r\n\r\n")
		_ = buffered.Flush()
		return
	}
	defer upstream.Close()
	_, _ = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = buffered.Flush()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buffered); closeWrite(upstream); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); closeWrite(client); done <- struct{}{} }()
	<-done
}

func (p *EgressProxy) isAvoided(target string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.avoided[target]
}

func (p *EgressProxy) refreshPolicy(ctx context.Context) {
	if p.Cfg.PolicyURL == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Cfg.PolicyURL, nil)
	if err != nil {
		return
	}
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var payload struct {
		AvoidedEndpoints []string `json:"avoided_endpoints"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return
	}
	next := make(map[string]bool, len(payload.AvoidedEndpoints))
	for _, raw := range payload.AvoidedEndpoints {
		if ep, err := sandbox.ParseEndpoint(raw); err == nil {
			next[ep.Key()] = true
		}
	}
	p.mu.Lock()
	p.avoided = next
	p.mu.Unlock()
}

func (p *EgressProxy) reportHoneypot(ctx context.Context, payload map[string]any) error {
	if p.Cfg.ReportURL == "" {
		return nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Cfg.ReportURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return errors.New("report rejected")
	}
	return nil
}

// StartPolicySync refreshes the avoided endpoint set periodically.
func (p *EgressProxy) StartPolicySync(ctx context.Context) {
	p.refreshPolicy(ctx)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.refreshPolicy(ctx)
			}
		}
	}()
}

func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("empty token file: " + path)
	}
	return token, nil
}

func requestPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		v, _ := strconv.Atoi(p)
		return v
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func splitAuthority(authority string, defaultPort int) (string, int, error) {
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		if strings.Contains(err.Error(), "missing port in address") {
			host, portText = strings.Trim(authority, "[]"), strconv.Itoa(defaultPort)
		} else {
			return "", 0, err
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strings.TrimSpace(host) == "" {
		return "", 0, errors.New("invalid authority")
	}
	return strings.TrimSuffix(host, "."), port, nil
}

func stripProxyHeaders(h http.Header) {
	for _, value := range h.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			h.Del(http.CanonicalHeaderKey(strings.TrimSpace(token)))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Keep-Alive", "Transfer-Encoding", "Upgrade"} {
		h.Del(key)
	}
	StripInternalHeaders(h)
}

func copyHeaders(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
	stripProxyHeaders(dst)
}

func closeWrite(conn net.Conn) {
	if w, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = w.CloseWrite()
	}
}
