package assetcheck

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type portCtx struct {
	ips     map[string]string
	client  *probeClient
	timeout float64
	checks  map[string]bool
}

func PortPhase(ctx context.Context, job *Job, pairs []hostPort, pc *portCtx, threads int) {
	if threads < 1 {
		threads = 1
	}
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup
	stopped := false
	skipped := 0
	for i, p := range pairs {
		if stopped || job.InDeadline() {
			stopped = true
			skipped = len(pairs) - i
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(p hostPort) {
			defer wg.Done()
			defer func() { <-sem }()
			probeTask(ctx, job, p.host, p.port, pc)
		}(p)
	}
	wg.Wait()
	if skipped > 0 {
		job.MarkTruncated()
		job.Bump("skipped", skipped, true)
	}
}

type hostPort struct {
	host string
	port int
}

func probeTask(ctx context.Context, job *Job, host string, port int, pc *portCtx) {
	ok := true
	func() {
		defer func() {
			if r := recover(); r != nil {
				ok = false
			}
		}()
		if job.InDeadline() {
			job.MarkTruncated()
			ok = false
			return
		}
		job.BumpProbed()
		probeOne(ctx, job, host, port, pc)
	}()
	if ok {
		job.Bump("", 1, true)
	} else {
		job.Bump("skipped", 1, true)
	}
}

func probeOne(ctx context.Context, job *Job, host string, port int, pc *portCtx) {
	ip := pc.ips[host]
	wantService := pc.checks["service"]
	wantFP := pc.checks["fingerprint"]
	wantHTTP := wantService || wantFP || pc.checks["endpoints"]

	var banner, body string
	headers := map[string]string{}
	status := 0
	httpOK := false
	tlsUsed := false

	if WEB_PORTS[port] && wantHTTP {
		order := []bool{false, true}
		if TLS_PORTS[port] {
			order = []bool{true, false}
		}
		for _, tls := range order {
			res := httpProbe(ctx, job, pc, host, port, tls)
			if res == nil || res.Status == 0 {
				continue
			}
			status, headers, body = res.Status, res.Headers, res.Body
			httpOK, tlsUsed = true, tls
			break
		}
	}

	if !httpOK {
		b, connected := tcpBanner(ip, port, pc.timeout)
		if !connected {
			return
		}
		banner = b
		if wantHTTP && banner == "" {
			for _, tls := range []bool{false, true} {
				res := httpProbe(ctx, job, pc, host, port, tls)
				if res == nil || res.Status == 0 {
					continue
				}
				status, headers, body = res.Status, res.Headers, res.Body
				httpOK, tlsUsed = true, tls
				break
			}
		}
	}

	title := Title(body)
	svc := "TCP 服务"
	if wantService {
		svc = serviceOf(port, banner, headers, httpOK)
	} else if name, ok := PORT_SERVICES[port]; ok {
		svc = name
	}
	fp := "未启用"
	if wantFP {
		fp = Fingerprint(banner, headers, title, body)
	}
	proto := "TCP"
	if httpOK {
		if tlsUsed {
			proto = "HTTPS"
		} else {
			proto = "HTTP"
		}
	}
	job.AddRow(PortRow{
		Asset:       host,
		Port:        strconv.Itoa(port) + "/" + proto + " · " + svc,
		Fingerprint: fp,
		Host:        host,
		PortNum:     port,
		Proto:       proto,
		Service:     svc,
		Status:      status,
		Banner:      Clean(banner, 80),
		Source:      "portscan",
	})
}

func tcpBanner(ip string, port int, timeout float64) (string, bool) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(timeout*float64(time.Second)))
	if err != nil {
		return "", false
	}
	defer func() {
		_ = conn.Close()
	}()
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(BANNER_TIMEOUT * float64(time.Second))))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if n > 0 {
		return string(buf[:n]), true
	}
	_ = err
	return "", true
}

func httpProbe(ctx context.Context, job *Job, pc *portCtx, host string, port int, tls bool) *httpResult {
	scheme := "http"
	if tls {
		scheme = "https"
	}
	rawURL := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
	job.Bump("requests", 1, false)
	res, err := pc.client.do(ctx, rawURL, "*/*", MAX_BODY, probeTimeout(pc.client))
	if err != nil && (res == nil || res.Status == 0) {
		return nil
	}
	return res
}

func serviceOf(port int, banner string, headers map[string]string, httpOK bool) string {
	if httpOK {
		var b strings.Builder
		b.WriteString(banner)
		b.WriteString(" ")
		for k, v := range headers {
			b.WriteString(k)
			b.WriteString(":")
			b.WriteString(v)
			b.WriteString(" ")
		}
		blob := strings.ToLower(b.String())
		for _, k := range []string{"actuator", "swagger", "application/json", "graphql"} {
			if strings.Contains(blob, k) {
				return "API 服务"
			}
		}
		for _, k := range []string{"jenkins", "gitlab", "grafana", "kibana"} {
			if strings.Contains(blob, k) {
				return "运维平台"
			}
		}
		return "Web 服务"
	}
	b := strings.ToLower(banner)
	switch {
	case strings.Contains(b, "ssh"):
		return "SSH"
	case strings.Contains(b, "ftp"):
		return "FTP"
	case strings.Contains(b, "smtp") || strings.Contains(b, "mail"):
		return "邮件服务"
	case strings.Contains(b, "mysql") || strings.Contains(b, "mariadb"):
		return "MySQL"
	case strings.Contains(b, "redis"):
		return "Redis"
	case strings.Contains(b, "http/"):
		return "Web 服务"
	}
	if name, ok := PORT_SERVICES[port]; ok {
		return name
	}
	return "TCP 服务"
}

func baseURL(host string, port int, proto string) string {
	scheme := "http"
	if strings.EqualFold(proto, "HTTPS") {
		scheme = "https"
	}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}
