package sandboxruntime

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const maxProbeResponseBytes = 8 << 10

// SupportedApplicationProbeProtocols lists the 18 bounded, read-only TCP
// application probe templates (ARTEX-Pro Runner parity).
func SupportedApplicationProbeProtocols() []string {
	return []string{
		"amqp", "dns", "ftp", "http", "kafka", "ldap", "memcached", "mongodb",
		"mssql", "mqtt", "postgresql", "rdp", "redis", "smb", "smtp", "ssh",
		"telnet", "tls",
	}
}

type ProbeTiming struct {
	ConnectMS int64 `json:"connect_ms"`
	ReadMS    int64 `json:"read_ms"`
	TotalMS   int64 `json:"total_ms"`
}

type ProbeTLSInfo struct {
	Version           string   `json:"version"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
	ALPN              string   `json:"alpn,omitempty"`
	Subject           string   `json:"subject,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	DNSNames          []string `json:"dns_names,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint,omitempty"`
}

type ProbeRequest struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

type ProbeResult struct {
	Protocol  string       `json:"protocol"`
	Data      []byte       `json:"data,omitempty"`
	Truncated bool         `json:"truncated,omitempty"`
	TLS       *ProbeTLSInfo `json:"tls,omitempty"`
	Timing    ProbeTiming  `json:"timing"`
	Error     string       `json:"error,omitempty"`
}

func validProbeProtocol(p string) bool {
	for _, supported := range SupportedApplicationProbeProtocols() {
		if p == supported {
			return true
		}
	}
	return false
}

// ProbeTCP performs one bounded, read-only observation of a TCP service.
// It never sends exploit payloads or mutates target state.
func ProbeTCP(ctx context.Context, req ProbeRequest) ProbeResult {
	started := time.Now()
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	if protocol == "" {
		protocol = "banner"
	} else if !validProbeProtocol(protocol) {
		return ProbeResult{Protocol: protocol, Error: "unsupported probe protocol"}
	}
	if req.Port < 1 || req.Port > 65535 {
		return ProbeResult{Protocol: protocol, Error: "invalid port"}
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if timeout > 8*time.Second {
		timeout = 8 * time.Second
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(deadlineCtx, "tcp", net.JoinHostPort(req.Host, strconv.Itoa(req.Port)))
	if err != nil {
		return ProbeResult{Protocol: protocol, Timing: ProbeTiming{TotalMS: time.Since(started).Milliseconds()}, Error: err.Error()}
	}
	defer conn.Close()
	connected := time.Since(started).Milliseconds()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	readStart := time.Now()
	result := ProbeResult{Protocol: protocol, Timing: ProbeTiming{ConnectMS: connected}}
	switch protocol {
	case "tls":
		result.TLS = probeTLSConn(deadlineCtx, conn, req.Host)
	case "http":
		_, _ = conn.Write([]byte("HEAD / HTTP/1.1\r\nHost: " + req.Host + "\r\nConnection: close\r\n\r\n"))
		result.Data, result.Truncated = readBounded(conn)
	case "banner", "ssh", "smtp", "ftp", "telnet":
		result.Data, result.Truncated = readBounded(conn)
	default:
		payload, ok := applicationProbeTemplate(protocol)
		if !ok {
			result.Error = "protocol template unavailable"
		} else {
			_, _ = conn.Write(payload)
			result.Data, result.Truncated = readBounded(conn)
		}
	}
	result.Timing.ReadMS = time.Since(readStart).Milliseconds()
	result.Timing.TotalMS = time.Since(started).Milliseconds()
	return result
}

func readBounded(conn net.Conn) ([]byte, bool) {
	buf, err := io.ReadAll(io.LimitReader(conn, maxProbeResponseBytes+1))
	if err != nil && len(buf) == 0 {
		return nil, false
	}
	if len(buf) > maxProbeResponseBytes {
		return buf[:maxProbeResponseBytes], true
	}
	return buf, false
}

func applicationProbeTemplate(protocol string) ([]byte, bool) {
	switch protocol {
	case "redis":
		return []byte("*1\r\n$4\r\nPING\r\n"), true
	case "memcached":
		return []byte("version\r\n"), true
	case "postgresql":
		return []byte{0, 0, 0, 8, 4, 210, 22, 47}, true
	case "kafka":
		return []byte{0, 0, 0, 10, 0, 18, 0, 0, 0, 1, 0, 0}, true
	case "amqp":
		return []byte("AMQP\x00\x01\x00\x00"), true
	case "mqtt":
		return []byte{0x10, 0x0c, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x01, 0x00, 0x01, 'p'}, true
	case "ldap":
		return []byte{0x30, 0x25, 0x02, 0x01, 0x01, 0x63, 0x20, 0x04, 0x00, 0x0a, 0x01, 0x00,
			0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
			0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's', 0x30, 0x00}, true
	case "mssql":
		return []byte{0x12, 0x01, 0x00, 0x16, 0x00, 0x00, 0x01, 0x00,
			0x00, 0x00, 0x06, 0x01, 0x00, 0x0c, 0xff,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, true
	case "dns":
		query := []byte{0x41, 0x52, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
			7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0, 0, 16, 0, 3}
		return append([]byte{byte(len(query) >> 8), byte(len(query))}, query...), true
	case "mongodb":
		bson := []byte{35, 0, 0, 0, 0x01, 'h', 'e', 'l', 'l', 'o', 0,
			0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 0x02, '$', 'd', 'b', 0,
			6, 0, 0, 0, 'a', 'd', 'm', 'i', 'n', 0, 0}
		body := make([]byte, 5+len(bson))
		body[4] = 0
		copy(body[5:], bson)
		request := make([]byte, 16+len(body))
		binary.LittleEndian.PutUint32(request[0:4], uint32(len(request)))
		binary.LittleEndian.PutUint32(request[4:8], 1)
		binary.LittleEndian.PutUint32(request[8:12], 0)
		binary.LittleEndian.PutUint32(request[12:16], 2013)
		copy(request[16:], body)
		return request, true
	case "rdp":
		return []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00}, true
	case "smb":
		return []byte{0x00, 0x00, 0x00, 0x68, 0xfe, 'S', 'M', 'B', 0x40, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, true
	}
	return nil, false
}

func probeTLSConn(ctx context.Context, conn net.Conn, host string) *ProbeTLSInfo {
	tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS10, ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // certificate is evidence, not trust
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil
	}
	state := tlsConn.ConnectionState()
	info := &ProbeTLSInfo{Version: tlsVersion(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite), ALPN: state.NegotiatedProtocol}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		digest := sha256.Sum256(cert.Raw)
		info.Subject, info.Issuer = cert.Subject.String(), cert.Issuer.String()
		info.DNSNames = append([]string(nil), cert.DNSNames...)
		info.SHA256Fingerprint = hex.EncodeToString(digest[:])
	}
	return info
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return "unknown"
}
