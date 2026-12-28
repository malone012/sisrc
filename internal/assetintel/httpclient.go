package assetintel

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

const extMaxBody = 2 << 20

const extRedirects = 5

var extClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   6 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		},
		DisableKeepAlives:   false,
		MaxIdleConns:        ExtConcurrency * 4,
		MaxIdleConnsPerHost: ExtConcurrency,
		MaxConnsPerHost:     ExtConcurrency,
		IdleConnTimeout:     60 * time.Second,
	},
	CheckRedirect: func(req *http.Request, earlier []*http.Request) error {
		if len(earlier) >= extRedirects {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

func FetchExternal(ctx context.Context, rawURL, ua string, timeout time.Duration) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	client := *extClient
	client.Timeout = timeout
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, extMaxBody))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return decodeBody(raw, resp.Header.Get("Content-Type")), resp.StatusCode, nil
}

// FetchExternalWithHeaders 与 FetchExternal 语义一致，额外支持自定义请求头。
// 用于 GitHub 代码检索等需要 Authorization / Accept 头的公开 API。
func FetchExternalWithHeaders(ctx context.Context, rawURL, ua string, header map[string]string, timeout time.Duration) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	client := *extClient
	client.Timeout = timeout
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, extMaxBody))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return decodeBody(raw, resp.Header.Get("Content-Type")), resp.StatusCode, nil
}

func FetchExternalPost(ctx context.Context, rawURL, ua string, header map[string]string, body []byte, timeout time.Duration) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(string(body)))
	if err != nil {
		return "", 0, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	client := *extClient
	client.Timeout = timeout
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, extMaxBody))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return decodeBody(raw, resp.Header.Get("Content-Type")), resp.StatusCode, nil
}

// FetchExternalBytes 抓取原始字节（不做字符集解码），用于 favicon 指纹等二进制内容。
func FetchExternalBytes(ctx context.Context, rawURL, ua string, timeout time.Duration, maxBytes int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept", "image/*,*/*;q=0.8")
	client := *extClient
	client.Timeout = timeout
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return raw, resp.StatusCode, nil
}

func FetchExternalURL(base string, params map[string]string) string {
	if len(params) == 0 {
		return base
	}
	values := url.Values{}
	for k, v := range params {
		values.Set(k, v)
	}
	return base + "?" + values.Encode()
}

func Itoa(n int) string { return strconv.Itoa(n) }

// storeClient uses a Chrome TLS fingerprint for 应用宝 (sj.qq.com), which
// returns HTTP 567 (anti-bot) to Go's default TLS ClientHello. Only the app
// store uses this; other OSINT endpoints stay on the shared extClient.
var storeClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(addr)
			conn := utls.UClient(raw, &utls.Config{
				ServerName:         host,
				InsecureSkipVerify: true,
			}, utls.HelloChrome_Auto)
			if err := conn.Handshake(); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		},
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	},
}

// FetchStoreExternal performs a GET with a browser-like TLS fingerprint.
func FetchStoreExternal(ctx context.Context, rawURL, ua string, timeout time.Duration) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	client := *storeClient
	client.Timeout = timeout
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, extMaxBody))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return decodeBody(raw, resp.Header.Get("Content-Type")), resp.StatusCode, nil
}
