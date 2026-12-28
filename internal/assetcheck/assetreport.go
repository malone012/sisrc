package assetcheck

// Adaptation of aisrc/internal/assetreport's two pure functions used by the
// engine's premium-asset filtering.

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	authPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:login|logout|signin|sign-in|sign_up|signup|register|sso|oauth|auth|` +
		`password|reset|verify|session|account|admin|manage|console|dashboard|user|profile)(?:/|$|\.)`)
	dynParamRe = regexp.MustCompile(`(?i)[?&](?:id|uid|user_id|userid|url|redirect|redirect_uri|next|` +
		`page|file|path|target|callback|return|ref|key|token|code|name|q|search)(?:=|&|$)`)
	apiPathRe       = regexp.MustCompile(`(?i)(?:^|/)(?:api(?:/|$)|v1(?:/|$)|v2(?:/|$)|v3(?:/|$)|graphql(?:/|$))`)
	restrictedStatus = map[int]bool{401: true, 403: true, 500: true}
)

func EndpointPriority(path, rawURL string, status int) int {
	if path == "" {
		path = "/"
	}
	if rawURL == "" {
		rawURL = "/"
	}
	if authPathRe.MatchString(path) {
		return 1
	}
	if apiPathRe.MatchString(rawURL) {
		return 3
	}
	if dynParamRe.MatchString(rawURL) {
		return 2
	}
	if restrictedStatus[status] {
		return 4
	}
	return 5
}

func EndpointURL(host, path, proto string, port int) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if path == "" {
		path = "/"
	}
	if host == "" {
		return path
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	scheme := "http"
	if strings.ToUpper(proto) == "HTTPS" {
		scheme = "https"
	}
	if port == 0 || (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return scheme + "://" + host + path
	}
	return scheme + "://" + host + ":" + strconv.Itoa(port) + path
}
