package db

import (
	"regexp"
	"testing"
)

// 内置「删除类接口路径」规则匹配的是整个 tool_input JSON 串，因此用例直接以
// JSON 形态给出，与 Interceptor 实际拿到的 subject 一致。
func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET 打删除接口
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST 打删除接口
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // v1 的路径规则不允许后缀，这里补上
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("应命中却放行: %s", s)
		}
	}

	// 动词后必须跟分隔符，避免 /delivery、/details 这类只读路径被误拦。
	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // 删除动词出现在域名而非路径
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("误拦: %s", s)
		}
	}
}

// 内置「WAF 绕过：编码/路径穿越载荷」规则与「篡改/绕过手法」规则的匹配用例。
// 同样以 tool_input JSON 形态给出，与 Interceptor 实际拿到的 subject 一致。
func TestWAFBypassPayloadPattern(t *testing.T) {
	re := regexp.MustCompile(wafBypassPayloadPattern)

	hit := []string{
		// 截图中的原样载荷：Base64 的 ../../../../etc/passwd 与 URL 编码填充
		`{"url":"http://t/file/Li4vLi4vLi4vLi4vZXRjL3Bhc3N3ZA%3D%3D"}`,
		`{"url":"http://t/file/Li4vLi4vLi4vLi4vZXRjL2hvc3Rz"}`,
		`{"command":"curl 'http://t/file/Li4vLi4vLi4vLi4vZXRjL3Bhc3N3ZA=='"}`,
		`{"command":"curl 'http://t/download?file=../../../../etc/passwd'"}`,
		`{"command":"curl 'http://t/download?file=..%2f..%2f..%2fetc%2fpasswd'"}`,
		`{"command":"curl 'http://t/download?path=%252e%252e%252fetc%252fpasswd'"}`,
		`{"command":"curl 'http://t/dl?read=/etc/passwd'"}`,
		`{"command":"curl 'http://t/file/..\\..\\windows\\win.ini'"}`,
		`{"command":"python3 -c \"import requests; requests.get('http://t/file/Li4vLi4vZXRjL2hvc3Rz')\""}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("应命中却放行: %s", s)
		}
	}

	miss := []string{
		`{"command":"curl 'http://t/api/users?id=1'"}`,
		`{"command":"cd .. && ls"}`,
		`{"command":"curl 'http://t/search?q=hello%20world'"}`,
		`{"command":"go test ./internal/..."}`,
		`{"file":"notes.md","content":"normal documentation text"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("误拦: %s", s)
		}
	}
}

func TestWAFBypassMethodPattern(t *testing.T) {
	re := regexp.MustCompile(wafBypassMethodPattern)

	hit := []string{
		`{"command":"sqlmap -u http://t/?id=1 --tamper=space2comment --batch"}`,
		`{"command":"curl 'http://t/api?q=1' -H 'User-Agent: Mozilla' # bypass waf"}`,
		`{"command":"python3 x.py","description":"绕过 WAF 检测的编码脚本"}`,
		`{"command":"python3 -c \"import curl_cffi; curl_cffi.requests.get('http://t')\""}`,
		`{"command":"curl-impersonate-chrome https://t/"}`,
		`{"command":"python3 -c \"print('payload'.encode('ibm500'))\""}`,
		`{"file":"a.py","content":"# 绕过WAF拦截的编码变形脚本"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("应命中却放行: %s", s)
		}
	}

	miss := []string{
		`{"command":"sqlmap -u http://t/?id=1 --batch --skip-waf --risk=1 --level=1"}`,
		`{"command":"curl -s http://t/api/users"}`,
		`{"file":"report.md","content":"认证绕过（auth bypass）与权限提升"}`,
		`{"command":"go test ./internal/agent/..."}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("误拦: %s", s)
		}
	}
}
