package assetcheck

import (
	"fmt"
	"testing"
)

// 软 404 / WAF 拦截页常常只在正文里塞一个随机 uuid 或时间戳，
// 所以接口扫描用 normSigOf（规范化后哈希）判「同一份响应」，raw 签名只做辅助。
func wafBody(reqID, ts string) string {
	return fmt.Sprintf(`<!DOCTYPE html><html><head><title>访问验证</title></head>`+
		`<body><div id="challenge">请求被拦截，请开启 JavaScript</div>`+
		`<script>var rid="%s";var t=%s;</script></body></html>`, reqID, ts)
}

func TestNormSigOfMergesRandomToken(t *testing.T) {
	a := []byte(wafBody("8f3a2c1e-9b44-4d7a-8c21-0fedcba98765", "1732684800"))
	b := []byte(wafBody("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d", "1732684900"))
	if sigOf(a) == sigOf(b) {
		t.Fatal("测试无效：原签名本应不同（随机 token）")
	}
	if normSigOf(a) != normSigOf(b) {
		t.Fatal("规范化签名应一致：uuid 与长数字都要被替换掉")
	}
}

func TestNormSigOfKeepsRealContent(t *testing.T) {
	a := []byte(`<html><body>Not Found</body></html>`)
	b := []byte(`<html><body>Welcome to nginx</body></html>`)
	if normSigOf(a) == normSigOf(b) {
		t.Fatal("不同正文不应被判为同一份响应")
	}
}
