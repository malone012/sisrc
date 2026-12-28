package assetcheck

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const PREVIEW_MAX = 200

var SECRET_FIELD_NAMES = regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api[_-]?key|` +
	`access[_-]?key|private[_-]?key|authorization|cookie|session|csrf)`)

var internalNets = []*net.IPNet{
	mustNet("10.0.0.0/8"), mustNet("172.16.0.0/12"), mustNet("192.168.0.0/16"),
	mustNet("169.254.0.0/16"), mustNet("127.0.0.0/8"),
}

func mustNet(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

func isInternalIP(value string) bool {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return false
	}
	for _, n := range internalNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

var (
	secretRulesOnce sync.Once
	secretRulesRe   []*regexp.Regexp
)

func compiledSecretRules() []*regexp.Regexp {
	secretRulesOnce.Do(func() {
		secretRulesRe = make([]*regexp.Regexp, len(secretRules))
		for i, r := range secretRules {
			secretRulesRe[i] = regexp.MustCompile("(?i)" + r.Pattern)
		}
	})
	return secretRulesRe
}

func preview(raw string) string {
	s := strings.TrimSpace(raw)
	if runes := []rune(s); len(runes) > PREVIEW_MAX {
		return string(runes[:PREVIEW_MAX]) + "…"
	}
	return s
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func scanSecrets(body, contentType string) []map[string]any {
	if body == "" {
		return nil
	}
	findings := scanSecretText(body)
	ctype := strings.ToLower(contentType)
	trimmed := strings.TrimLeft(body, " \t\r\n")
	if strings.Contains(ctype, "json") || strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[") {
		findings = append(findings, scanSecretJSON(body)...)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		si, _ := findings[i]["start"].(int)
		sj, _ := findings[j]["start"].(int)
		if (si < 0) != (sj < 0) {
			return sj < 0
		}
		return si < sj
	})
	out := make([]map[string]any, 0, len(findings))
	seen := map[string]bool{}
	for _, f := range findings {
		h, _ := f["match_hash"].(string)
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, f)
		if len(out) >= 400 {
			break
		}
	}
	return out
}

func scanSecretText(text string) []map[string]any {
	if text == "" {
		return nil
	}
	res := compiledSecretRules()
	out := make([]map[string]any, 0, 8)
	seen := map[string]bool{}
	for i, rule := range secretRules {
		re := res[i]
		idx := re.FindAllStringSubmatchIndex(text, -1)
		if len(idx) == 0 {
			continue
		}
		group := re.SubexpIndex("v")
		for _, m := range idx {
			var raw string
			if group >= 0 && 2*group+1 < len(m) && m[2*group] >= 0 {
				raw = text[m[2*group]:m[2*group+1]]
			} else {
				raw = text[m[0]:m[1]]
			}
			start, end := m[0], m[1]
			if rule.DigitBound {
				if start > 0 && isDigitByte(text[start-1]) {
					continue
				}
				if end < len(text) && isDigitByte(text[end]) {
					continue
				}
			}
			raw = strings.Trim(raw, " \t\r\n\"'")
			if raw == "" {
				continue
			}
			key, label, cat := rule.Key, rule.Label, rule.Category
			confidence := "suspect"
			if rule.Strong {
				confidence = "confirmed"
			}
			if key == "public_ip" {
				if isInternalIP(raw) {
					key, label, confidence = "internal_ip", "内网 IP", "confirmed"
				} else {
					confidence = "suspect"
				}
			}
			sig := hashOf(key + "|" + raw)
			if seen[sig] {
				continue
			}
			seen[sig] = true
			out = append(out, map[string]any{
				"key": key, "category": cat, "category_cn": secretCategoryCN(cat),
				"label": label, "preview": preview(raw),
				"start": start, "end": end,
				"match_hash": sig, "confidence": confidence,
			})
			if len(out) >= 300 {
				return out
			}
		}
	}
	return out
}

func secretCategoryCN(cat string) string {
	if v, ok := SECRET_CATEGORIES[cat]; ok {
		return v
	}
	return cat
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

func scanSecretJSON(text string) []map[string]any {
	root, ok := parseJSONOrdered(text)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, 4)
	var walk func(node *jsonNode, path string)
	walk = func(node *jsonNode, path string) {
		switch node.kind {
		case jsonObject:
			for i, k := range node.keys {
				child := node.vals[i]
				childPath := k
				if path != "" {
					childPath = path + "." + k
				}
				if SECRET_FIELD_NAMES.MatchString(k) && child.hasValue() {
					raw := child.text()
					sig := hashOf("sensitive_field|" + childPath + "|" + raw)
					label := "敏感字段 " + childPath
					if runes := []rune(label); len(runes) > 80 {
						label = string(runes[:80])
					}
					out = append(out, map[string]any{
						"key": "sensitive_field", "category": "credential",
						"category_cn": secretCategoryCN("credential"),
						"label":       label, "preview": preview(raw),
						"start": -1, "end": -1,
						"match_hash": sig, "confidence": "confirmed",
					})
				} else {
					walk(child, childPath)
				}
			}
		case jsonArray:
			for i, child := range node.vals {
				walk(child, path+"["+strconv.Itoa(i)+"]")
			}
		}
	}
	walk(root, "")
	if len(out) > 300 {
		out = out[:300]
	}
	return out
}

type jsonKind int

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonObject
	jsonArray
)

type jsonNode struct {
	kind jsonKind
	str  string
	keys []string
	vals []*jsonNode
}

func (n *jsonNode) hasValue() bool {
	switch n.kind {
	case jsonNull:
		return false
	case jsonString:
		return n.str != ""
	case jsonArray, jsonObject:
		return len(n.vals) > 0
	}
	return true
}

func (n *jsonNode) text() string {
	if n.kind == jsonString {
		return n.str
	}
	return n.dump()
}

func (n *jsonNode) dump() string {
	switch n.kind {
	case jsonNull:
		return "null"
	case jsonBool, jsonNumber:
		return n.str
	case jsonString:
		return pyJSONString(n.str)
	case jsonArray:
		parts := make([]string, 0, len(n.vals))
		for _, v := range n.vals {
			parts = append(parts, v.dump())
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case jsonObject:
		parts := make([]string, 0, len(n.keys))
		for i, k := range n.keys {
			parts = append(parts, pyJSONString(k)+": "+n.vals[i].dump())
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return "null"
}

func pyJSONString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		case '\b':
			b.WriteString("\\b")
		case '\f':
			b.WriteString("\\f")
		default:
			if r < 0x20 {
				b.WriteString("\\u")
				h := strconv.FormatInt(int64(r), 16)
				for len(h) < 4 {
					h = "0" + h
				}
				b.WriteString(h)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func parseJSONOrdered(text string) (*jsonNode, bool) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	node, err := decodeJSONNode(dec)
	if err != nil {
		return nil, false
	}
	return node, true
}

func decodeJSONNode(dec *json.Decoder) (*jsonNode, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeJSONValue(dec, tok)
}

func decodeJSONValue(dec *json.Decoder, tok json.Token) (*jsonNode, error) {
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			node := &jsonNode{kind: jsonObject}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := kt.(string)
				child, err := decodeJSONNode(dec)
				if err != nil {
					return nil, err
				}
				node.keys = append(node.keys, key)
				node.vals = append(node.vals, child)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return node, nil
		case '[':
			node := &jsonNode{kind: jsonArray}
			for dec.More() {
				child, err := decodeJSONNode(dec)
				if err != nil {
					return nil, err
				}
				node.vals = append(node.vals, child)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return node, nil
		}
		return &jsonNode{kind: jsonNull}, nil
	case string:
		return &jsonNode{kind: jsonString, str: v}, nil
	case json.Number:
		return &jsonNode{kind: jsonNumber, str: v.String()}, nil
	case bool:
		if v {
			return &jsonNode{kind: jsonBool, str: "true"}, nil
		}
		return &jsonNode{kind: jsonBool, str: "false"}, nil
	}
	return &jsonNode{kind: jsonNull}, nil
}

func randToken(n int) string {
	buf := make([]byte, (n+1)/2)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(int64(Now()*1e6), 16)
	}
	s := hex.EncodeToString(buf)
	if len(s) > n {
		s = s[:n]
	}
	return s
}
