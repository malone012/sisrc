package assetintel

// LLM-assisted lead generation, ported from AISRC's internal/assetfind.
// Instead of depending on AISRC's bespoke llm package, this version uses the
// same norma llm.Provider SISRC already uses for every agent, injected by the
// server layer. That reuses SISRC's profile config, keys, recorder and breaker.

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

const llmSystem = `你是资产测绘助手。用户给出一个机构/品牌名称和它希望核实的资产类型，
你要给出**可能属于该机构**的公开入口线索，用于后续 DNS 与首页核验。

硬性要求：
1. 只输出 JSON，不要解释、不要 Markdown 代码块。
2. 字段：domains（根域名数组，最多 12 个，只写根域如 example.com）、
   apps（移动应用名称数组，最多 6 个）、accounts（微信公众号名称数组，最多 6 个）、
   miniprograms（小程序名称数组，最多 6 个）、brands（品牌/英文名/拼音数组，最多 8 个）。
3. domains 写法：知名机构给出你确实知道的官方域名；拿不准时给出「品牌英文名或拼音 + .com/.cn」
   的候选形式。这些都会由系统逐个做 DNS 与首页核实，不会被直接采信，所以可以给候选。
4. 实在想不出候选才给空数组；不要为凑数编造与该机构无关的域名。
5. 绝对不要输出你自己、你的开发商、你所属公司或任何大模型/AI 产品的名称与域名
   （例如把你自己、你的模型系列、你的聊天产品当成线索）。用户问的是给定机构，不是你。
   如果除了这些就什么都想不到，就给空数组。
6. 不要输出任何扫描、攻击、绕过建议。`

var (
	fenceHeadRe = regexp.MustCompile("^```[a-zA-Z]*\\s*")
	fenceTailRe = regexp.MustCompile("\\s*```$")
)

// LeadProvider is one usable model injected by the server. Label is used in
// warning messages; Model is the model name called via the provider.
type LeadProvider struct {
	Label    string
	Provider llm.Provider
	Model    string
}

func JSONObject(text string) map[string]any {
	t := strings.TrimSpace(text)
	t = strings.TrimPrefix(t, "\ufeff")
	if t == "" {
		return nil
	}
	t = fenceHeadRe.ReplaceAllString(t, "")
	t = strings.TrimSpace(fenceTailRe.ReplaceAllString(t, ""))
	start := strings.Index(t, "{")
	end := strings.LastIndex(t, "}")
	if start < 0 || end <= start {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(t[start:end+1]), &obj); err != nil {
		return nil
	}
	return obj
}

type Leads struct {
	OK           bool
	Domains      []string
	Apps         []string
	Accounts     []string
	Miniprograms []string
	Brands       []string
}

func (l Leads) Get(key string) []string {
	switch key {
	case "domains":
		return l.Domains
	case "apps":
		return l.Apps
	case "accounts":
		return l.Accounts
	case "miniprograms":
		return l.Miniprograms
	case "brands":
		return l.Brands
	}
	return nil
}

func leadsPrompt(name string, kinds []string, keywords []string) string {
	want := []string{}
	for _, k := range kinds {
		if info, ok := Kinds[k]; ok {
			want = append(want, info.Label)
		}
	}
	wantText := strings.Join(want, "、")
	if wantText == "" {
		wantText = "网站"
	}
	kw := keywords
	if len(kw) > 8 {
		kw = kw[:8]
	}
	return "机构名称：" + name + "\n需要核实的类型：" + wantText + "\n" +
		"已知关键词：" + strings.Join(kw, "、") + "\n请输出 JSON。"
}

func llmLeadsOnce(ctx context.Context, p LeadProvider, prompt string, temp float64) (Leads, string) {
	req := llm.CompletionRequest{
		System:      []string{llmSystem},
		Messages:    []llm.Message{llm.UserText(prompt)},
		MaxTokens:   1200,
		Temperature: &temp,
	}
	msg, _, _, err := p.Provider.Complete(ctx, req)
	if err != nil {
		return Leads{}, "fail:" + err.Error()
	}
	obj := JSONObject(msg.Text())
	if obj == nil {
		zero := 0.0
		retry := llm.CompletionRequest{
			System: []string{llmSystem},
			Messages: []llm.Message{
				llm.UserText(prompt),
				{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("好的。")}},
				llm.UserText("只输出一个 JSON 对象，第一个字符必须是 {，不要任何解释。"),
			},
			MaxTokens:   1200,
			Temperature: &zero,
		}
		msg, _, _, err = p.Provider.Complete(ctx, retry)
		if err != nil {
			return Leads{}, "fail:" + err.Error()
		}
		obj = JSONObject(msg.Text())
	}
	if obj == nil {
		return Leads{}, "not-json"
	}
	return Leads{
		OK:           true,
		Domains:      leadList(obj, "domains"),
		Apps:         leadList(obj, "apps"),
		Accounts:     leadList(obj, "accounts"),
		Miniprograms: leadList(obj, "miniprograms"),
		Brands:       leadList(obj, "brands"),
	}, ""
}

func leadsErrorText(kind string) string {
	switch {
	case kind == "not-json":
		return "AI 返回内容不是 JSON，已忽略（可关闭「用模型补充线索」改用主域）"
	case strings.HasPrefix(kind, "fail:"):
		return "AI 线索补充失败（" + strings.TrimPrefix(kind, "fail:") + "），已退回规则生成"
	}
	return "AI 线索补充失败，已退回规则生成"
}

type leadsVote struct {
	model string
	leads Leads
	kind  string
}

// LLMLeadsFan asks every injected model for leads in parallel and merges their
// answers by majority/consensus. providers may be empty (graceful degrade).
func LLMLeadsFan(ctx context.Context, providers []LeadProvider, name string,
	kinds []string, keywords []string) (Leads, string) {
	if len(providers) == 0 {
		return Leads{}, "未配置模型，已跳过 AI 线索补充（规则生成的域名照常核实）"
	}
	prompt := leadsPrompt(name, kinds, keywords)
	votes := make([]leadsVote, len(providers))
	var wg sync.WaitGroup
	for i := range providers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := providers[i]
			leads, kind := llmLeadsOnce(ctx, p, prompt, 0.1)
			votes[i] = leadsVote{model: p.Label, leads: leads, kind: kind}
		}(i)
	}
	wg.Wait()

	good := make([]leadsVote, 0, len(votes))
	failures := make([]string, 0, len(votes))
	for _, v := range votes {
		if v.kind == "" && v.leads.OK {
			good = append(good, v)
			continue
		}
		failures = append(failures, v.model+"："+leadsErrorText(v.kind))
	}
	if len(good) == 0 {
		return Leads{}, strings.Join(Dedupe(failures), "；")
	}
	if len(good) == 1 {
		return good[0].leads, ""
	}

	domainLists := make([][]string, 0, len(good))
	appLists := make([][]string, 0, len(good))
	acctLists := make([][]string, 0, len(good))
	mpLists := make([][]string, 0, len(good))
	brandLists := make([][]string, 0, len(good))
	for _, v := range good {
		domainLists = append(domainLists, v.leads.Domains)
		appLists = append(appLists, v.leads.Apps)
		acctLists = append(acctLists, v.leads.Accounts)
		mpLists = append(mpLists, v.leads.Miniprograms)
		brandLists = append(brandLists, v.leads.Brands)
	}
	consensus := BuildConsensus(domainLists)
	quorum := len(good)/2 + 1
	out := Leads{
		OK:           true,
		Domains:      consensus.Agreed,
		Apps:         MajorityPreserve(appLists, quorum),
		Accounts:     MajorityPreserve(acctLists, quorum),
		Miniprograms: MajorityPreserve(mpLists, quorum),
		Brands:       MajorityPreserve(brandLists, quorum),
	}
	if len(failures) > 0 {
		return out, "部分模型未返回线索（" + strings.Join(Dedupe(failures), "；") + "），" +
			"本轮按 " + Itoa(len(good)) + " 个模型的交集结论采纳。"
	}
	if consensus.Empty {
		return out, ""
	}
	if consensus.Agreement < 0.5 {
		return out, "本轮 " + Itoa(consensus.Voters) + " 个模型给出的线索分歧较大" +
			"（一致性 " + pct(consensus.Agreement) + "），已退到多数票，建议对这些域名重点核实。"
	}
	return out, ""
}

func LLMLeadsFanStats(voters int) string {
	if voters <= 1 {
		return "单模型"
	}
	return Itoa(voters) + " 模型交叉验证"
}

func MajorityPreserve(lists [][]string, quorum int) []string {
	if len(lists) == 0 {
		return nil
	}
	if quorum < 1 {
		quorum = 1
	}
	count := map[string]int{}
	origin := map[string]string{}
	order := []string{}
	for _, l := range lists {
		inner := map[string]bool{}
		for _, raw := range l {
			t := strings.TrimSpace(raw)
			if t == "" {
				continue
			}
			k := strings.ToLower(t)
			if inner[k] {
				continue
			}
			inner[k] = true
			if _, ok := origin[k]; !ok {
				origin[k] = t
				order = append(order, k)
			}
			count[k]++
		}
	}
	out := []string{}
	for _, k := range order {
		if count[k] >= quorum {
			out = append(out, origin[k])
		}
	}
	return out
}

func pct(v float64) string {
	return strconv.Itoa(int(v*100+0.5)) + "%"
}

func leadList(obj map[string]any, key string) []string {
	raw, ok := obj[key].([]any)
	if !ok {
		return []string{}
	}
	out := []string{}
	for _, v := range raw {
		switch t := v.(type) {
		case string:
			out = append(out, Clean(t, 80))
		case float64:
			out = append(out, Clean(strconv.FormatFloat(t, 'f', -1, 64), 80))
		}
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}
