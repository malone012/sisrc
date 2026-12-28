// Package scenario 定义任务的「测试场景」。
//
// 场景是任务上的显式字段，用来区分挖洞运行时该装载哪些能力：
//  1. worker / planner 的工具集裁剪（agent.DropScenarioTools / workerDefaultTools）
//  2. 运行时行为分支（如 WAF 预检只在有真实 Web 目标的场景执行）
//  3. 接口校验与任务展示（创建 / 修改时拒绝未知场景）
//
// 与 aisrc 不同，SISRC 的提示词由项目自行维护，场景不会改写或注入任何提示词。
package scenario

import "strings"

// Mode 是任务的测试场景。
type Mode string

const (
	// ModeSRC 漏洞挖掘：以 Web 业务功能面为对象，接口化 → 鉴权矩阵 → 业务逻辑 → 利用链。
	// 也是历史任务的默认值（tasks.mode 的列默认就是 'src'）。
	ModeSRC Mode = "src"
	// ModePentest 外网渗透：以主机/端口/服务/入口为对象，存活 → 指纹 → 弱口令 → 已知漏洞 → 影响验证。
	ModePentest Mode = "pentest"
	// ModeIntranet 内网渗透：以授权内网网段的资产与服务为对象，可达 → 服务面 → 未授权/默认配置 → 影响验证。
	ModeIntranet Mode = "intranet"
	// ModeAudit 源码审计：以源码仓库/代码包/还原出的 bundle 为对象，入口点 → 污点追踪 → 可复现验证。
	ModeAudit Mode = "audit"
	// ModeHighRisk 高危专项：只打能直接拿权限/拿数据的高危类型，快速确认到 PoC。
	ModeHighRisk Mode = "highrisk"
	// ModeMobile 移动端：App / 小程序 / 设备，包 → 流量 → 接口还原 → 服务端鉴权。
	ModeMobile Mode = "mobile"
	// ModeAI 自主规划（原 AI 应用）：固定问答 / RAG / Agent，先判型再按判型选主攻面。
	ModeAI Mode = "ai"
)

var all = []Mode{ModeSRC, ModePentest, ModeIntranet, ModeAudit, ModeHighRisk, ModeMobile, ModeAI}

// All 返回全部场景，顺序即界面展示顺序（默认值在最前）。
func All() []Mode { return append([]Mode(nil), all...) }

// NameList 返回场景名的可读列表，用于接口错误提示与文档，
// 新增场景时不必再到各处手改文案。
func NameList() string {
	names := make([]string, 0, len(all))
	for _, m := range all {
		names = append(names, string(m))
	}
	return strings.Join(names, " / ")
}

// lookup 把字符串归一成场景，并回报它是否是受支持的名字。
func lookup(s string) (Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "src", "vuln", "web", "漏洞挖掘":
		return ModeSRC, true
	case "pentest", "web-pentest", "webtest", "external", "外网渗透":
		return ModePentest, true
	case "intranet", "internal", "inner", "内网", "内网渗透":
		return ModeIntranet, true
	case "audit", "code-audit", "codeaudit", "sast", "源码审计", "代码审计":
		return ModeAudit, true
	case "highrisk", "high-risk", "critical", "高危", "高危专项":
		return ModeHighRisk, true
	case "mobile", "app", "miniprogram", "移动端", "小程序":
		return ModeMobile, true
	case "ai", "llm", "ai 应用", "ai应用", "自主规划":
		return ModeAI, true
	default:
		return ModeSRC, false
	}
}

// Parse 把库里的字符串归一成场景。空值、大小写、历史别名都收敛到合法值；
// 认不出来的按 ModeSRC 处理，绝不返回空——空值会让场景分支缺省失效。
func Parse(s string) Mode {
	m, _ := lookup(s)
	return m
}

// ParseStrict 用于接口入参：认不出来的名字要能被拒绝，
// 而不是悄悄按 src 跑起来（用户以为在跑源码审计，实际装的是漏洞挖掘工具集）。
func ParseStrict(s string) (Mode, bool) { return lookup(s) }

// Valid 判断这个值是否是受支持的场景名（用于创建任务时的入参校验）。
func (m Mode) Valid() bool {
	for _, x := range all {
		if x == m {
			return true
		}
	}
	return false
}

// String 实现 fmt.Stringer。
func (m Mode) String() string { return string(m) }

// Label 是界面上显示的中文名。
func (m Mode) Label() string {
	switch m {
	case ModePentest:
		return "外网渗透"
	case ModeIntranet:
		return "内网渗透"
	case ModeAudit:
		return "源码审计"
	case ModeHighRisk:
		return "高危专项"
	case ModeMobile:
		return "移动端"
	case ModeAI:
		return "自主规划"
	default:
		return "漏洞挖掘"
	}
}

// Desc 是界面上给的一句话说明，讲清「这个场景把什么当作测试对象」。
func (m Mode) Desc() string {
	switch m {
	case ModePentest:
		return "主机 / 端口 / 服务为对象：存活识别、服务指纹、弱口令、已知漏洞、影响验证"
	case ModeIntranet:
		return "内网网段资产为对象：可达性、端口与服务、未授权访问、默认配置、敏感服务面"
	case ModeAudit:
		return "源码 / 代码包为对象：入口点梳理、source→sink 污点追踪、鉴权与硬编码、可复现验证"
	case ModeHighRisk:
		return "只盯能直接拿权限的高危类型：RCE、注入、反序列化、上传、未授权、认证绕过"
	case ModeMobile:
		return "App / 小程序 / 设备为对象：解包、抓包、接口还原、服务端鉴权"
	case ModeAI:
		return "自主规划 / RAG / Agent 为对象：先判型，再打检索组件、文档写路径、工具参数"
	default:
		return "Web 业务功能面为对象：接口化、鉴权矩阵、业务逻辑、利用链"
	}
}

// KeepsMobileTools 表示该场景需要移动端 / 设备类工具。
// 只有 mobile 需要；其余场景把移动端专属工具裁掉。
func (m Mode) KeepsMobileTools() bool { return m == ModeMobile }

// IsMobileGoal 用任务标题与目标里的关键词判断是否为移动端任务。
// 与 aisrc 的兜底一致：老任务 mode 尚未落地前靠关键词识别移动端目标。
func IsMobileGoal(text string) bool {
	lower := strings.ToLower(text)
	for _, kw := range []string{
		"android", "ios", "小程序", "移动端", "apk", "ipa", "frida",
		"app 测试", "app测试", "安卓", "苹果端", "设备测试", "移动应用",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// Resolve 解析任务的生效场景：显式 mode 优先，唯一例外是
// 「mode=src 但目标写的是 App / 小程序 / 设备」——保留关键词兜底，
// 显式设了 pentest / mobile / ai 等场景的任务不再被文本覆盖。
func Resolve(mode, goalText string) Mode {
	m := Parse(mode)
	if m == ModeSRC && IsMobileGoal(goalText) {
		return ModeMobile
	}
	return m
}
