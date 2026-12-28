package agent

import (
	"context"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/dukeimp/sisrc/internal/scenario"
)

// 本文件是 SISRC 挖洞运行时「按测试场景区分」的落点。
//
// 场景不参与提示词改写（SISRC 的提示词由项目自行维护，不注入场景声明），
// 只影响确定性运行时能力：worker / planner 的工具面、默认工具与预检分支。
// 这与 aisrc 的工具集裁剪（WorkerToolsForMode / sceneTools）思路一致。

type scenarioCtxKey struct{}

// WithScenario 把任务场景挂进 ctx，供 worker / planner / 工具装配读取。
func WithScenario(ctx context.Context, m scenario.Mode) context.Context {
	return context.WithValue(ctx, scenarioCtxKey{}, scenario.Parse(string(m)))
}

// ScenarioFrom 读取当前运行场景；未注入或非法值一律退回 src。
func ScenarioFrom(ctx context.Context) scenario.Mode {
	if v, ok := ctx.Value(scenarioCtxKey{}).(scenario.Mode); ok && v.Valid() {
		return v
	}
	return scenario.ModeSRC
}

// scenarioTools 是「只有特定场景才允许装载」的后台/专项工具。
//
// 不相关的场景不装载：既减少工具面干扰，也避免模型被无关能力带偏——
// 例如源码审计场景不该出现 WAF 探测/实打目标类能力。
// 未列在这里的工具所有场景共用。
var scenarioTools = map[string][]scenario.Mode{
	"detect_wafw00f": {
		scenario.ModeSRC, scenario.ModePentest, scenario.ModeIntranet,
		scenario.ModeHighRisk, scenario.ModeMobile, scenario.ModeAI,
	},
}

func scenarioAllows(modes []scenario.Mode, m scenario.Mode) bool {
	for _, x := range modes {
		if x == m {
			return true
		}
	}
	return false
}

// SetScenario 设置本 ToolSet 所属任务的生效场景（空/非法值归一为 src）。
func (t *ToolSet) SetScenario(m scenario.Mode) {
	if t == nil {
		return
	}
	t.mode = scenario.Parse(string(m))
}

// Scenario 返回本 ToolSet 的生效场景。
func (t *ToolSet) Scenario() scenario.Mode {
	if t == nil || !t.mode.Valid() {
		return scenario.ModeSRC
	}
	return t.mode
}

// DropScenarioTools 按场景裁掉不允许装载的工具。
// 与 aisrc 的 sceneTools 语义一致：只裁剪显式登记为场景专属的工具，
// 公共工具（事实/资产/漏洞读写等）所有场景共用。
func (t *ToolSet) DropScenarioTools(tools []actool.CoreTool) []actool.CoreTool {
	m := t.Scenario()
	keepsMobile := m.KeepsMobileTools()
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		name := tool.Name()
		if !keepsMobile && mobileOnlyTools[name] {
			continue
		}
		if allow, ok := scenarioTools[name]; ok && !scenarioAllows(allow, m) {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// mobileOnlyTools 是只在移动端场景才需要的工具名。SISRC 目前尚未内置设备/逆向类
// 工具，保留该表与 aisrc 的 KeepsMobileTools 对齐，后续新增移动端专用工具时
// 只需在此登记即可自动按场景裁剪。
var mobileOnlyTools = map[string]bool{}

// workerDefaultTools 按场景返回 SDK 默认文件/命令工具。
//
// 非 audit 场景沿用既有收敛策略：不给 MultiEdit/Glob/Grep，文件精改用 Edit、
// 检索走 Bash(grep/find)。源码审计场景以本地源码为主，保留完整文件检索与批量
// 编辑工具，避免模型只能靠 Bash 硬翻源码。
func workerDefaultTools(m scenario.Mode) []actool.CoreTool {
	if scenario.Parse(string(m)) == scenario.ModeAudit {
		return defaultToolsExcept()
	}
	return defaultToolsExcept("MultiEdit", "Glob", "Grep")
}
