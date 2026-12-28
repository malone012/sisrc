package server

import "github.com/dukeimp/sisrc/internal/scenario"

// taskScenario 取任务的生效测试场景（与 aisrc 的 engine.taskScenario 同源）：
// 显式 mode 优先，唯一例外是 mode=src 但目标写的是 App / 小程序 / 设备时
// 按移动端处理，兼容历史任务与关键词型目标。
func taskScenario(t *Task) scenario.Mode {
	if t == nil {
		return scenario.ModeSRC
	}
	return scenario.Resolve(t.Mode, t.Description+" "+t.Goal)
}
