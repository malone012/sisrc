package agent

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/dukeimp/sisrc/internal/db"
)

// getPlannerTodoList / updatePlannerTodoList implement ARTEX-Pro's shared,
// task-scoped planner todolist that persists across event-driven planner rounds
// so multi-step exploit chains stay ordered and non-repetitive.
func (t *ToolSet) getPlannerTodoList() actool.CoreTool {
	return t.readExpTool("get_planner_todolist",
		"读取本任务跨规划轮次共享的待办清单（按依赖排列的串行利用链步骤）。",
		map[string]any{"type": "object", "properties": map[string]any{}},
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("planner todolist 不可用"), nil
			}
			items, err := t.as.GetPlannerTodoList(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if items == nil {
				items = []db.PlannerTodoItem{}
			}
			raw, _ := json.Marshal(map[string]any{"items": items})
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) updatePlannerTodoList() actool.CoreTool {
	return t.writeExpTool("update_planner_todolist",
		"更新本任务共享的规划待办清单；只派前置步骤已完成、依赖 fact 已存在的下一步意图。",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"items": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"step":        map[string]any{"type": "string"},
							"state":       map[string]any{"type": "string", "enum": []string{"done", "in_progress", "pending"}},
							"depends_on":  map[string]any{"type": "string"},
							"fact_result": map[string]any{"type": "string"},
						},
						"required": []string{"step", "state"},
					},
				},
			},
			"required": []string{"items"},
		},
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Items []db.PlannerTodoItem `json:"items"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("items 格式错误"), nil
			}
			if len(req.Items) > 100 {
				return actool.Errorf("待办项最多 100 条"), nil
			}
			for _, item := range req.Items {
				if item.Step == "" {
					return actool.Errorf("待办步骤描述不能为空"), nil
				}
				switch item.State {
				case "done", "in_progress", "pending":
				default:
					return actool.Errorf("state 只能是 done / in_progress / pending"), nil
				}
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("planner todolist 不可用"), nil
			}
			if err := t.as.SetPlannerTodoList(t.taskID, req.Items); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("planner todolist updated: %d items", len(req.Items))), nil
		})
}
