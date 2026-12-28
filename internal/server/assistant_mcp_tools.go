package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/dukeimp/sisrc/internal/db"
)

// assistantMCPTools are the host tools exposed to the assistant chat model so an
// operator can inspect and configure MCP servers just by talking to the agent.
// They reuse the same storage, validation and discovery paths as the MCP page.
func (s *Server) assistantMCPTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.assistantToolListMCP(),
		s.assistantToolSaveMCP(),
		s.assistantToolDeleteMCP(),
		s.assistantToolRefreshMCP(),
	}
}

func assistantFindMCPServer(servers []*db.MCPServer, id int64, name string) (*db.MCPServer, error) {
	name = strings.TrimSpace(name)
	if id > 0 {
		for _, srv := range servers {
			if srv.ID == id {
				return srv, nil
			}
		}
		if name == "" {
			return nil, fmt.Errorf("未找到 id=%d 的 MCP 服务器", id)
		}
	}
	if name != "" {
		var found *db.MCPServer
		for _, srv := range servers {
			if strings.EqualFold(strings.TrimSpace(srv.Name), name) {
				if found != nil {
					return nil, fmt.Errorf("存在多个同名 MCP 服务器 %q，请改用 id 指定", name)
				}
				found = srv
			}
		}
		if found == nil {
			return nil, fmt.Errorf("未找到名为 %q 的 MCP 服务器", name)
		}
		return found, nil
	}
	return nil, fmt.Errorf("需要提供 id 或 name")
}

func assistantMCPEnvKeys(raw json.RawMessage) []string {
	env := jsonStrMap(raw)
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

const assistantChatMaxToolRounds = 6

// assistantChatWithTools drives the chat completion loop and lets the model call
// the MCP management tools. Each tool result is fed back to the model, and every
// executed tool is appended to the assistant record log as a manual action.
func (s *Server) assistantChatWithTools(ctx context.Context, pg *db.DB, rt *assistantRuntime, cfg assistantConfig, provider llm.Provider, system string, messages []llm.Message) (string, error) {
	tools := s.assistantMCPTools()
	schemas := make([]llm.ToolSchema, 0, len(tools))
	byName := make(map[string]actool.CoreTool, len(tools))
	for _, tool := range tools {
		schemas = append(schemas, llm.ToolSchema{Name: tool.Name(), Description: tool.Description(), InputSchema: tool.InputSchema()})
		byName[tool.Name()] = tool
	}
	temp := 0.2
	history := append([]llm.Message(nil), messages...)
	reply := ""
	for round := 0; round < assistantChatMaxToolRounds; round++ {
		acc := llm.NewAccumulator()
		completion := llm.CompletionRequest{
			System:      []string{system},
			Messages:    history,
			Tools:       schemas,
			MaxTokens:   1600,
			Temperature: &temp,
			Thinking:    "disabled",
		}
		var streamErr error
		for event, err := range provider.Stream(ctx, completion) {
			if err != nil {
				streamErr = err
				break
			}
			acc.Add(event)
		}
		if streamErr != nil {
			return "", fmt.Errorf("模型调用失败: %w", streamErr)
		}
		assistantMsg := acc.Message()
		toolUses := assistantMsg.ToolUses()
		if len(toolUses) == 0 {
			reply = strings.TrimSpace(assistantMsg.Text())
			break
		}
		history = append(history, assistantMsg)
		results := make([]llm.ContentBlock, 0, len(toolUses))
		for _, call := range toolUses {
			text, isErr := s.executeAssistantChatTool(ctx, pg, rt, cfg, byName, call)
			results = append(results, llm.ToolResultText(call.ID, text, isErr))
		}
		history = append(history, llm.Message{Role: llm.RoleUser, Content: results})
	}
	if reply == "" {
		reply = "MCP 配置操作已执行，但模型未返回最终说明（可能达到工具调用轮数上限）。请查看 MCP 页面确认结果。"
	}
	return reply, nil
}

func (s *Server) executeAssistantChatTool(ctx context.Context, pg *db.DB, rt *assistantRuntime, cfg assistantConfig, byName map[string]actool.CoreTool, call llm.ContentBlock) (string, bool) {
	tool, ok := byName[call.Name]
	if !ok {
		return "未知工具: " + call.Name, true
	}
	tctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	text := ""
	isErr := false
	res, err := tool.Call(tctx, call.Input, nil)
	if err != nil {
		text, isErr = err.Error(), true
	} else {
		text, isErr = res.Flatten(), res.IsError
	}
	if strings.TrimSpace(text) == "" {
		text = "ok"
	}
	status := "succeeded"
	if isErr {
		status = "failed"
	}
	record := assistantRecord{
		Kind:     "assistant.action",
		Title:    "对话动作 · " + tool.Name(),
		Detail:   assistantTruncateRunes(text, 300),
		Status:   status,
		Source:   "manual",
		TargetID: tool.Name(),
	}
	if recordErr := appendAssistantRecord(pg, rt, &record); recordErr != nil {
		log.Printf("[assistant] record chat tool: %v", recordErr)
	} else if cfg.Realtime && cfg.Notifications["assistant.action"] && !cfg.Quiet {
		rt.publish(record)
	}
	return assistantTruncateRunes(text, 4000), isErr
}

func assistantTruncateRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

func (s *Server) assistantToolListMCP() actool.CoreTool {
	return roTool("mcp_list_servers",
		"列出当前已配置的 MCP 服务器：id、名称、传输方式、命令/URL、启用状态、已缓存工具名与调用次数。"+
			"配置、修改或删除 MCP 前先调用它确认现状；env 只返回键名，不回显值。",
		objSchema(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			servers, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("读取 MCP 列表失败: " + err.Error()), nil
			}
			counts, _ := s.m.pg.MCPUsageCounts()
			out := make([]map[string]any, 0, len(servers))
			for _, srv := range servers {
				item := map[string]any{
					"id":        srv.ID,
					"name":      srv.Name,
					"transport": srv.Transport,
					"enabled":   srv.Enabled,
					"insecure":  srv.Insecure,
					"tools":     srv.Tools,
					"calls":     counts[srv.ID],
				}
				if srv.Command != "" {
					item["command"] = srv.Command
				}
				var args []string
				if len(srv.Args) > 0 && json.Unmarshal(srv.Args, &args) == nil && len(args) > 0 {
					item["args"] = args
				}
				if srv.URL != "" {
					item["url"] = srv.URL
				}
				if keys := assistantMCPEnvKeys(srv.Env); len(keys) > 0 {
					item["env_keys"] = keys
				}
				out = append(out, item)
			}
			return jsonResult(map[string]any{"count": len(out), "servers": out})
		})
}

func assistantMCPStringParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func (s *Server) assistantToolSaveMCP() actool.CoreTool {
	return wrTool("mcp_save_server",
		"新建或修改一个 MCP 服务器(stdio/http/sse)。新建时不传 id；修改时传 id，只覆盖显式传入的字段"+
			"(args / env 一旦传入会整体替换)。保存并启用后会尝试连接服务器发现工具，结果里的 discovery_error 表示连接或探测失败但配置已保存。"+
			"http/sse 的 env 即请求头(如 Authorization)。",
		objSchema(map[string]any{
			"id":        map[string]any{"type": "integer", "description": "要修改的 MCP 服务器 id；新建留空"},
			"name":      assistantMCPStringParam("MCP 服务器名称(新建必填)"),
			"transport": assistantMCPStringParam("stdio | http | sse；新建未填时按 command 推断 stdio、按 url 推断 http"),
			"command":   assistantMCPStringParam("stdio 启动命令(如 npx)"),
			"args": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "stdio 命令参数数组(传入时整体替换)",
			},
			"env": map[string]any{
				"type":                 "object",
				"additionalProperties": map[string]any{"type": "string"},
				"description":          "环境变量(stdio)或请求头(http/sse)，KEY:VALUE；传入时整体替换",
			},
			"url":      assistantMCPStringParam("http/sse 的 URL"),
			"enabled":  map[string]any{"type": "boolean", "description": "是否启用(新建默认 true；修改时省略则保持原值)"},
			"insecure": map[string]any{"type": "boolean", "description": "http/sse 跳过 TLS 证书校验(默认 false)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID        int64              `json:"id"`
				Name      *string            `json:"name"`
				Transport *string            `json:"transport"`
				Command   *string            `json:"command"`
				Args      *[]string          `json:"args"`
				Env       *map[string]string `json:"env"`
				URL       *string            `json:"url"`
				Enabled   *bool              `json:"enabled"`
				Insecure  *bool              `json:"insecure"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数格式错误: " + err.Error()), nil
			}
			servers, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("读取 MCP 列表失败: " + err.Error()), nil
			}
			var existing *db.MCPServer
			if a.ID > 0 {
				existing, err = assistantFindMCPServer(servers, a.ID, "")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			} else if a.Name != nil && strings.TrimSpace(*a.Name) != "" {
				if dup, _ := assistantFindMCPServer(servers, 0, *a.Name); dup != nil {
					return actool.Errorf(fmt.Sprintf("同名 MCP 服务器已存在: id=%d %s；修改请传入 id", dup.ID, dup.Name)), nil
				}
			}

			var m *db.MCPServer
			if existing != nil {
				copied := *existing
				m = &copied
			} else {
				m = &db.MCPServer{Enabled: true, Args: json.RawMessage("[]"), Env: json.RawMessage("{}")}
			}
			if a.Name != nil && strings.TrimSpace(*a.Name) != "" {
				m.Name = strings.TrimSpace(*a.Name)
			}
			if a.Transport != nil && strings.TrimSpace(*a.Transport) != "" {
				m.Transport = strings.ToLower(strings.TrimSpace(*a.Transport))
			}
			if a.Command != nil {
				m.Command = strings.TrimSpace(*a.Command)
			}
			if a.URL != nil {
				m.URL = strings.TrimSpace(*a.URL)
			}
			if a.Args != nil {
				raw, _ := json.Marshal(*a.Args)
				m.Args = raw
			}
			if a.Env != nil {
				raw, _ := json.Marshal(*a.Env)
				m.Env = raw
			}
			if a.Enabled != nil {
				m.Enabled = *a.Enabled
			}
			if a.Insecure != nil {
				m.Insecure = *a.Insecure
			}
			if m.Transport == "" {
				switch {
				case m.Command != "":
					m.Transport = "stdio"
				case m.URL != "":
					m.Transport = "http"
				}
			}
			if strings.TrimSpace(m.Name) == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			switch m.Transport {
			case "stdio":
				m.URL = ""
			case "http", "sse":
				m.Command = ""
				m.Args = json.RawMessage("[]")
			}
			if err := validateMCPConfig(m); err != nil {
				return actool.Errorf("配置无效: " + err.Error()), nil
			}
			id, err := s.m.pg.SaveMCP(m)
			if err != nil {
				return actool.Errorf("保存 MCP 失败: " + err.Error()), nil
			}
			m.ID = id

			out := map[string]any{
				"id":        id,
				"name":      m.Name,
				"transport": m.Transport,
				"enabled":   m.Enabled,
				"created":   existing == nil,
			}
			if existing != nil {
				out["updated"] = true
			}
			if m.Enabled {
				dctx, cancel := context.WithTimeout(ctx, 40*time.Second)
				derr := s.discoverAndCacheMCP(dctx, m)
				cancel()
				if derr != nil {
					out["discovery_error"] = derr.Error()
				} else if tools, terr := s.m.pg.MCPToolNames(id); terr == nil {
					out["tools"] = tools
					out["tools_count"] = len(tools)
				}
			}
			return jsonResult(out)
		})
}

func (s *Server) assistantToolDeleteMCP() actool.CoreTool {
	return wrTool("mcp_delete_server",
		"删除指定 MCP 服务器(按 id 或名称)，会一并移除其工具缓存和 agent 可见性绑定，不可撤销。",
		objSchema(map[string]any{
			"id":   map[string]any{"type": "integer", "description": "MCP 服务器 id"},
			"name": assistantMCPStringParam("MCP 服务器名称(与 id 二选一)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数格式错误: " + err.Error()), nil
			}
			servers, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("读取 MCP 列表失败: " + err.Error()), nil
			}
			srv, err := assistantFindMCPServer(servers, a.ID, a.Name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := s.m.pg.DeleteMCP(srv.ID); err != nil {
				return actool.Errorf("删除 MCP 失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"deleted": true, "id": srv.ID, "name": srv.Name})
		})
}

func (s *Server) assistantToolRefreshMCP() actool.CoreTool {
	return wrTool("mcp_refresh_server",
		"重新连接指定 MCP 服务器(按 id 或名称)并刷新其工具列表，返回最新工具名。",
		objSchema(map[string]any{
			"id":   map[string]any{"type": "integer", "description": "MCP 服务器 id"},
			"name": assistantMCPStringParam("MCP 服务器名称(与 id 二选一)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数格式错误: " + err.Error()), nil
			}
			servers, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("读取 MCP 列表失败: " + err.Error()), nil
			}
			srv, err := assistantFindMCPServer(servers, a.ID, a.Name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := validateMCPConfig(srv); err != nil {
				return actool.Errorf("配置无效: " + err.Error()), nil
			}
			dctx, cancel := context.WithTimeout(ctx, 40*time.Second)
			defer cancel()
			if err := s.discoverAndCacheMCP(dctx, srv); err != nil {
				return actool.Errorf("刷新失败: " + err.Error()), nil
			}
			tools, _ := s.m.pg.MCPToolNames(srv.ID)
			return jsonResult(map[string]any{"id": srv.ID, "name": srv.Name, "tools": tools, "tools_count": len(tools)})
		})
}
