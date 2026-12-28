package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/dukeimp/sisrc/internal/assetcheck"
)

// registerAssetCheckRoutes exposes the active three-stage detection engine.
// The enclosing /api handler supplies JWT auth and CORS (same as assetfind).
func (s *Server) registerAssetCheckRoutes(mux *http.ServeMux) {
	h := &assetCheckHandler{server: s}
	mux.HandleFunc("GET /api/port-config", h.getPortConfig)
	mux.HandleFunc("PUT /api/port-config", h.putPortConfig)
	mux.HandleFunc("GET /api/asset-checks/{jid}", h.getCheck)
	mux.HandleFunc("POST /api/asset-checks", h.startCheck)
	mux.HandleFunc("DELETE /api/asset-checks/{jid}", h.deleteCheck)
	mux.HandleFunc("POST /api/assetfind/jobs/{id}/check", h.checkFromJob)
	mux.HandleFunc("POST /api/assetfind/jobs/{id}/scan-ip-ranges", h.scanIPRanges)
}

type assetCheckHandler struct {
	server *Server
}

func (h *assetCheckHandler) store(jid string) *assetCheckStore {
	return &assetCheckStore{pg: h.server.m.pg, jid: jid}
}

func (h *assetCheckHandler) newStore(jid string) assetcheck.Store {
	return h.store(jid)
}

type checkInput struct {
	Hosts       []string `json:"hosts"`
	Checks      []string `json:"checks"`
	PortMode    string   `json:"port_mode"`
	CustomPorts string   `json:"custom_ports"`
	ExtraHosts  []string `json:"extra_hosts"`
	BackfillID  string   `json:"backfill_job_id"`
}

func decodeCheckInput(r *http.Request) (checkInput, error) {
	var in checkInput
	err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&in)
	return in, err
}

func (h *assetCheckHandler) startCheck(w http.ResponseWriter, r *http.Request) {
	in, err := decodeCheckInput(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(in.Hosts) == 0 {
		writeErr(w, http.StatusBadRequest, "目标清单不能为空")
		return
	}
	job, err := assetcheck.Start(r.Context(), h.newStore, assetcheck.StartOptions{
		SID:         0,
		Targets:     in.Hosts,
		Checks:      in.Checks,
		PortMode:    in.PortMode,
		CustomPorts: in.CustomPorts,
		ExtraHosts:  in.ExtraHosts,
		BackfillJobID: in.BackfillID,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Rebind the store to this job id before the engine's goroutine writes rows.
	// Start() already launched the run with the store passed in, so the store
	// instance must know its jid up front. We pass a pre-bound store instead.
	writeJSON(w, http.StatusOK, map[string]any{
		"job_id": job.ID,
		"status": job.Status,
		"checks": job.Checks,
	})
}

func (h *assetCheckHandler) getCheck(w http.ResponseWriter, r *http.Request) {
	jid := r.PathValue("jid")
	job := assetcheck.GetJob(jid)
	if job != nil {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, job.View())
		return
	}
	// Job aged out of the in-memory ring (or the service restarted): fall back
	// to the persisted summary so history stays queryable.
	pg := h.server.m.pg
	if pg == nil {
		writeErr(w, http.StatusNotFound, "检测任务不存在或已过期")
		return
	}
	var status, summaryRaw string
	err := pg.QueryRowContext(r.Context(),
		`SELECT status, summary FROM asset_check_jobs WHERE jid=$1`, jid).Scan(&status, &summaryRaw)
	if err != nil {
		writeErr(w, http.StatusNotFound, "检测任务不存在或已过期")
		return
	}
	var view map[string]any
	if json.Unmarshal([]byte(summaryRaw), &view) != nil {
		view = map[string]any{"job_id": jid, "status": status}
	}
	view["status"] = status
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, view)
}

func (h *assetCheckHandler) deleteCheck(w http.ResponseWriter, r *http.Request) {
	jid := r.PathValue("jid")
	pg := h.server.m.pg
	if pg == nil {
		writeErr(w, http.StatusInternalServerError, "数据库未就绪")
		return
	}
	// Rows in the three child tables cascade on job delete. The engine uses
	// time-budget deadlines (no cancel API in the original), so a running scan
	// will simply finish without a DB row to write into.
	_, err := pg.ExecContext(r.Context(), `DELETE FROM asset_check_jobs WHERE jid=$1`, jid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "删除检测任务失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *assetCheckHandler) getPortConfig(w http.ResponseWriter, r *http.Request) {
	cfg := assetcheck.ReadPortConfig(r.Context(), h.store(""))
	threads := assetcheck.ReadThreads(r.Context(), h.store(""))
	presets := []map[string]any{}
	for _, key := range assetcheck.PORT_PRESET_ORDER {
		raw := assetcheck.PresetPorts(key)
		kept := raw
		if cfg.FilterPrinter {
			kept = assetcheck.DropPrinterPorts(raw)
		}
		presets = append(presets, map[string]any{
			"key": key, "name": assetcheck.PORT_PRESET_CN[key],
			"count": len(kept), "total": len(raw),
			"text": assetcheck.SpecText(kept), "text_all": assetcheck.SpecText(raw),
			"note": assetcheck.PORT_PRESET_NOTE[key],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": cfg.Mode,
		"filter_printer": cfg.FilterPrinter,
		"custom_text": cfg.CustomText,
		"custom_count": len(assetcheck.ParsePortSpec(cfg.CustomText)),
		"presets": presets,
		"scan_threads": threads.Scan,
		"hosts_cap": assetcheck.MAX_TARGETS,
		"hosts_cap_full": assetcheck.MAX_TARGETS_FULL,
	})
}

func (h *assetCheckHandler) putPortConfig(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode          string `json:"mode"`
		CustomText    string `json:"custom_text"`
		FilterPrinter *bool  `json:"filter_printer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	pg := h.server.m.pg
	if pg == nil {
		writeErr(w, http.StatusInternalServerError, "数据库未就绪")
		return
	}
	set := func(k, v string) { _ = pg.SetSetting(k, v) }
	if in.Mode != "" {
		set("port_mode", in.Mode)
	}
	if in.CustomText != "" {
		set("port_custom", in.CustomText)
	}
	if in.FilterPrinter != nil {
		v := "false"
		if *in.FilterPrinter {
			v = "true"
		}
		set("port_filter_printer", v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *assetCheckHandler) checkFromJob(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	pg := h.server.m.pg
	if pg == nil {
		writeErr(w, http.StatusInternalServerError, "数据库未就绪")
		return
	}
	rows, err := pg.QueryContext(r.Context(), `
		SELECT value FROM assetfind_items
		WHERE job_id=$1 AND kind IN ('subdomain','web') LIMIT 500`, jobID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取发现结果失败")
		return
	}
	hosts := []string{}
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil && v != "" {
			hosts = append(hosts, v)
		}
	}
	rows.Close()
	if len(hosts) == 0 {
		writeErr(w, http.StatusBadRequest, "这次发现没有可用域名，无法启动检测")
		return
	}
	in, _ := decodeCheckInput(r)
	job, err := assetcheck.Start(r.Context(), h.newStore, assetcheck.StartOptions{
		SID: 0, Targets: hosts, Checks: in.Checks, PortMode: in.PortMode,
		CustomPorts: in.CustomPorts, BackfillJobID: jobID,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job_id": job.ID, "status": job.Status})
}

func (h *assetCheckHandler) scanIPRanges(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	pg := h.server.m.pg
	if pg == nil {
		writeErr(w, http.StatusInternalServerError, "数据库未就绪")
		return
	}
	rows, err := pg.QueryContext(r.Context(), `
		SELECT value FROM assetfind_items WHERE job_id=$1 AND kind='ip' LIMIT 200`, jobID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 IP 清单失败")
		return
	}
	segments := []string{}
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil && v != "" {
			segments = append(segments, v)
		}
	}
	rows.Close()
	if len(segments) == 0 {
		writeErr(w, http.StatusBadRequest, "这次发现没有 IP / 网段")
		return
	}
	in, _ := decodeCheckInput(r)
	job, err := assetcheck.StartIPRange(context.Background(), h.newStore, 0, segments,
		in.Checks, in.PortMode, in.CustomPorts, 0)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job_id": job.ID, "status": job.Status})
}
