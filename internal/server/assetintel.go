package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/assetintel"
)

// registerAssetIntelRoutes exposes the OSINT/passive intelligence collectors
// ported from AISRC. Results are held in memory (one-shot queries) and can be
// imported into an assetfind job by the frontend.
func (s *Server) registerAssetIntelRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/asset-intel/collect", s.assetIntelCollect)
	mux.HandleFunc("GET /api/asset-intel/jobs/{jid}", s.assetIntelGet)
	mux.HandleFunc("DELETE /api/asset-intel/jobs/{jid}", s.assetIntelDelete)
}

type intelJob struct {
	mu        sync.Mutex
	ID        string
	Roots     []string
	Status    string
	Hits      []assetintel.PassiveHit
	Warnings  []string
	LlmUsed   bool
	AIStats   map[string]any
	StartedAt time.Time
	Finished  *time.Time
}

func (j *intelJob) view() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	hits := j.Hits
	if hits == nil {
		hits = []assetintel.PassiveHit{}
	}
	warns := j.Warnings
	if warns == nil {
		warns = []string{}
	}
	var finished any
	if j.Finished != nil {
		finished = j.Finished.Format(time.RFC3339)
	}
	return map[string]any{
		"job_id": j.ID, "roots": j.Roots, "status": j.Status,
		"hits": hits, "warnings": warns, "total": len(hits),
		"llm_used": j.LlmUsed, "ai_stats": j.AIStats,
		"started_at": j.StartedAt.Format(time.RFC3339), "finished_at": finished,
	}
}

var (
	intelMu    sync.Mutex
	intelJobs  = map[string]*intelJob{}
	intelOrder []string
)

const intelKeep = 20

func intelRegister(j *intelJob) {
	intelMu.Lock()
	defer intelMu.Unlock()
	intelJobs[j.ID] = j
	intelOrder = append(intelOrder, j.ID)
	for len(intelOrder) > intelKeep {
		old := intelOrder[0]
		intelOrder = intelOrder[1:]
		delete(intelJobs, old)
	}
}

func intelGet(id string) *intelJob {
	intelMu.Lock()
	defer intelMu.Unlock()
	return intelJobs[id]
}

type intelCollectIn struct {
	Roots   []string `json:"roots"`
	Name    string   `json:"name"`
	UseLLM  bool     `json:"use_llm"`
	Sources struct {
		CT     bool `json:"ct"`
		DNS    bool `json:"dns"`
		Search bool `json:"search"`
		Open   bool `json:"open"`
		Cyber  bool `json:"cyber"`
		Github bool `json:"github"`
		Code   bool `json:"code"`
	} `json:"sources"`
	Keys struct {
		Fofa       string `json:"fofa"`
		Quake      string `json:"quake"`
		Shodan     string `json:"shodan"`
		Hunter     string `json:"hunter"`
		ZoomEye    string `json:"zoomeye"`
		Censys     string `json:"censys"`
		Netlas     string `json:"netlas"`
		ZeroZero   string `json:"zerozero"`
		GithubToken string `json:"github_token"`
	} `json:"keys"`
}

func (s *Server) assetIntelCollect(w http.ResponseWriter, r *http.Request) {
	var in intelCollectIn
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	roots := []string{}
	for _, raw := range in.Roots {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host != "" {
			roots = append(roots, host)
		}
	}
	if len(roots) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少填写一个根域名")
		return
	}
	opts := assetintel.DefaultPassiveOptions()
	// Default everything on; the UI can narrow by sending explicit false values
	// through a presence map is overkill, so we OR the requested set with the
	// defaults only when at least one source is requested.
	req := in.Sources
	if req.CT || req.DNS || req.Search || req.Open || req.Cyber || req.Github || req.Code {
		opts.EnableCT = req.CT
		opts.EnableDNS = req.DNS
		opts.EnableSearch = req.Search
		opts.EnableSearchMulti = req.Search
		opts.EnableOpen = req.Open
		opts.EnableCyber = req.Cyber
		opts.EnableGithub = req.Github
		opts.EnableCodeSearch = req.Code
	}
	k := in.Keys
	if k.Fofa != "" || k.Quake != "" || k.Shodan != "" || k.Hunter != "" || k.ZoomEye != "" || k.Censys != "" || k.Netlas != "" || k.ZeroZero != "" || k.GithubToken != "" {
		opts.CyberKeys = assetintel.CyberKeys{
			FofaKey: k.Fofa, QuakeKey: k.Quake, ShodanKey: k.Shodan,
			HunterKey: k.Hunter, ZoomEyeKey: k.ZoomEye, CensysKey: k.Censys,
			NetlasKey: k.Netlas, ZeroZeroKey: k.ZeroZero, GithubToken: k.GithubToken,
		}
	}

	job := &intelJob{ID: newIntelID(), Roots: roots, Status: "running", StartedAt: time.Now()}
	intelRegister(job)
	providers := []assetintel.LeadProvider{}
	if in.UseLLM && s.m != nil && s.m.pg != nil {
		providers = s.assetIntelProviders()
	}
	name := strings.TrimSpace(in.Name)
	if name == "" && len(roots) > 0 {
		name = roots[0]
	}
	go func() {
		hits := assetintel.CollectPassive(context.Background(), roots, opts, func(msg string) {
			job.mu.Lock()
			job.Warnings = append(job.Warnings, msg)
			job.mu.Unlock()
		})
		if len(providers) > 0 {
			leads, warn := assetintel.LLMLeadsFan(context.Background(), providers, name, nil, roots)
			if warn != "" {
				job.mu.Lock()
				job.Warnings = append(job.Warnings, warn)
				job.mu.Unlock()
			}
			if leads.OK {
				seen := map[string]bool{}
				for _, h := range hits {
					seen[strings.ToLower(h.Host)] = true
				}
				for _, d := range leads.Domains {
					h := assetintel.HostKey(d)
					if h == "" || !assetintel.HostOK(h) || seen[h] {
						continue
					}
					seen[h] = true
					hits = append(hits, assetintel.PassiveHit{
						Host: h, Source: "ai_leads", Evidence: "AI 提示的域名，待核实",
					})
				}
				job.mu.Lock()
				job.LlmUsed = true
				job.AIStats = map[string]any{
					"models": len(providers),
					"mode": assetintel.LLMLeadsFanStats(len(providers)),
					"domains": len(leads.Domains),
					"apps": len(leads.Apps), "accounts": len(leads.Accounts),
					"miniprograms": len(leads.Miniprograms), "brands": len(leads.Brands),
				}
				job.mu.Unlock()
			}
		}
		// deterministic order: by host then source
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].Host == hits[j].Host {
				return hits[i].Source < hits[j].Source
			}
			return hits[i].Host < hits[j].Host
		})
		now := time.Now()
		job.mu.Lock()
		job.Hits = hits
		job.Status = "done"
		job.Finished = &now
		job.mu.Unlock()
	}()
	writeJSON(w, http.StatusOK, map[string]any{"job_id": job.ID, "status": job.Status})
}

func (s *Server) assetIntelGet(w http.ResponseWriter, r *http.Request) {
	job := intelGet(r.PathValue("jid"))
	if job == nil {
		writeErr(w, http.StatusNotFound, "情报任务不存在或已过期")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, job.view())
}

func (s *Server) assetIntelDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("jid")
	intelMu.Lock()
	delete(intelJobs, id)
	for i, v := range intelOrder {
		if v == id {
			intelOrder = append(intelOrder[:i], intelOrder[i+1:]...)
			break
		}
	}
	intelMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func newIntelID() string {
	return time.Now().Format("20060102150405") + "-" + randomHex(4)
}

func randomHex(n int) string {
	const hex = "0123456789abcdef"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i, v := range b {
		b[i] = hex[int(v)%16]
	}
	return string(b)
}

// assetIntelProviders builds the model list for AI lead generation from the
// configured LLM profiles, reusing SISRC's provider cache and breaker.
func (s *Server) assetIntelProviders() []assetintel.LeadProvider {
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return nil
	}
	out := []assetintel.LeadProvider{}
	for _, p := range profiles {
		prov, cfg, ok := s.providerForProfile(p.ID)
		if !ok || prov == nil {
			continue
		}
		label := p.Name
		if label == "" {
			label = cfg.Model
		}
		out = append(out, assetintel.LeadProvider{
			Label: label, Provider: prov, Model: cfg.Model,
		})
	}
	return out
}
