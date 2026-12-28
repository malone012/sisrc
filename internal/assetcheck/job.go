package assetcheck

import (
	"encoding/json"
	"sync"
	"time"
)

type jsonMap struct {
	keys []string
	vals []any
}

func (m *jsonMap) Set(key string, value any) *jsonMap {
	for i, k := range m.keys {
		if k == key {
			m.vals[i] = value
			return m
		}
	}
	m.keys = append(m.keys, key)
	m.vals = append(m.vals, value)
	return m
}

func (m *jsonMap) get(key string) (any, bool) {
	if m == nil {
		return nil, false
	}
	for i, k := range m.keys {
		if k == key {
			return m.vals[i], true
		}
	}
	return nil, false
}

func (m *jsonMap) MarshalJSON() ([]byte, error) {
	if m == nil {
		return []byte("null"), nil
	}
	buf := make([]byte, 0, 128*len(m.keys))
	buf = append(buf, '{')
	for i, k := range m.keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		buf = append(buf, kb...)
		buf = append(buf, ':')
		vb, err := json.Marshal(m.vals[i])
		if err != nil {
			return nil, err
		}
		buf = append(buf, vb...)
	}
	buf = append(buf, '}')
	return buf, nil
}

type PortRow struct {
	Asset       string `json:"asset"`
	Port        string `json:"port"`
	Fingerprint string `json:"fingerprint"`
	Host        string `json:"host"`
	PortNum     int    `json:"port_num"`
	Proto       string `json:"proto"`
	Service     string `json:"service"`
	Status      int    `json:"status"`
	Banner      string `json:"banner"`
	Source      string `json:"source"`
}

type EndpointRow struct {
	Host       string  `json:"host"`
	Port       int     `json:"port"`
	Proto      string  `json:"proto"`
	Path       string  `json:"path"`
	Method     string  `json:"method"`
	Source     string  `json:"source"`
	Status     int     `json:"status"`
	Note       string  `json:"note"`
	RespHead   string  `json:"resp_head"`
	RespBody   string  `json:"resp_body"`
	RespSize   int     `json:"resp_size"`
	RespCtype  string  `json:"resp_ctype"`
	RespTrunc  int     `json:"resp_truncated"`
	RespAt     float64 `json:"resp_at"`
	RedirectTo string  `json:"redirect_to"`
	RedirectSt int     `json:"redirect_status"`
	Secrets    string  `json:"secrets_json"`
	SecretsAt  float64 `json:"secrets_at"`
	RDHead     string  `json:"rd_head"`
	RDBody     string  `json:"rd_body"`
	RDSize     int     `json:"rd_size"`
	RDCtype    string  `json:"rd_ctype"`
	RDTrunc    int     `json:"rd_truncated"`
	RDAt       float64 `json:"rd_at"`
}

type SubdomainRow struct {
	Host   string `json:"host"`
	IPs    string `json:"ips"`
	Source string `json:"source"`
}

type Job struct {
	mu sync.Mutex

	ID            string
	Status        string
	Checks        []string
	SID           int64
	BackfillJobID string
	PortMode      string
	PortLabel     string
	FilterPrinter bool
	PortCount     int
	HostPorts     map[string][]int
	Threads       int
	ThreadConfig  Threads
	// EndpointDict 用户在「系统设置 → 字典配置」里填的接口路径字典，默认空＝不探。
	EndpointDict []string

	DoSubdomain bool
	DoPorts     bool
	DoEndpoints bool
	DoPremium   bool

	OnlyHosts map[string]bool

	SubdomainRoots      []string
	SubdomainCandidates int
	SubdomainSkipped    bool
	Subdomains          []SubdomainRow

	Phase     string
	Targets   []string
	Total     int
	Done      int
	StartedAt float64
	Finished  *float64
	Deadline  float64
	Truncated bool
	Message   string
	Note      string

	Rows         []PortRow
	EndpointRows []EndpointRow
	Summary      *jsonMap

	IPRange          *bool
	DiscoveryPorts   []int
	AlivePorts       []int
	FullCapped       *int
	Segments         []string
	AliveHosts       []string
	DiscoveryTotal   *int
	DiscoveryChecked *int

	Probed        int
	NoTarget      bool
	ReusedPorts   int
	AliveMap      map[string]int
	AliveHitPorts []int
	EpDeadline    float64
}

func Now() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func (j *Job) Bump(key string, n int, incDone bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if key != "" && j.Summary != nil {
		cur := 0
		if v, ok := j.Summary.get(key); ok {
			if f, ok := v.(int); ok {
				cur = f
			}
		}
		j.Summary.Set(key, cur+n)
	}
	if incDone {
		j.Done += n
	}
}

func (j *Job) SummaryInt(key string) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.summaryIntLocked(key)
}

func (j *Job) summaryIntLocked(key string) int {
	if j.Summary == nil {
		return 0
	}
	if v, ok := j.Summary.get(key); ok {
		if f, ok := v.(int); ok {
			return f
		}
	}
	return 0
}

func (j *Job) SetSummary(key string, v any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Summary != nil {
		j.Summary.Set(key, v)
	}
}

func (j *Job) AddNote(extra string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Note = joinSpace(j.Note, extra)
}

func (j *Job) AddMessage(extra string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Message = joinSpace(j.Message, extra)
}

func (j *Job) SetPhase(v string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Phase = v
}

func (j *Job) MarkTruncated() {
	j.mu.Lock()
	j.Truncated = true
	j.mu.Unlock()
}

func (j *Job) InDeadline() bool {
	j.mu.Lock()
	d := j.Deadline
	j.mu.Unlock()
	return d > 0 && Now() >= d
}

func (j *Job) EpDeadlinePassed() bool {
	j.mu.Lock()
	d := j.EpDeadline
	j.mu.Unlock()
	return d > 0 && Now() >= d
}

func (j *Job) SetEpDeadline(v float64) {
	j.mu.Lock()
	j.EpDeadline = v
	j.mu.Unlock()
}

func (j *Job) SetDeadline(v float64) {
	j.mu.Lock()
	j.Deadline = v
	j.mu.Unlock()
}

func (j *Job) ResetProgress(total int) {
	j.mu.Lock()
	j.Done = 0
	j.Total = total
	j.mu.Unlock()
}

func (j *Job) BumpProbed() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Probed++
	return j.Probed
}

func (j *Job) AddRow(r PortRow) {
	j.mu.Lock()
	j.Rows = append(j.Rows, r)
	j.mu.Unlock()
}

func (j *Job) SetSubdomains(rows []SubdomainRow) {
	j.mu.Lock()
	j.Subdomains = rows
	j.mu.Unlock()
}

func joinSpace(a, b string) string {
	return trimSpace(a + " " + b)
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && isSpaceByte(s[start]) {
		start++
	}
	for end > start && isSpaceByte(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

var (
	jobsMu   sync.Mutex
	jobs     = map[string]*Job{}
	jobOrder []string
)

func GetJob(jid string) *Job {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	return jobs[jid]
}

func RunningJobs(sid int64) []*Job {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	out := make([]*Job, 0, 2)
	for _, j := range jobs {
		if j.SID == sid && j.Status == "running" {
			out = append(out, j)
		}
	}
	return out
}

func (j *Job) register() {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	jobs[j.ID] = j
	jobOrder = append(jobOrder, j.ID)
	for len(jobOrder) > MAX_JOBS {
		old := jobOrder[0]
		jobOrder = jobOrder[1:]
		delete(jobs, old)
	}
}

func (j *Job) JobBrief(kind string) *jsonMap {
	j.mu.Lock()
	defer j.mu.Unlock()
	if kind == "" {
		kind = "domain"
		if j.IPRange != nil && *j.IPRange {
			kind = "ip"
		}
	}
	checks := j.Checks
	if checks == nil {
		checks = []string{}
	}
	return (&jsonMap{}).
		Set("kind", kind).
		Set("job_id", j.ID).
		Set("status", j.Status).
		Set("total", j.Total).
		Set("done", j.Done).
		Set("phase", j.Phase).
		Set("checks", checks).
		Set("port_label", j.PortLabel).
		Set("note", j.Note).
		Set("message", j.Message).
		Set("threads", j.Threads)
}

func (j *Job) View() *jsonMap {
	j.mu.Lock()
	defer j.mu.Unlock()
	m := (&jsonMap{}).
		Set("job_id", j.ID).
		Set("status", j.Status).
		Set("checks", nonNilStrings(copyStrings(j.Checks))).
		Set("port_mode", j.PortMode).
		Set("port_label", j.PortLabel).
		Set("port_count", j.PortCount).
		Set("targets", nonNilStrings(copyStrings(j.Targets))).
		Set("total", j.Total).
		Set("done", j.Done).
		Set("started_at", j.StartedAt)
	if j.Finished == nil {
		m.Set("finished_at", nil)
	} else {
		m.Set("finished_at", *j.Finished)
	}
	m.Set("message", j.Message).
		Set("note", j.Note).
		Set("subdomain_skipped", j.SubdomainSkipped).
		Set("threads", j.Threads).
		Set("thread_config", j.ThreadConfig).
		Set("phase", j.Phase).
		Set("do_subdomain", j.DoSubdomain).
		Set("do_ports", j.DoPorts).
		Set("subdomain_roots", nonNilStrings(copyStrings(j.SubdomainRoots))).
		Set("subdomain_candidates", j.SubdomainCandidates).
		Set("subdomains", nonNilSubdomains(copySubdomains(j.Subdomains))).
		Set("rows", nonNilPortRows(copyPortRows(j.Rows))).
		Set("endpoint_rows", nonNilEndpointRows(copyEndpointRows(j.EndpointRows))).
		Set("summary", j.summaryCopy())
	if j.IPRange == nil {
		m.Set("ip_range", nil)
	} else {
		m.Set("ip_range", *j.IPRange)
	}
	m.Set("alive_hosts", nilIfNilStrings(copyStrings(j.AliveHosts))).
		Set("segments", nilIfNilStrings(copyStrings(j.Segments)))
	if j.DiscoveryTotal == nil {
		m.Set("discovery_total", nil)
	} else {
		m.Set("discovery_total", *j.DiscoveryTotal)
	}
	if j.DiscoveryChecked == nil {
		m.Set("discovery_checked", nil)
	} else {
		m.Set("discovery_checked", *j.DiscoveryChecked)
	}
	if j.AlivePorts == nil {
		m.Set("alive_ports", nil)
	} else {
		m.Set("alive_ports", append([]int(nil), j.AlivePorts...))
	}
	if j.FullCapped == nil {
		m.Set("full_capped", nil)
	} else {
		m.Set("full_capped", *j.FullCapped)
	}
	if j.DiscoveryPorts == nil {
		m.Set("discovery_ports", nil)
	} else {
		m.Set("discovery_ports", append([]int(nil), j.DiscoveryPorts...))
	}
	return m
}

func (j *Job) summaryCopy() *jsonMap {
	if j.Summary == nil {
		return nil
	}
	cp := &jsonMap{
		keys: append([]string(nil), j.Summary.keys...),
		vals: append([]any(nil), j.Summary.vals...),
	}
	return cp
}

func copyStrings(v []string) []string {
	if v == nil {
		return nil
	}
	return append([]string(nil), v...)
}

func copyPortRows(v []PortRow) []PortRow {
	if v == nil {
		return nil
	}
	return append([]PortRow(nil), v...)
}

func copySubdomains(v []SubdomainRow) []SubdomainRow {
	if v == nil {
		return nil
	}
	return append([]SubdomainRow(nil), v...)
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nilIfNilStrings(v []string) any {
	if v == nil {
		return nil
	}
	return v
}

func nonNilPortRows(v []PortRow) []PortRow {
	if v == nil {
		return []PortRow{}
	}
	return v
}

func nonNilSubdomains(v []SubdomainRow) []SubdomainRow {
	if v == nil {
		return []SubdomainRow{}
	}
	return v
}

func copyEndpointRows(v []EndpointRow) []EndpointRow {
	if v == nil {
		return nil
	}
	return append([]EndpointRow(nil), v...)
}

func nonNilEndpointRows(v []EndpointRow) []EndpointRow {
	if v == nil {
		return []EndpointRow{}
	}
	return v
}

// Snapshot returns a strongly-typed copy of the job's current state and results.
// Used by the chained full-discovery flow (and available to other callers)
// without going through the JSON view.
func (j *Job) Snapshot() (status string, finished bool, subs []SubdomainRow, ports []PortRow, endpoints []EndpointRow) {
	if j == nil {
		return "", false, nil, nil, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	status = j.Status
	finished = j.Finished != nil
	subs = append([]SubdomainRow(nil), j.Subdomains...)
	ports = append([]PortRow(nil), j.Rows...)
	endpoints = append([]EndpointRow(nil), j.EndpointRows...)
	return
}
