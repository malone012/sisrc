package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/dukeimp/sisrc/internal/assetcheck"
	pgdb "github.com/dukeimp/sisrc/internal/db"
)

// assetCheckStore implements assetcheck.Store on top of the asset_check_* tables.
// The engine's sid is an int64 scope id; we use it as-is and key results by jid
// (the job id) so multiple jobs never mix their rows.
type assetCheckStore struct {
	pg  *pgdb.DB
	jid string
}

func (s *assetCheckStore) Settings(ctx context.Context) map[string]string {
	out := map[string]string{}
	if s == nil || s.pg == nil {
		return out
	}
	rows, err := s.pg.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			out[k] = v
		}
	}
	return out
}

func (s *assetCheckStore) WordDict(ctx context.Context, key string, normalize bool) []string {
	raw := strings.TrimSpace(s.Settings(ctx)[key])
	if raw == "" {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, line := range strings.Split(raw, "\n") {
		w := strings.TrimSpace(line)
		if w == "" || strings.HasPrefix(w, "#") || seen[w] {
			continue
		}
		if normalize {
			w = strings.ToLower(w)
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

func tsOrNil(f float64) any {
	if f <= 0 {
		return nil
	}
	return time.UnixMilli(int64(f * 1000)).UTC()
}

func (s *assetCheckStore) SaveJobStart(ctx context.Context, job *assetcheck.Job) error {
	if s == nil || s.pg == nil || job == nil {
		return nil
	}
	v := job.View()
	checks := []string{}
	for _, c := range job.Checks {
		checks = append(checks, c)
	}
	targets := []string{}
	for _, t := range job.Targets {
		targets = append(targets, t)
	}
	start := time.UnixMilli(int64(job.StartedAt * 1000)).UTC()
	summary, _ := json.Marshal(v)
	_, err := s.pg.ExecContext(ctx, `
		INSERT INTO asset_check_jobs(jid, sid, status, checks, targets, port_mode, phase, total, done, summary, started_at, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (jid) DO NOTHING`,
		job.ID, job.SID, job.Status, checks, targets, job.PortMode, job.Phase,
		job.Total, job.Done, string(summary), start, start)
	return err
}

func (s *assetCheckStore) SaveJobFinish(ctx context.Context, job *assetcheck.Job) error {
	if s == nil || s.pg == nil || job == nil {
		return nil
	}
	v := job.View()
	summary, _ := json.Marshal(v)
	var finished any
	if job.Finished != nil {
		finished = time.UnixMilli(int64(*job.Finished * 1000)).UTC()
	}
	_, err := s.pg.ExecContext(ctx, `
		UPDATE asset_check_jobs
		SET status=$2, phase=$3, total=$4, done=$5, message=$6, note=$7, summary=$8, finished_at=$9
		WHERE jid=$1`,
		job.ID, job.Status, job.Phase, job.Total, job.Done, job.Message, job.Note,
		string(summary), finished)
	return err
}

func (s *assetCheckStore) AssetSetItems(ctx context.Context, sid int64, verifiedOnly bool) ([]assetcheck.AssetSetItem, error) {
	// Seeds for subdomain enumeration: use the passive assetfind items for this
	// scope's most recent job. Empty is fine — the engine falls back to roots.
	out := []assetcheck.AssetSetItem{}
	rows, err := s.pg.QueryContext(ctx, `
		SELECT value, http::text
		FROM assetfind_items
		WHERE kind IN ('subdomain','web')
		ORDER BY id DESC LIMIT 500`)
	if err != nil {
		return out, nil
	}
	defer rows.Close()
	for rows.Next() {
		var value string
		var httpRaw sql.NullString
		if rows.Scan(&value, &httpRaw) != nil {
			continue
		}
		out = append(out, assetcheck.AssetSetItem{Host: value, Verified: true})
	}
	return out, nil
}

func (s *assetCheckStore) AssetSetPorts(ctx context.Context, sid int64) ([]assetcheck.AssetSetPort, error) {
	out := []assetcheck.AssetSetPort{}
	rows, err := s.pg.QueryContext(ctx, `
		SELECT host, port, proto, service, fingerprint, banner, http_status
		FROM asset_check_ports ORDER BY host, port`)
	if err != nil {
		return out, nil
	}
	defer rows.Close()
	for rows.Next() {
		var p assetcheck.AssetSetPort
		if rows.Scan(&p.Host, &p.Port, &p.Proto, &p.Service, &p.Fingerprint, &p.Banner, &p.HTTPStatus) == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *assetCheckStore) AssetSetEndpoints(ctx context.Context, sid int64) ([]assetcheck.AssetSetEndpoint, error) {
	out := []assetcheck.AssetSetEndpoint{}
	rows, err := s.pg.QueryContext(ctx, `
		SELECT host, port, proto, path, method, source, http_status, note,
		       resp_ctype, resp_size, resp_truncated, redirect_to, redirect_status,
		       rd_size, rd_ctype, secrets_json
		FROM asset_check_endpoints ORDER BY host, port, path`)
	if err != nil {
		return out, nil
	}
	defer rows.Close()
	for rows.Next() {
		var ep assetcheck.AssetSetEndpoint
		if rows.Scan(&ep.Host, &ep.Port, &ep.Proto, &ep.Path, &ep.Method, &ep.Source,
			&ep.HTTPStatus, &ep.Note, &ep.RespCtype, &ep.RespSize, &ep.RespTruncated,
			&ep.RedirectTo, &ep.RedirectStatus, &ep.RDSize, &ep.RDCtype, &ep.SecretsJSON) == nil {
			out = append(out, ep)
		}
	}
	return out, nil
}

func (s *assetCheckStore) AssetSetSaveSubdomains(ctx context.Context, sid int64, items []assetcheck.AssetSetSubdomainWrite, scanAt float64) (int, error) {
	return s.saveSubdomains(ctx, s.jid, items, scanAt)
}

func (s *assetCheckStore) saveSubdomains(ctx context.Context, jid string, items []assetcheck.AssetSetSubdomainWrite, scanAt float64) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	n := 0
	for _, it := range items {
		_, err := s.pg.ExecContext(ctx, `
			INSERT INTO asset_check_subdomains(jid, host, ips, source, scan_at)
			VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (jid, host) DO UPDATE SET
				ips = EXCLUDED.ips, source = EXCLUDED.source, scan_at = EXCLUDED.scan_at`,
			jid, it.Host, it.IPs, it.Source, tsOrNil(scanAt))
		if err == nil {
			n++
		}
	}
	return n, nil
}

func (s *assetCheckStore) AssetSetSavePorts(ctx context.Context, sid int64, items []assetcheck.AssetSetPortWrite, scanAt float64, hosts []string) (int, error) {
	return s.savePorts(ctx, s.jid, items, scanAt)
}

func (s *assetCheckStore) savePorts(ctx context.Context, jid string, items []assetcheck.AssetSetPortWrite, scanAt float64) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	n := 0
	for _, it := range items {
		_, err := s.pg.ExecContext(ctx, `
			INSERT INTO asset_check_ports(jid, host, port, proto, service, fingerprint, banner, http_status, scan_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (jid, host, port) DO UPDATE SET
				proto=EXCLUDED.proto, service=EXCLUDED.service, fingerprint=EXCLUDED.fingerprint,
				banner=EXCLUDED.banner, http_status=EXCLUDED.http_status, scan_at=EXCLUDED.scan_at`,
			jid, it.Host, it.Port, it.Proto, it.Service, it.Fingerprint, it.Banner, it.HTTPStatus, tsOrNil(scanAt))
		if err == nil {
			n++
		}
	}
	return n, nil
}

func (s *assetCheckStore) AssetSetSaveEndpoints(ctx context.Context, sid int64, hosts []string, items []assetcheck.AssetSetEndpointWrite, scanAt float64) (int, error) {
	return s.saveEndpoints(ctx, s.jid, items, scanAt)
}

func (s *assetCheckStore) saveEndpoints(ctx context.Context, jid string, items []assetcheck.AssetSetEndpointWrite, scanAt float64) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	n := 0
	for _, it := range items {
		_, err := s.pg.ExecContext(ctx, `
			INSERT INTO asset_check_endpoints(
				jid, host, port, proto, path, method, source, http_status, note,
				resp_ctype, resp_size, resp_truncated, redirect_to, redirect_status,
				rd_size, rd_ctype, secrets_json, scan_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
			ON CONFLICT (jid, host, port, path, method) DO UPDATE SET
				http_status=EXCLUDED.http_status, note=EXCLUDED.note,
				resp_ctype=EXCLUDED.resp_ctype, resp_size=EXCLUDED.resp_size,
				resp_truncated=EXCLUDED.resp_truncated, redirect_to=EXCLUDED.redirect_to,
				redirect_status=EXCLUDED.redirect_status, rd_size=EXCLUDED.rd_size,
				rd_ctype=EXCLUDED.rd_ctype, secrets_json=EXCLUDED.secrets_json,
				scan_at=EXCLUDED.scan_at`,
			jid, it.Host, it.Port, it.Proto, it.Path, it.Method, it.Source, it.HTTPStatus,
			it.Note, it.RespCtype, it.RespSize, it.RespTruncated, it.RedirectTo,
			it.RedirectStatus, it.RDSize, it.RDCtype, it.SecretsJSON, tsOrNil(scanAt))
		if err == nil {
			n++
		}
	}
	return n, nil
}

func (s *assetCheckStore) AssetfindUpdateFromPorts(ctx context.Context, jobID string, sid int64) (int64, error) {
	// Backfill: copy detected ports into the passive assetfind job's web items.
	if jobID == "" || s.pg == nil {
		return 0, nil
	}
	res, err := s.pg.ExecContext(ctx, `
		INSERT INTO assetfind_items(job_id, kind, value, http)
		SELECT $1, 'web', p.host || ':' || p.port::text,
		       jsonb_build_object('status', p.http_status, 'fingerprint', p.fingerprint)
		FROM asset_check_ports p
		WHERE p.http_status > 0
		ON CONFLICT (job_id, kind, value) DO NOTHING`, jobID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
