import { http } from "@/lib/api";

export type AssetCheckStatus = "running" | "completed" | "failed" | "interrupted";

export interface AssetCheckRow {
  host: string;
  port?: string;
  port_num?: number;
  proto?: string;
  service?: string;
  fingerprint?: string;
  banner?: string;
  status?: number;
  path?: string;
  method?: string;
  source?: string;
  ips?: string;
  note?: string;
  [key: string]: unknown;
}

export interface AssetCheckView {
  job_id: string;
  status: AssetCheckStatus;
  checks: string[];
  port_mode: string;
  port_label: string;
  port_count: number;
  targets: string[];
  total: number;
  done: number;
  started_at: number;
  finished_at?: number | null;
  message: string;
  note: string;
  phase: string;
  do_subdomain: boolean;
  do_ports: boolean;
  subdomains: AssetCheckRow[];
  rows: AssetCheckRow[];
  endpoint_rows?: AssetCheckRow[];
  summary: Record<string, unknown> | null;
  ip_range?: boolean | null;
  alive_hosts?: string[] | null;
  segments?: string[] | null;
  alive_ports?: number[] | null;
}

export interface PortPreset {
  key: string;
  name: string;
  count: number;
  total: number;
  text: string;
  text_all: string;
  note: string;
}

export interface PortConfig {
  mode: string;
  filter_printer: boolean;
  custom_text: string;
  custom_count: number;
  presets: PortPreset[];
  scan_threads: number;
  hosts_cap: number;
  hosts_cap_full: number;
}

export function getPortConfig() {
  return http<PortConfig>("/port-config");
}

export function putPortConfig(body: Partial<PortConfig>) {
  return http<{ ok: boolean }>("/port-config", { method: "PUT", body: JSON.stringify(body) });
}

export function getAssetCheck(jid: string) {
  return http<AssetCheckView>(`/asset-checks/${encodeURIComponent(jid)}`);
}

export function startAssetCheck(body: {
  hosts: string[];
  checks: string[];
  port_mode?: string;
  custom_ports?: string;
}) {
  return http<{ job_id: string; status: string }>("/asset-checks", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function checkAssetFindJob(id: string, body: { checks: string[]; port_mode?: string; custom_ports?: string }) {
  return http<{ job_id: string; status: string }>(`/assetfind/jobs/${encodeURIComponent(id)}/check`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function scanIPRanges(id: string, body: { checks?: string[]; port_mode?: string; custom_ports?: string }) {
  return http<{ job_id: string; status: string }>(`/assetfind/jobs/${encodeURIComponent(id)}/scan-ip-ranges`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function deleteAssetCheck(jid: string) {
  return http<{ ok: boolean }>(`/asset-checks/${encodeURIComponent(jid)}`, { method: "DELETE" });
}
