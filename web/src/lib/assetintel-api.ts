import { http } from "@/lib/api";

export interface IntelHit {
  host: string;
  source: string;
  evidence: string;
}

export interface IntelView {
  job_id: string;
  roots: string[];
  status: "running" | "done";
  hits: IntelHit[];
  warnings: string[];
  total: number;
  started_at: string;
  finished_at?: string | null;
  llm_used?: boolean;
  ai_stats?: {
    models: number;
    mode: string;
    domains: number;
    apps: number;
    accounts: number;
    miniprograms: number;
    brands: number;
  } | null;
}

export interface IntelSources {
  ct: boolean;
  dns: boolean;
  search: boolean;
  open: boolean;
  cyber: boolean;
  github: boolean;
  code: boolean;
}

export interface IntelKeys {
  fofa?: string;
  quake?: string;
  shodan?: string;
  hunter?: string;
  zoomeye?: string;
  censys?: string;
  netlas?: string;
  zerozero?: string;
  github_token?: string;
}

export function collectIntel(body: { roots: string[]; name?: string; use_llm?: boolean; sources?: IntelSources; keys?: IntelKeys }) {
  return http<{ job_id: string; status: string }>("/asset-intel/collect", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function getIntelJob(jid: string) {
  return http<IntelView>(`/asset-intel/jobs/${encodeURIComponent(jid)}`);
}

export function deleteIntelJob(jid: string) {
  return http<{ ok: boolean }>(`/asset-intel/jobs/${encodeURIComponent(jid)}`, { method: "DELETE" });
}
