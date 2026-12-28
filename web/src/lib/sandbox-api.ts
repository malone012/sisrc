// Sandbox isolation & target-side honeypot avoidance API (ARTEX-Pro parity).
import { http } from "@/lib/api";

export interface SandboxPolicy {
  enabled: boolean;
  honeypot_avoidance: boolean;
  require_health_check: boolean;
  read_only_rootfs: boolean;
  non_root: boolean;
  cpu: number;
  memory_mib: number;
  pids_limit: number;
  evidence_bytes: number;
  evidence_files: number;
}

export interface SandboxHealth {
  egress_gate: boolean;
  honeypot_rules: boolean;
  passive_observer: boolean;
  intercept_engine: boolean;
  docker_available: boolean;
  supervisor_ready: boolean;
  supervisor_required: boolean;
  container_isolation: boolean;
  rule_count: number;
  runtime: string;
  read_only_rootfs: boolean;
  non_root: boolean;
}

export interface SandboxPolicyResponse {
  policy: SandboxPolicy;
  health: SandboxHealth;
  rule_count: number;
}

export interface SandboxHoneypotEndpoint {
  id: number;
  task_id: string;
  endpoint_key: string;
  host: string;
  port: number;
  scheme: string;
  signal: string;
  confidence: "high" | "medium" | "low";
  status: "pending" | "isolated" | "avoided" | "dismissed";
  rule_id: string;
  rule_kind: string;
  rule_pattern: string;
  intent_id?: string;
  evidence: Record<string, unknown>;
  note: string;
  created_at: string;
  updated_at: string;
}

export interface SandboxTaskStatus {
  task_id: string;
  isolation: boolean;
  policy: SandboxPolicy;
  summary: {
    total: number;
    pending: number;
    isolated: number;
    avoided: number;
    dismissed: number;
  };
  rule_count: number;
}

export const sandboxApi = {
  getPolicy: () => http<SandboxPolicyResponse>("/sandbox/policy"),
  putPolicy: (policy: SandboxPolicy) =>
    http<SandboxPolicyResponse>("/sandbox/policy", { method: "PUT", body: JSON.stringify(policy) }),
  taskStatus: (taskId: string) => http<SandboxTaskStatus>(`/sandbox/status?task_id=${encodeURIComponent(taskId)}`),
  endpoints: (taskId: string, status = "", limit = 50, offset = 0) => {
    const p = new URLSearchParams({ task_id: taskId, limit: String(limit), offset: String(offset) });
    if (status) p.set("status", status);
    return http<{ items: SandboxHoneypotEndpoint[]; total: number }>(`/sandbox/honeypot/endpoints?${p}`);
  },
  reviewEndpoint: (input: {
    taskId: string;
    endpointKey: string;
    action: "isolate" | "avoid" | "dismiss" | "review";
    note?: string;
  }) =>
    http<{ endpoint: SandboxHoneypotEndpoint }>("/sandbox/honeypot/endpoints/review", {
      method: "POST",
      body: JSON.stringify({
        task_id: input.taskId,
        endpoint_key: input.endpointKey,
        action: input.action,
        note: input.note ?? "",
      }),
    }),
  matchRule: (url: string) =>
    http<{ count: number; matched: boolean; rule: { id: string; type: number; reason: string } }>(
      `/sandbox/rules?url=${encodeURIComponent(url)}`,
    ),
};

export const SANDBOX_SIGNAL_LABELS: Record<string, string> = {
  deception_fingerprint: "诱饵指纹",
  interaction_trap: "交互陷阱",
  malicious_file_delivery: "恶意序列化载荷",
  honeypot_rule: "精确规避规则",
};

export const SANDBOX_STATUS_LABELS: Record<string, string> = {
  pending: "待复核",
  isolated: "已隔离",
  avoided: "已规避",
  dismissed: "非蜜罐",
};
