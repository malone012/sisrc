"use client";

import * as React from "react";

import { RefreshCwIcon, SaveIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { http } from "@/lib/api";
import { type SandboxPolicy, type SandboxPolicyResponse, sandboxApi } from "@/lib/sandbox-api";

const DEFAULT_POLICY: SandboxPolicy = {
  enabled: true,
  honeypot_avoidance: true,
  require_health_check: true,
  read_only_rootfs: true,
  non_root: true,
  cpu: 1,
  memory_mib: 1024,
  pids_limit: 256,
  evidence_bytes: 2 << 30,
  evidence_files: 256,
};

export default function SandboxPolicyPage() {
  const [policy, setPolicy] = React.useState<SandboxPolicy>(DEFAULT_POLICY);
  const [health, setHealth] = React.useState<SandboxPolicyResponse["health"] | null>(null);
  const [ruleCount, setRuleCount] = React.useState(0);
  const [probeURL, setProbeURL] = React.useState("");
  const [probeResult, setProbeResult] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await sandboxApi.getPolicy();
      setPolicy(res.policy);
      setHealth(res.health);
      setRuleCount(res.rule_count);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载沙箱策略失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const update = <K extends keyof SandboxPolicy>(key: K, value: SandboxPolicy[K]) =>
    setPolicy((prev) => ({ ...prev, [key]: value }));

  const save = async () => {
    setSaving(true);
    try {
      await sandboxApi.putPolicy(policy);
      // Hot-apply to newly created Runners without restarting the control plane.
      await http("/sandbox/runtime-config", { method: "PUT", body: JSON.stringify(policy) });
      await load();
      toast.success("沙箱隔离策略已保存并热生效；仅影响之后新建的任务");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  };

  const checkRule = async () => {
    if (!probeURL.trim()) return;
    try {
      const res = await sandboxApi.matchRule(probeURL.trim());
      setProbeResult(res.matched ? `命中 ${res.rule.id}：${res.rule.reason}` : "未命中蜜罐精确规避规则");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "规则检测失败");
    }
  };

  const healthItems = health
    ? [
        { label: "任务出口闸门", ok: health.egress_gate },
        { label: "精确规避规则库", ok: health.honeypot_rules && health.rule_count > 0 },
        { label: "被动蜜罐观测器", ok: health.passive_observer },
        { label: "拦截规则引擎", ok: health.intercept_engine },
        { label: "本机 Docker 后端", ok: health.docker_available },
        { label: "Supervisor mTLS", ok: health.supervisor_ready },
        { label: "容器隔离已启用", ok: health.container_isolation },
      ]
    : [];

  return (
    <div className="mx-auto w-full max-w-4xl space-y-6 p-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">沙箱隔离与蜜罐规避</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            参考 ARTEX-Pro 的「沙箱隔离与蜜罐捕获对抗」策略：默认开启，创建任务时固化执行策略；
            出口按固定线索分级处置，高置信度自动精确规避端点并阻断关联意图，WAF / 限流不构成蜜罐结论。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCwIcon className="mr-1.5 size-4" />
          刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheckIcon className="size-5" />
            隔离策略与健康检查
          </CardTitle>
          <CardDescription>
            修改总开关不会改变已创建任务的执行策略；健康检查未通过时，系统拒绝创建需要隔离的任务。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label>沙箱隔离与蜜罐捕获对抗</Label>
              <p className="text-muted-foreground text-xs">总开关；默认开启，关闭后新任务不能单独开启隔离</p>
            </div>
            <Switch checked={policy.enabled} onCheckedChange={(v) => update("enabled", v)} disabled={loading} />
          </div>

          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label>目标侧蜜罐识别与规避</Label>
              <p className="text-muted-foreground text-xs">
                出口有界采样固定线索；高置信度自动精确规避端点，中低置信度仅上报待复核
              </p>
            </div>
            <Switch
              checked={policy.honeypot_avoidance}
              onCheckedChange={(v) => update("honeypot_avoidance", v)}
              disabled={loading || !policy.enabled}
            />
          </div>

          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label>创建时健康检查门禁</Label>
              <p className="text-muted-foreground text-xs">任一隔离边界未就绪时拒绝创建需要隔离的任务</p>
            </div>
            <Switch
              checked={policy.require_health_check}
              onCheckedChange={(v) => update("require_health_check", v)}
              disabled={loading || !policy.enabled}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex items-center justify-between rounded-md border p-3">
              <div>
                <Label>只读根文件系统</Label>
                <p className="text-muted-foreground text-xs">执行面策略（本机受控出口模式为声明式）</p>
              </div>
              <Switch checked={policy.read_only_rootfs} onCheckedChange={(v) => update("read_only_rootfs", v)} />
            </div>
            <div className="flex items-center justify-between rounded-md border p-3">
              <div>
                <Label>非 root 执行</Label>
                <p className="text-muted-foreground text-xs">执行面策略（本机受控出口模式为声明式）</p>
              </div>
              <Switch checked={policy.non_root} onCheckedChange={(v) => update("non_root", v)} />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="sb-cpu">CPU 上限（逻辑核）</Label>
              <Input
                id="sb-cpu"
                type="number"
                min={1}
                max={64}
                value={policy.cpu}
                onChange={(e) => update("cpu", Number(e.target.value))}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="sb-mem">内存上限（MiB）</Label>
              <Input
                id="sb-mem"
                type="number"
                min={128}
                max={65536}
                value={policy.memory_mib}
                onChange={(e) => update("memory_mib", Number(e.target.value))}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="sb-pids">进程/线程上限</Label>
              <Input
                id="sb-pids"
                type="number"
                min={16}
                max={8192}
                value={policy.pids_limit}
                onChange={(e) => update("pids_limit", Number(e.target.value))}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="sb-evidence">单任务证据总量（MiB）</Label>
              <Input
                id="sb-evidence"
                type="number"
                min={1}
                max={65536}
                value={Math.round(policy.evidence_bytes / (1 << 20))}
                onChange={(e) => update("evidence_bytes", Math.max(1, Number(e.target.value)) * (1 << 20))}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="sb-files">单任务证据文件数</Label>
              <Input
                id="sb-files"
                type="number"
                min={1}
                max={10000}
                value={policy.evidence_files}
                onChange={(e) => update("evidence_files", Number(e.target.value))}
              />
            </div>
          </div>

          <div className="flex justify-end">
            <Button onClick={() => void save()} disabled={saving || loading}>
              <SaveIcon className="mr-1.5 size-4" />
              保存策略
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 sm:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">隔离边界健康状态</CardTitle>
            <CardDescription>
              运行时 {health?.runtime ?? "sisrc-task-egress"} · 精确规避规则 {ruleCount} 条
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {healthItems.map((item) => (
              <div key={item.label} className="flex items-center justify-between text-sm">
                <span>{item.label}</span>
                <Badge variant={item.ok ? "default" : "destructive"}>{item.ok ? "就绪" : "未就绪"}</Badge>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              精确规避规则检测
            </CardTitle>
            <CardDescription>输入完整 URL，检查是否命中蜜罐/敏感域名精确规则库</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="flex gap-2">
              <Input
                placeholder="https://example.com/path"
                value={probeURL}
                onChange={(e) => setProbeURL(e.target.value)}
              />
              <Button variant="outline" onClick={() => void checkRule()}>
                检测
              </Button>
            </div>
            {probeResult && <p className="text-muted-foreground text-xs">{probeResult}</p>}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
