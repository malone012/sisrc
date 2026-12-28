"use client";

import * as React from "react";
import { RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { http } from "@/lib/api";

interface Candidate {
  id: number;
  title: string;
  detail: string;
  severity: string;
  status: string;
  review_note: string;
  created_at: string;
}
interface Evaluation {
  id: number;
  endpoint_key: string;
  verdict: string;
  confidence: number;
  reason: string;
  created_at: string;
}
interface SecurityEvent {
  id: number;
  category: string;
  severity: string;
  detail: string;
  created_at: string;
}
interface TodoItem {
  step: string;
  state: string;
  depends_on?: string;
}
interface Recovery {
  id: number;
  finding_id: number;
  status: string;
  reason: string;
  attempts: number;
}

export function ArtexParityTab({ taskId }: { taskId: string }) {
  const [candidates, setCandidates] = React.useState<Candidate[]>([]);
  const [evaluations, setEvaluations] = React.useState<Evaluation[]>([]);
  const [events, setEvents] = React.useState<SecurityEvent[]>([]);
  const [todos, setTodos] = React.useState<TodoItem[]>([]);
  const [recoveries, setRecoveries] = React.useState<Recovery[]>([]);
  const [tokenLimit, setTokenLimit] = React.useState(0);
  const [tokenUsed, setTokenUsed] = React.useState(0);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [c, e, s, t, r, task] = await Promise.all([
        http<{ items: Candidate[] }>(`/finding-candidates?task_id=${taskId}`),
        http<{ items: Evaluation[] }>(`/honeypot/evaluations?task_id=${taskId}`),
        http<{ items: SecurityEvent[] }>(`/security-events?task_id=${taskId}`),
        http<{ items: TodoItem[] }>(`/tasks/${taskId}/todolist`),
        http<{ items: Recovery[] }>(`/finding-report-recoveries?task_id=${taskId}`),
        http<{ token_limit?: number; token_used?: number }>(`/tasks/${taskId}`),
      ]);
      setCandidates(c.items);
      setEvaluations(e.items);
      setEvents(s.items);
      setTodos(t.items);
      setRecoveries(r.items);
      setTokenLimit(task.token_limit ?? 0);
      setTokenUsed(task.token_used ?? 0);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载对齐能力数据失败");
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const reviewCandidate = async (id: number, action: "accept" | "merge" | "reject") => {
    if (action === "merge") {
      const raw = window.prompt("输入要合并到的正式发现 ID：");
      if (!raw) return;
      const mergeInto = Number(raw);
      if (!Number.isInteger(mergeInto) || mergeInto <= 0) return;
      await postReview(id, action, mergeInto);
      return;
    }
    if (action === "reject" && !window.confirm("驳回该发现候选？")) return;
    await postReview(id, action, 0);
  };

  const postReview = async (id: number, action: string, mergeInto: number) => {
    try {
      await http(`/finding-candidates/${id}/review`, {
        method: "POST",
        body: JSON.stringify({ action, merge_into: mergeInto }),
      });
      toast.success("候选审核完成");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "审核失败");
    }
  };

  const saveTokenLimit = async () => {
    try {
      await http(`/tasks/${taskId}/token-limit`, {
        method: "PUT",
        body: JSON.stringify({ token_limit: tokenLimit }),
      });
      toast.success("Token 上限已保存；触顶后自动暂停并通知");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存失败");
    }
  };

  const requestRecovery = async (findingId: number) => {
    try {
      await http("/finding-report-recoveries", {
        method: "POST",
        body: JSON.stringify({ task_id: taskId, finding_id: findingId, reason: "手动请求自动补齐报告正文" }),
      });
      toast.success("已入队，后台报告恢复器将自动撰写正文");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "请求失败");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold">ARTEX 对齐能力</h2>
          <p className="text-muted-foreground mt-1 text-xs">
            发现候选审核、任务累计 Token 上限、蜜罐 LLM 评估、安全事件、报告恢复与共享规划待办。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCwIcon className="mr-1.5 size-4" />刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">累计 Token 上限</CardTitle>
          <CardDescription>已用 {tokenUsed.toLocaleString()} tokens；上限 0 表示不限，触顶后自动暂停并通知。</CardDescription>
        </CardHeader>
        <CardContent className="flex items-center gap-2">
          <Input
            type="number"
            min={0}
            className="w-48"
            value={tokenLimit}
            onChange={(e) => setTokenLimit(Math.max(0, Number(e.target.value)))}
          />
          <Button size="sm" onClick={() => void saveTokenLimit()}>保存</Button>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle className="text-base">发现候选审核（{candidates.length}）</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {candidates.length === 0 ? <p className="text-muted-foreground text-xs">暂无候选</p> : candidates.map((c) => (
              <div key={c.id} className="rounded-md border p-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">{c.title}</span>
                  <Badge variant={c.status === "pending" ? "outline" : "secondary"}>{c.status}</Badge>
                </div>
                <p className="text-muted-foreground mt-1 line-clamp-2">{c.detail}</p>
                {c.status === "pending" && (
                  <div className="mt-2 flex gap-1">
                    <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" onClick={() => void reviewCandidate(c.id, "accept")}>采纳</Button>
                    <Button size="sm" variant="ghost" className="h-6 px-2 text-[11px]" onClick={() => void reviewCandidate(c.id, "merge")}>合并</Button>
                    <Button size="sm" variant="ghost" className="h-6 px-2 text-[11px]" onClick={() => void reviewCandidate(c.id, "reject")}>驳回</Button>
                  </div>
                )}
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle className="text-base">蜜罐 LLM 评估（{evaluations.length}）</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {evaluations.length === 0 ? <p className="text-muted-foreground text-xs">暂无评估</p> : evaluations.map((e) => (
              <div key={e.id} className="rounded-md border p-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono">{e.endpoint_key}</span>
                  <Badge variant="outline">{e.verdict}</Badge>
                </div>
                <p className="text-muted-foreground mt-1">{e.reason}</p>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle className="text-base">安全事件（{events.length}）</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {events.length === 0 ? <p className="text-muted-foreground text-xs">暂无安全事件</p> : events.map((e) => (
              <div key={e.id} className="rounded-md border p-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">{e.category}</span>
                  <Badge variant="outline">{e.severity}</Badge>
                </div>
                <p className="text-muted-foreground mt-1">{e.detail}</p>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle className="text-base">共享规划待办（{todos.length}）</CardTitle></CardHeader>
          <CardContent className="space-y-1">
            {todos.length === 0 ? <p className="text-muted-foreground text-xs">planner 尚未写入共享 todolist</p> : todos.map((item, i) => (
              <div key={i} className="flex items-center justify-between gap-2 rounded-md border p-2 text-xs">
                <span>{item.step}</span>
                <Badge variant={item.state === "done" ? "default" : "outline"}>{item.state}</Badge>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {recoveries.length > 0 && (
        <Card>
          <CardHeader><CardTitle className="text-base">报告恢复记录（{recoveries.length}）</CardTitle></CardHeader>
          <CardContent className="space-y-1">
            {recoveries.map((r) => (
              <div key={r.id} className="flex items-center justify-between text-xs">
                <span>发现 #{r.finding_id} · {r.reason}</span>
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{r.status}（{r.attempts} 次）</Badge>
                  {r.status !== "done" && (
                    <Button size="sm" variant="ghost" className="h-6 px-2 text-[11px]" onClick={() => void requestRecovery(r.finding_id)}>
                      立即补齐
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
