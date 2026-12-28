"use client";

import * as React from "react";

import { RefreshCwIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  SANDBOX_SIGNAL_LABELS,
  SANDBOX_STATUS_LABELS,
  type SandboxHoneypotEndpoint,
  type SandboxTaskStatus,
  sandboxApi,
} from "@/lib/sandbox-api";

const STATUS_FILTERS = [
  { key: "", label: "全部" },
  { key: "pending", label: "待复核" },
  { key: "isolated", label: "已隔离" },
  { key: "avoided", label: "已规避" },
  { key: "dismissed", label: "非蜜罐" },
];

const STATUS_VARIANT: Record<string, "default" | "secondary" | "outline" | "destructive"> = {
  pending: "outline",
  isolated: "destructive",
  avoided: "secondary",
  dismissed: "default",
};

export function SandboxHoneypotTab({ taskId }: { taskId: string }) {
  const [status, setStatus] = React.useState<SandboxTaskStatus | null>(null);
  const [items, setItems] = React.useState<SandboxHoneypotEndpoint[]>([]);
  const [filter, setFilter] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [busyKey, setBusyKey] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [s, e] = await Promise.all([sandboxApi.taskStatus(taskId), sandboxApi.endpoints(taskId, filter, 100, 0)]);
      setStatus(s);
      setItems(e.items);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载蜜罐端点失败");
    } finally {
      setLoading(false);
    }
  }, [taskId, filter]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const review = async (ep: SandboxHoneypotEndpoint, action: "isolate" | "avoid" | "dismiss" | "review") => {
    const labels: Record<typeof action, string> = {
      isolate: "确认隔离该精确端点？将写入精确规避规则并阻断关联意图，不影响同任务其他资产。",
      avoid: "解除该端点的规避规则？",
      dismiss: "标记为非蜜罐并关闭该端点规避规则？",
      review: "恢复为待复核？此前关闭的拦截规则将保持关闭。",
    };
    if (!window.confirm(labels[action])) return;
    setBusyKey(`${ep.endpoint_key}:${action}`);
    try {
      await sandboxApi.reviewEndpoint({ taskId, endpointKey: ep.endpoint_key, action });
      toast.success("处置已生效");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "处置失败");
    } finally {
      setBusyKey("");
    }
  };

  const summary = status?.summary;

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold">
            <ShieldCheckIcon className="size-5" />
            蜜罐识别与规避
          </h2>
          <p className="text-muted-foreground mt-1 text-xs">
            按规范化主机、协议与端口去重；高置信度固定线索自动精确规避端点并阻断关联意图，中低置信度仅待复核。
            WAF、限流与普通错误响应不构成蜜罐结论。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCwIcon className="mr-1.5 size-4" />
          刷新
        </Button>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={status?.isolation ? "default" : "outline"}>
          沙箱隔离：{status?.isolation ? "已启用" : "未启用"}
        </Badge>
        <Badge variant="outline">精确规则库：{status?.rule_count ?? 0} 条</Badge>
        {STATUS_FILTERS.map((f) => {
          const count = f.key ? (summary?.[f.key as keyof NonNullable<typeof summary>] ?? 0) : (summary?.total ?? 0);
          const active = filter === f.key;
          return (
            <Button
              key={f.label}
              size="sm"
              variant={active ? "secondary" : "ghost"}
              onClick={() => setFilter(f.key)}
              className="h-7 px-2 text-xs"
            >
              {f.label} <span className="ml-1 font-mono">{count}</span>
            </Button>
          );
        })}
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4" />
            端点线索明细
          </CardTitle>
          <CardDescription>仅精确端点级处置；操作员确认隔离或解除规避不会暂停同任务其他资产。</CardDescription>
        </CardHeader>
        <CardContent>
          {items.length === 0 ? (
            <p className="text-muted-foreground py-8 text-center text-sm">
              {loading ? "加载中..." : "暂无目标侧蜜罐端点线索"}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>精确端点</TableHead>
                  <TableHead>固定线索</TableHead>
                  <TableHead>置信度</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>精确规避规则</TableHead>
                  <TableHead>记录时间</TableHead>
                  <TableHead className="text-right">处置</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((ep) => (
                  <TableRow key={ep.id}>
                    <TableCell className="font-mono text-xs">{ep.endpoint_key}</TableCell>
                    <TableCell className="text-xs">{SANDBOX_SIGNAL_LABELS[ep.signal] ?? ep.signal}</TableCell>
                    <TableCell className="text-xs">{ep.confidence}</TableCell>
                    <TableCell>
                      <Badge variant={STATUS_VARIANT[ep.status] ?? "outline"} className="text-[10px]">
                        {SANDBOX_STATUS_LABELS[ep.status] ?? ep.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-56 truncate font-mono text-[11px]" title={ep.rule_pattern}>
                      {ep.rule_pattern || ep.rule_id || "—"}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">{ep.created_at}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1">
                        {ep.status !== "isolated" && (
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            disabled={busyKey !== ""}
                            onClick={() => void review(ep, "isolate")}
                          >
                            确认隔离
                          </Button>
                        )}
                        {(ep.status === "isolated" || ep.status === "avoided") && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-[11px]"
                            disabled={busyKey !== ""}
                            onClick={() => void review(ep, "avoid")}
                          >
                            解除规避
                          </Button>
                        )}
                        {ep.status !== "dismissed" && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-[11px]"
                            disabled={busyKey !== ""}
                            onClick={() => void review(ep, "dismiss")}
                          >
                            标记非蜜罐
                          </Button>
                        )}
                        {ep.status === "dismissed" && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-[11px]"
                            disabled={busyKey !== ""}
                            onClick={() => void review(ep, "review")}
                          >
                            恢复待复核
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
