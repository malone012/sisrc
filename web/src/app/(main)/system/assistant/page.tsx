"use client";

import * as React from "react";

import { BotIcon, ChevronDownIcon, ChevronRightIcon, Loader2Icon, RefreshCwIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { AssistantPersonaSettings } from "@/components/assistant-persona";
import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  type AssistantCatalogItem,
  type AssistantConfig,
  type AssistantConnection,
  type AssistantRecord,
  type AssistantSettingsResponse,
  assistantApi,
  openAssistantEvents,
} from "@/lib/assistant-api";

import AgentsPage from "../agents/page";

// 事件目录在后端是扁平列表，这里按系统业务域分组，并为每组补充详细过滤项。
const NOTIFICATION_GROUPS: { key: string; label: string; description: string; keys: string[] }[] = [
  {
    key: "task",
    label: "挖掘任务",
    description: "任务创建、排队、开始、暂停、续跑、完成、失败、超时与模型异常",
    keys: [
      "task.created",
      "task.queued",
      "task.started",
      "task.paused",
      "task.resumed",
      "task.finished",
      "task.failed",
      "task.timeout",
      "task.llm_error",
    ],
  },
  {
    key: "finding",
    label: "漏洞情况",
    description: "新增漏洞、处置状态变更与复测结论",
    keys: ["finding.created", "finding.status_changed", "finding.retest"],
  },
  {
    key: "honeypot",
    label: "蜜罐情况",
    description: "蜜罐新信号与研判确认结果",
    keys: ["honeypot.signal", "honeypot.confirmed"],
  },
  {
    key: "waf",
    label: "WAF 拦截",
    description: "任务侧 WAF 识别/确认拦截，以及出口因 WAF 触发的切换",
    keys: ["waf.detected", "waf.blocked", "waf.proxy_switch"],
  },
  {
    key: "network",
    label: "网络异常",
    description: "出口自动切换、无可用节点与出口探测失败",
    keys: ["network.switch", "network.no_usable", "network.probe_failed"],
  },
  {
    key: "governance",
    label: "审批",
    description: "工具调用进入人工审批队列；悬浮助手同步提醒并可直接批准或拒绝，超时后接入 AI 裁决",
    keys: ["approval.pending"],
  },
  { key: "assistant", label: "助手动作", description: "手动或自动动作的真实执行结果", keys: ["assistant.action"] },
];

type FilterOption = { value: string; label: string };

const FINDING_SEVERITY_OPTIONS: FilterOption[] = [
  { value: "critical", label: "严重" },
  { value: "high", label: "高" },
  { value: "medium", label: "中" },
  { value: "low", label: "低" },
];

const HONEYPOT_KIND_OPTIONS: FilterOption[] = [
  { value: "countermeasure", label: "反制型" },
  { value: "consumption", label: "消耗型" },
  { value: "fingerprint", label: "蜜罐指纹" },
  { value: "canary", label: "金丝雀" },
  { value: "honeytool", label: "诱饵触达" },
  { value: "agent_fp", label: "Agent 指纹" },
  { value: "anomaly", label: "行为异常" },
];

const HONEYPOT_STATUS_OPTIONS: FilterOption[] = [
  { value: "observing", label: "观察中" },
  { value: "pending", label: "待研判" },
  { value: "confirmed", label: "已确认" },
  { value: "dismissed", label: "已忽略" },
];

const NETWORK_REASON_OPTIONS: FilterOption[] = [
  { value: "failover", label: "故障切换" },
  { value: "request_error", label: "请求异常" },
  { value: "rotate", label: "定时轮换" },
  { value: "count", label: "次数轮换" },
  { value: "manual_select", label: "手动切换" },
];

function activeFilterValues(current: string[], options: FilterOption[]): Set<string> {
  if (!current.length) return new Set(options.map((option) => option.value));
  return new Set(current);
}

// 空数组表示「全部」，因此取消最后一项时返回 null 由调用方提示保留。
function toggleFilterValue(current: string[], options: FilterOption[], value: string): string[] | null {
  const all = options.map((option) => option.value);
  const active = activeFilterValues(current, options);
  if (active.has(value)) {
    if (active.size === 1) return null;
    active.delete(value);
  } else {
    active.add(value);
  }
  const next = all.filter((item) => active.has(item));
  return next.length === all.length ? [] : next;
}

function NumberInput({
  id,
  value,
  min,
  max,
  onChange,
  className,
}: {
  id: string;
  value: number;
  min: number;
  max: number;
  onChange: (value: number) => void;
  className?: string;
}) {
  const [text, setText] = React.useState(String(value));
  React.useEffect(() => {
    setText(String(value));
  }, [value]);
  return (
    <Input
      id={id}
      type="number"
      min={min}
      max={max}
      value={text}
      className={className ?? "h-8 w-24 text-right"}
      onChange={(event) => {
        const raw = event.target.value;
        setText(raw);
        if (raw.trim() === "") return;
        const parsed = Number(raw);
        if (!Number.isFinite(parsed)) return;
        onChange(Math.min(max, Math.max(min, Math.round(parsed))));
      }}
      onBlur={() => {
        if (text.trim() === "" || !Number.isFinite(Number(text))) setText(String(value));
      }}
    />
  );
}

function TaskIdsInput({ value, onChange }: { value: string[]; onChange: (next: string[]) => void }) {
  const serialized = value.join(",");
  const [text, setText] = React.useState(value.join(", "));
  React.useEffect(() => {
    setText(serialized.split(",").filter(Boolean).join(", "));
  }, [serialized]);
  const commit = () => {
    const tokens = text
      .split(/[\s,，]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    const valid: string[] = [];
    let invalid = false;
    for (const token of tokens) {
      if (/^\d+$/.test(token) && Number(token) > 0) {
        const normalized = String(Number(token));
        if (!valid.includes(normalized)) valid.push(normalized);
      } else {
        invalid = true;
      }
    }
    if (invalid) toast.error("任务 ID 仅支持正整数，无效项已忽略");
    if (valid.join(",") !== serialized) {
      onChange(valid);
    } else {
      setText(valid.join(", "));
    }
  };
  return (
    <Input
      id="notify-task-ids"
      value={text}
      onChange={(event) => setText(event.target.value)}
      onBlur={commit}
      onKeyDown={(event) => {
        if (event.key === "Enter") {
          event.preventDefault();
          commit();
        }
      }}
      placeholder="留空=全部任务，例如 12, 15"
      className="h-8"
    />
  );
}

function FilterCheckbox({
  id,
  label,
  checked,
  onCheckedChange,
}: {
  id: string;
  label: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <div className="flex items-center gap-1.5">
      <Checkbox id={id} checked={checked} onCheckedChange={(value) => onCheckedChange(value === true)} />
      <Label htmlFor={id} className="cursor-pointer font-normal text-xs">
        {label}
      </Label>
    </div>
  );
}

function NotificationGroupFilters({
  groupKey,
  config,
  onChange,
}: {
  groupKey: string;
  config: AssistantConfig;
  onChange: (patch: Partial<AssistantConfig>) => void;
}) {
  if (groupKey === "finding") {
    const active = activeFilterValues(config.finding_notify_severities, FINDING_SEVERITY_OPTIONS);
    return (
      <div className="space-y-2 border-t bg-muted/10 px-3 py-3 pl-10">
        <p className="text-muted-foreground text-xs">通知级别（至少保留一项；全部勾选表示不过滤）</p>
        <div className="flex flex-wrap gap-x-4 gap-y-2">
          {FINDING_SEVERITY_OPTIONS.map((option) => (
            <FilterCheckbox
              key={option.value}
              id={`notify-filter-severity-${option.value}`}
              label={option.label}
              checked={active.has(option.value)}
              onCheckedChange={() => {
                const next = toggleFilterValue(
                  config.finding_notify_severities,
                  FINDING_SEVERITY_OPTIONS,
                  option.value,
                );
                if (next === null) {
                  toast.info("至少保留一个漏洞级别；如需全部关闭请取消上方事件勾选");
                  return;
                }
                onChange({ finding_notify_severities: next });
              }}
            />
          ))}
        </div>
        <p className="text-muted-foreground text-[11px]">
          作用于新增漏洞、状态变更与复测完成；不带级别或未匹配级别的记录不会写入通知记录。
        </p>
      </div>
    );
  }
  if (groupKey === "honeypot") {
    const activeKinds = activeFilterValues(config.honeypot_notify_kinds, HONEYPOT_KIND_OPTIONS);
    const activeStatuses = activeFilterValues(config.honeypot_notify_statuses, HONEYPOT_STATUS_OPTIONS);
    return (
      <div className="space-y-3 border-t bg-muted/10 px-3 py-3 pl-10">
        <div className="space-y-1.5">
          <p className="text-muted-foreground text-xs">蜜罐类型（至少保留一项；全部勾选=全部类型）</p>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {HONEYPOT_KIND_OPTIONS.map((option) => (
              <FilterCheckbox
                key={option.value}
                id={`notify-filter-hp-kind-${option.value}`}
                label={option.label}
                checked={activeKinds.has(option.value)}
                onCheckedChange={() => {
                  const next = toggleFilterValue(config.honeypot_notify_kinds, HONEYPOT_KIND_OPTIONS, option.value);
                  if (next === null) {
                    toast.info("至少保留一种蜜罐类型；如需全部关闭请取消上方事件勾选");
                    return;
                  }
                  onChange({ honeypot_notify_kinds: next });
                }}
              />
            ))}
          </div>
        </div>
        <div className="space-y-1.5">
          <p className="text-muted-foreground text-xs">信号状态（至少保留一项）</p>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {HONEYPOT_STATUS_OPTIONS.map((option) => (
              <FilterCheckbox
                key={option.value}
                id={`notify-filter-hp-status-${option.value}`}
                label={option.label}
                checked={activeStatuses.has(option.value)}
                onCheckedChange={() => {
                  const next = toggleFilterValue(
                    config.honeypot_notify_statuses,
                    HONEYPOT_STATUS_OPTIONS,
                    option.value,
                  );
                  if (next === null) {
                    toast.info("至少保留一种蜜罐状态；如需全部关闭请取消上方事件勾选");
                    return;
                  }
                  onChange({ honeypot_notify_statuses: next });
                }}
              />
            ))}
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-background px-3 py-2">
          <div>
            <Label htmlFor="notify-filter-hp-confidence" className="text-xs">
              最低置信度
            </Label>
            <p className="text-muted-foreground text-[11px]">低于该置信度的蜜罐信号与确认结果不通知（0-100）</p>
          </div>
          <NumberInput
            id="notify-filter-hp-confidence"
            value={config.honeypot_notify_min_confidence}
            min={0}
            max={100}
            onChange={(value) => onChange({ honeypot_notify_min_confidence: value })}
          />
        </div>
      </div>
    );
  }
  if (groupKey === "network") {
    const activeReasons = activeFilterValues(config.network_notify_reasons, NETWORK_REASON_OPTIONS);
    return (
      <div className="space-y-2 border-t bg-muted/10 px-3 py-3 pl-10">
        <p className="text-muted-foreground text-xs">
          出口自动切换原因（至少保留一项；WAF 触发的切换由 WAF 分组的「WAF 触发出口切换」单独控制）
        </p>
        <div className="flex flex-wrap gap-x-4 gap-y-2">
          {NETWORK_REASON_OPTIONS.map((option) => (
            <FilterCheckbox
              key={option.value}
              id={`notify-filter-network-${option.value}`}
              label={option.label}
              checked={activeReasons.has(option.value)}
              onCheckedChange={() => {
                const next = toggleFilterValue(config.network_notify_reasons, NETWORK_REASON_OPTIONS, option.value);
                if (next === null) {
                  toast.info("至少保留一种切换原因；如需全部关闭请取消上方事件勾选");
                  return;
                }
                onChange({ network_notify_reasons: next });
              }}
            />
          ))}
        </div>
      </div>
    );
  }
  return null;
}

function NotificationTreeCard({
  meta,
  config,
  onChange,
}: {
  meta: AssistantSettingsResponse;
  config: AssistantConfig;
  onChange: (patch: Partial<AssistantConfig>) => void;
}) {
  const [collapsed, setCollapsed] = React.useState<Set<string>>(new Set());

  const groups = React.useMemo(() => {
    const byKey = new Map(meta.events.map((event) => [event.key, event]));
    const used = new Set<string>();
    const grouped = NOTIFICATION_GROUPS.map((group) => {
      const items = group.keys
        .map((key) => byKey.get(key))
        .filter((item): item is AssistantCatalogItem => Boolean(item));
      for (const item of items) used.add(item.key);
      return { key: group.key, label: group.label, description: group.description, items };
    });
    const rest = meta.events.filter((event) => !used.has(event.key));
    if (rest.length) grouped.push({ key: "other", label: "其他", description: "其他系统事件", items: rest });
    return grouped.filter((group) => group.items.length > 0);
  }, [meta.events]);

  const allKeys = React.useMemo(() => groups.flatMap((group) => group.items.map((item) => item.key)), [groups]);
  const selectedCount = allKeys.filter((key) => config.notifications[key] === true).length;
  const allSelected = allKeys.length > 0 && selectedCount === allKeys.length;
  const masterOn = config.enabled && config.realtime;
  const allCollapsed = groups.every((group) => collapsed.has(group.key));

  const applySelection = (next: Record<string, boolean>, enabling: boolean) => {
    onChange({
      notifications: next,
      ...(enabling ? { enabled: true, realtime: true } : {}),
    });
  };

  const toggleEvent = (key: string, checked: boolean) => {
    applySelection({ ...config.notifications, [key]: checked }, checked);
  };

  const toggleGroup = (group: { items: AssistantCatalogItem[] }, checked: boolean) => {
    const next = { ...config.notifications };
    for (const item of group.items) next[item.key] = checked;
    applySelection(next, checked);
  };

  const toggleAll = (checked: boolean) => {
    const next = { ...config.notifications };
    for (const key of allKeys) next[key] = checked;
    applySelection(next, checked);
  };

  const toggleCollapsed = (key: string) => {
    setCollapsed((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const toggleAllExpanded = () => {
    setCollapsed(allCollapsed ? new Set() : new Set(groups.map((group) => group.key)));
  };

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div>
          <CardTitle>通知树</CardTitle>
          <CardDescription>
            按业务域展开勾选通知事件；支持按任务范围、漏洞级别、蜜罐类型/状态/置信度、网络切换原因与去重冷却细化过滤，未勾选或未命中过滤的事件不写通知记录。勾选结果同时决定悬浮助手的弹窗提醒与待审批卡片是否出现。
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={toggleAllExpanded}>
            {allCollapsed ? "展开全部" : "收起全部"}
          </Button>
          <Button size="sm" variant="outline" onClick={() => toggleAll(!allSelected)}>
            {allSelected ? "取消全选" : "全选"}
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        <div className="overflow-hidden rounded-lg border">
          <div className="flex flex-wrap items-center gap-3 border-b bg-muted/30 px-3 py-3">
            <Checkbox
              id="notify-master"
              checked={masterOn}
              onCheckedChange={(checked) => onChange({ enabled: checked === true, realtime: checked === true })}
            />
            <Label htmlFor="notify-master" className="cursor-pointer font-medium text-sm">
              启用助手通知
            </Label>
            <Badge variant={masterOn ? "default" : "outline"}>{masterOn ? "已启用" : "已停用"}</Badge>
            <span className="text-muted-foreground text-xs">
              已选 {selectedCount}/{allKeys.length} 项，勾选任意事件会自动启用
            </span>
          </div>

          <div className="grid gap-3 border-b bg-muted/10 px-3 py-3 md:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="notify-task-ids" className="text-xs font-medium">
                仅通知指定任务（可选）
              </Label>
              <TaskIdsInput value={config.notify_task_ids} onChange={(next) => onChange({ notify_task_ids: next })} />
              <p className="text-muted-foreground text-[11px]">
                留空通知全部任务；填写后仅通知带这些任务归属的事件（任务、漏洞、蜜罐、WAF）。
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="notify-cooldown" className="text-xs font-medium">
                同一事件去重冷却（秒）
              </Label>
              <div className="flex items-center gap-2">
                <NumberInput
                  id="notify-cooldown"
                  value={config.notify_cooldown_sec}
                  min={0}
                  max={3600}
                  onChange={(value) => onChange({ notify_cooldown_sec: value })}
                />
                <span className="text-muted-foreground text-xs">0 表示不去重</span>
              </div>
              <p className="text-muted-foreground text-[11px]">
                冷却期内同一事件类型与同一目标只记录一次，适合抑制重复的 WAF/网络/蜜罐告警。
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="approval-ai-wait" className="text-xs font-medium">
                人工审批等待（秒）后 AI 接管
              </Label>
              <div className="flex items-center gap-2">
                <NumberInput
                  id="approval-ai-wait"
                  value={config.approval_ai_wait_sec}
                  min={0}
                  max={600}
                  onChange={(value) => onChange({ approval_ai_wait_sec: value })}
                />
                <span className="text-muted-foreground text-xs">默认 30 秒，0 表示关闭</span>
              </div>
              <p className="text-muted-foreground text-[11px]">
                待审批超过该时长无人裁决时，由 AI
                按保守策略自行允许或拒绝（模型不可用时不自动放行，仍留给人工）；规则自带更短超时则以规则为准。
              </p>
            </div>
          </div>

          {groups.map((group) => {
            const open = !collapsed.has(group.key);
            const groupSelected = group.items.filter((item) => config.notifications[item.key] === true).length;
            let groupState: boolean | "indeterminate" = "indeterminate";
            if (groupSelected === 0) groupState = false;
            else if (groupSelected === group.items.length) groupState = true;
            return (
              <div key={group.key} className="border-b last:border-b-0">
                <div className="flex items-center gap-2 px-3 py-2">
                  <button
                    type="button"
                    aria-label={open ? `收起${group.label}` : `展开${group.label}`}
                    aria-expanded={open}
                    onClick={() => toggleCollapsed(group.key)}
                    className="flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground"
                  >
                    {open ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
                  </button>
                  <Checkbox
                    id={`notify-group-${group.key}`}
                    checked={groupState}
                    disabled={!masterOn}
                    onCheckedChange={(checked) => toggleGroup(group, checked === true)}
                  />
                  <div className="min-w-0 flex-1">
                    <Label htmlFor={`notify-group-${group.key}`} className="cursor-pointer font-medium text-sm">
                      {group.label}
                    </Label>
                    <p className="text-muted-foreground text-[11px]">{group.description}</p>
                  </div>
                  <span className="text-muted-foreground text-xs">
                    {groupSelected}/{group.items.length}
                  </span>
                </div>

                {open ? (
                  <div className="border-t">
                    <div className="divide-y">
                      {group.items.map((item) => (
                        <div key={item.key} className="flex items-start gap-3 px-3 py-2 pl-10">
                          <Checkbox
                            id={`notify-${item.key}`}
                            className="mt-0.5"
                            checked={config.notifications[item.key] === true}
                            disabled={!masterOn}
                            onCheckedChange={(checked) => toggleEvent(item.key, checked === true)}
                          />
                          <div className="min-w-0">
                            <Label htmlFor={`notify-${item.key}`} className="cursor-pointer text-sm">
                              {item.label}
                            </Label>
                            <p className="text-muted-foreground text-xs">{item.description}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                    <NotificationGroupFilters groupKey={group.key} config={config} onChange={onChange} />
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}

function statusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  if (status === "failed") return "destructive";
  if (status === "succeeded") return "default";
  if (status === "observed") return "secondary";
  return "outline";
}

export default function AssistantSettingsPage() {
  const [meta, setMeta] = React.useState<AssistantSettingsResponse | null>(null);
  const [config, setConfig] = React.useState<AssistantConfig | null>(null);
  const [records, setRecords] = React.useState<AssistantRecord[]>([]);
  const [recordsPage, setRecordsPage] = React.useState(1);
  const [recordsPageSize, setRecordsPageSize] = React.useState(10);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [saveState, setSaveState] = React.useState<"idle" | "saving" | "saved" | "error">("idle");
  const skipAutoSave = React.useRef(true);
  const [connection, setConnection] = React.useState<AssistantConnection>("closed");

  const load = React.useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const [settings, history] = await Promise.all([assistantApi.settings(), assistantApi.records()]);
      setMeta(settings);
      skipAutoSave.current = true;
      setConfig(settings.config);
      setSaveState("idle");
      setRecords(history.items ?? []);
    } catch (error) {
      setLoadError((error as Error).message);
      toast.error(`加载助手设置失败：${(error as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!config?.enabled || !config.realtime || config.quiet) {
      setConnection("closed");
      return;
    }
    const close = openAssistantEvents((record) => {
      setRecords((current) => [record, ...current.filter((item) => item.id !== record.id)].slice(0, 200));
    }, setConnection);
    return () => close();
  }, [config?.enabled, config?.realtime, config?.quiet]);

  React.useEffect(() => {
    if (!config) return;
    if (skipAutoSave.current) {
      skipAutoSave.current = false;
      return;
    }
    setSaveState("saving");
    const timer = setTimeout(() => {
      assistantApi
        .saveSettings(config)
        .then((result) => {
          skipAutoSave.current = true;
          setConfig(result.config);
          setSaveState("saved");
        })
        .catch((error) => {
          setSaveState("error");
          toast.error(`保存失败：${(error as Error).message}`);
        });
    }, 400);
    return () => clearTimeout(timer);
  }, [config]);

  if (loading || !meta || !config) {
    if (loadError && !loading) {
      return (
        <div className="flex flex-1 items-center justify-center p-6">
          <Alert variant="destructive" className="max-w-xl">
            <ShieldAlertIcon />
            <AlertTitle>助手功能加载失败</AlertTitle>
            <AlertDescription>{loadError}</AlertDescription>
            <Button className="mt-3 w-fit" size="sm" variant="outline" onClick={() => void load()}>
              <RefreshCwIcon /> 重试
            </Button>
          </Alert>
        </div>
      );
    }
    return (
      <div className="flex flex-1 items-center justify-center gap-2 p-6 text-muted-foreground">
        <Loader2Icon className="size-4 animate-spin" /> 正在读取助手配置…
      </div>
    );
  }

  const update = (patch: Partial<AssistantConfig>) =>
    setConfig((current) => (current ? { ...current, ...patch } : current));

  function resetDefaults() {
    if (!meta || !config) return;
    if (!window.confirm("恢复助手默认配置？通知勾选、启用状态与安静模式都会重置。")) return;
    const notifications: Record<string, boolean> = {};
    for (const event of meta.events) notifications[event.key] = event.key !== "assistant.action";
    setConfig({
      ...config,
      enabled: false,
      realtime: true,
      quiet: false,
      notifications,
      min_severity: "",
      finding_notify_severities: [],
      notify_task_ids: [],
      honeypot_notify_kinds: [],
      honeypot_notify_statuses: [],
      honeypot_notify_min_confidence: 0,
      network_notify_reasons: ["failover", "request_error", "rotate", "count"],
      notify_cooldown_sec: 0,
      authorized_actions: [],
      auto_approve: false,
      approval_policy: "deny",
      approval_tools: [],
      approval_ai_wait_sec: 30,
      auto_resume: false,
      resume_task_ids: [],
      auto_honeypot: false,
      honeypot_subtypes: [],
      honeypot_min_confidence: 95,
    });
  }

  let saveHint = "修改即自动保存";
  if (saveState === "saving") saveHint = "保存中…";
  else if (saveState === "error") saveHint = "保存失败";
  else if (saveState === "saved") saveHint = "已自动保存";

  const connectionLabel: Record<AssistantConnection, string> = {
    open: "已连接",
    connecting: "连接中",
    closed: "未连接",
  };

  const recordsTotalPages = Math.max(1, Math.ceil(records.length / recordsPageSize));
  const safeRecordsPage = Math.min(Math.max(1, recordsPage), recordsTotalPages);
  const pagedRecords = records.slice((safeRecordsPage - 1) * recordsPageSize, safeRecordsPage * recordsPageSize);

  return (
    <Tabs defaultValue="assistant" className="flex min-w-0 flex-1 flex-col gap-0">
      <div className="border-b px-4 pt-4 sm:px-6">
        <TabsList variant="line">
          <TabsTrigger value="assistant">助手设置</TabsTrigger>
          <TabsTrigger value="records">通知记录</TabsTrigger>
          <TabsTrigger value="agents">Agent</TabsTrigger>
        </TabsList>
      </div>
      <TabsContent value="assistant" className="mt-0">
        <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
                <BotIcon className="size-5" /> 助手设置
              </h1>
              <p className="mt-1 text-muted-foreground text-sm">
                通知树已接入任务、漏洞、蜜罐、WAF 与网络出口事件，展开分组可逐项配置过滤条件。
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={config.enabled ? "default" : "outline"}>
                {config.enabled ? "助手已启用" : "助手已停用"}
              </Badge>
              <Badge variant={connection === "open" ? "secondary" : "outline"}>
                实时频道：{connectionLabel[connection]}
              </Badge>
              <span className="text-muted-foreground text-xs">{saveHint}</span>
              <Button size="sm" variant="outline" onClick={resetDefaults}>
                <RefreshCwIcon className="size-4" /> 恢复默认
              </Button>
            </div>
          </div>

          <AssistantPersonaSettings
            config={{ enabled: config.enabled, quiet: config.quiet, realtime: config.realtime }}
            onConfigChange={update}
          />

          <NotificationTreeCard meta={meta} config={config} onChange={update} />
        </div>
      </TabsContent>
      <TabsContent value="records" className="mt-0">
        <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
          <Card>
            <CardHeader className="flex flex-row items-start justify-between gap-3">
              <div>
                <CardTitle>通知记录</CardTitle>
                <CardDescription>
                  最多保留 200 条；succeeded 只表示对应内部方法已接受，不冒充后续工具结果。
                </CardDescription>
              </div>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onClick={() => void load()}>
                  <RefreshCwIcon className="size-4" /> 刷新
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    if (!window.confirm("清空助手事件与动作记录？这不会撤销已执行动作。")) return;
                    void assistantApi
                      .clearRecords()
                      .then(() => setRecords([]))
                      .catch((error) => toast.error((error as Error).message));
                  }}
                >
                  清空记录
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>时间</TableHead>
                    <TableHead>事件 / 动作</TableHead>
                    <TableHead>来源</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>目标 / 任务</TableHead>
                    <TableHead>实际结果或摘要</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pagedRecords.map((record) => (
                    <TableRow key={record.id}>
                      <TableCell className="text-muted-foreground text-xs">
                        {new Date(record.created_at).toLocaleString()}
                      </TableCell>
                      <TableCell>{record.title}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{record.source}</Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant={statusVariant(record.status)}>{record.status}</Badge>
                      </TableCell>
                      <TableCell>
                        {record.target_id || "—"}
                        {record.task_id ? ` / ${record.task_id}` : ""}
                      </TableCell>
                      <TableCell className="max-w-[520px] whitespace-normal break-words text-muted-foreground text-xs">
                        {record.detail || "—"}
                      </TableCell>
                    </TableRow>
                  ))}
                  {!records.length ? (
                    <TableRow>
                      <TableCell colSpan={6} className="h-20 text-center text-muted-foreground">
                        暂无记录
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            </CardContent>
            <TablePagination
              page={recordsPage}
              pageSize={recordsPageSize}
              total={records.length}
              onPageChange={setRecordsPage}
              onPageSizeChange={(nextPageSize) => {
                setRecordsPageSize(nextPageSize);
                setRecordsPage(1);
              }}
            />
          </Card>
        </div>
      </TabsContent>
      <TabsContent value="agents" className="mt-0">
        <AgentsPage />
      </TabsContent>
    </Tabs>
  );
}
