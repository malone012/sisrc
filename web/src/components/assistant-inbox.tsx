"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  BellIcon,
  BellOffIcon,
  CheckIcon,
  ClipboardListIcon,
  ClockIcon,
  ExternalLinkIcon,
  Loader2Icon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api } from "@/lib/api";
import {
  type AssistantConfig,
  type AssistantConnection,
  type AssistantRecord,
  assistantApi,
  openAssistantEvents,
} from "@/lib/assistant-api";
import type { InterceptPending, InterceptRule } from "@/lib/types";
import { cn } from "@/lib/utils";

export type AssistantApproval = InterceptPending & { deadlineAt: number | null; aiWaitSec: number };

export type AssistantPopup =
  | { type: "approval"; approval: AssistantApproval; total: number }
  | { type: "event"; record: AssistantRecord };

const APPROVAL_POLL_MS = 6000;
const RULES_CACHE_MS = 30000;
const EVENT_POPUP_MS = 8000;
const MAX_NOTIFICATIONS = 120;

function formatCountdown(ms: number): string {
  const total = Math.max(0, Math.round(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const pad = (value: number) => String(value).padStart(2, "0");
  return hours > 0 ? `${hours}:${pad(minutes)}:${pad(seconds)}` : `${minutes}:${pad(seconds)}`;
}

function approvalReason(item: AssistantApproval): string {
  return (item.reason || "").replace(/\s+/g, " ").trim() || "命中拦截规则，需要人工确认后才继续执行";
}

function approvalWho(item: AssistantApproval): string {
  return `${item.tool_name || "工具调用"}${item.task_id ? ` · 任务 ${item.task_id}` : ""}${
    item.agent_name ? ` · ${item.agent_name}` : ""
  }`;
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString("zh-CN", { hour12: false });
}

export function recordDeepLink(record: AssistantRecord): string {
  if (record.kind === "approval.pending") return "/system/intercept/approvals";
  if (record.kind.startsWith("task.") && record.task_id) {
    return `/function/tasks/detail?id=${encodeURIComponent(record.task_id)}`;
  }
  if (record.kind.startsWith("finding.")) return "/function/findings";
  if (record.kind.startsWith("honeypot.")) return "/system/honeypot";
  if (record.kind.startsWith("waf.") || record.kind.startsWith("network.")) return "/system/proxyvpn";
  return "/system/assistant";
}

/** Pulls out URLs / hosts / commands that matter most when judging an approval. */
function extractInputFacts(input: unknown): string[] {
  const facts: string[] = [];
  const seen = new Set<string>();
  const add = (text: string) => {
    const value = text.trim().replace(/[.,;:]+$/, "");
    if (!value || seen.has(value)) return;
    seen.add(value);
    facts.push(value);
  };
  const walk = (node: unknown, depth: number) => {
    if (depth > 6 || node == null) return;
    if (typeof node === "string") {
      const trimmed = node.trim();
      if (/^https?:\/\//i.test(trimmed)) add(trimmed);
      else if (/^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(\/.*)?$/i.test(trimmed) && trimmed.length < 200) add(trimmed);
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node === "object") {
      for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
        if (/^(url|uri|endpoint|host|target|address|command|cmd|script|sql)$/i.test(key)) {
          if (typeof value === "string") add(value);
        }
        walk(value, depth + 1);
      }
    }
  };
  walk(input, 0);
  return facts.slice(0, 8);
}

function formatInput(input: unknown): string {
  try {
    const text = JSON.stringify(input ?? {}, null, 2);
    return text === "{}" && input ? String(input) : text;
  } catch {
    return String(input ?? "");
  }
}

export type AssistantInbox = ReturnType<typeof useAssistantInbox>;

export function useAssistantInbox(options: { active: boolean; popupEnabled: boolean }) {
  const [config, setConfig] = React.useState<AssistantConfig | null>(null);
  const [connection, setConnection] = React.useState<AssistantConnection>("closed");
  const [notifications, setNotifications] = React.useState<AssistantRecord[]>([]);
  const [unread, setUnread] = React.useState(0);
  const [approvals, setApprovals] = React.useState<AssistantApproval[]>([]);
  const [popup, setPopup] = React.useState<AssistantPopup | null>(null);
  const [decidingId, setDecidingId] = React.useState<number | null>(null);
  const [detailApproval, setDetailApproval] = React.useState<AssistantApproval | null>(null);
  const [now, setNow] = React.useState(() => Date.now());

  const configRef = React.useRef<AssistantConfig | null>(null);
  const popupRef = React.useRef<AssistantPopup | null>(null);
  const optionsRef = React.useRef(options);
  const viewingEventsRef = React.useRef(false);
  const approvalSeenRef = React.useRef<Set<number>>(new Set());
  const rulesCacheRef = React.useRef<{ at: number; rules: InterceptRule[] }>({ at: 0, rules: [] });
  const popupTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastEventPopupAtRef = React.useRef(0);

  configRef.current = config;
  popupRef.current = popup;
  optionsRef.current = options;

  const clearPopupTimer = React.useCallback(() => {
    if (popupTimerRef.current !== null) {
      clearTimeout(popupTimerRef.current);
      popupTimerRef.current = null;
    }
  }, []);

  const showEventPopup = React.useCallback(
    (record: AssistantRecord) => {
      if (popupRef.current?.type === "approval") return;
      const now = Date.now();
      if (popupRef.current?.type === "event" && now - lastEventPopupAtRef.current < 2000) return;
      lastEventPopupAtRef.current = now;
      clearPopupTimer();
      setPopup({ type: "event", record });
      popupTimerRef.current = setTimeout(() => {
        setPopup((current) => (current?.type === "event" && current.record.id === record.id ? null : current));
        popupTimerRef.current = null;
      }, EVENT_POPUP_MS);
    },
    [clearPopupTimer],
  );

  const dismissPopup = React.useCallback(() => {
    clearPopupTimer();
    setPopup(null);
  }, [clearPopupTimer]);

  const getRules = React.useCallback(async (): Promise<InterceptRule[]> => {
    const cache = rulesCacheRef.current;
    if (cache.rules.length && Date.now() - cache.at < RULES_CACHE_MS) return cache.rules;
    try {
      const result = await api.interceptRules();
      rulesCacheRef.current = { at: Date.now(), rules: result };
      return result;
    } catch {
      return cache.rules;
    }
  }, []);

  const refreshApprovals = React.useCallback(
    async (silent: boolean) => {
      const currentConfig = configRef.current;
      if (currentConfig?.enabled === false || currentConfig?.notifications?.["approval.pending"] === false) {
        setApprovals([]);
        dismissPopup();
        return;
      }
      try {
        const [items, rules] = await Promise.all([api.interceptPending(), getRules()]);
        const ruleMap = new Map(rules.map((rule) => [rule.id, rule]));
        const aiWaitSec = currentConfig?.approval_ai_wait_sec ?? 30;
        const enriched: AssistantApproval[] = items.map((item) => {
          const rule = item.rule_id ? ruleMap.get(item.rule_id) : undefined;
          const created = Date.parse(item.created_at);
          const ruleWait = rule?.timeout_enabled && rule.timeout_seconds > 0 ? rule.timeout_seconds : null;
          let effectiveWait = ruleWait;
          if (aiWaitSec > 0) effectiveWait = ruleWait ? Math.min(aiWaitSec, ruleWait) : aiWaitSec;
          const deadlineAt = effectiveWait && Number.isFinite(created) ? created + effectiveWait * 1000 : null;
          return { ...item, deadlineAt, aiWaitSec: effectiveWait && effectiveWait === aiWaitSec ? aiWaitSec : 0 };
        });
        const seen = approvalSeenRef.current;
        const fresh = enriched.filter((item) => !seen.has(item.id));
        for (const item of enriched) seen.add(item.id);
        if (seen.size > 300) approvalSeenRef.current = new Set(enriched.map((item) => item.id));
        setApprovals(enriched);
        setDetailApproval((current) => (current ? (enriched.find((item) => item.id === current.id) ?? null) : null));
        const activePopup = popupRef.current;
        if (activePopup?.type === "approval" && !enriched.some((item) => item.id === activePopup.approval.id)) {
          dismissPopup();
        }
        if (
          !silent &&
          fresh.length > 0 &&
          optionsRef.current.popupEnabled &&
          !currentConfig?.quiet &&
          popupRef.current?.type !== "approval"
        ) {
          clearPopupTimer();
          setPopup({ type: "approval", approval: fresh[0], total: enriched.length });
        }
      } catch {
        // Keep the last known queue; the next poll retries.
      }
    },
    [clearPopupTimer, dismissPopup, getRules],
  );

  React.useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const settings = await assistantApi.settings();
        if (!cancelled) setConfig(settings.config);
      } catch {
        // Keep the previous config when a transient poll fails.
      }
    };
    void load();
    const timer = setInterval(() => void load(), 30000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  React.useEffect(() => {
    if (!options.active || config?.enabled !== true) return;
    let cancelled = false;
    const load = async () => {
      try {
        const result = await assistantApi.records();
        if (cancelled) return;
        const items = (result.items ?? []).slice(0, MAX_NOTIFICATIONS);
        setNotifications((current) => (config.quiet || !current.length ? items : current));
      } catch {
        // Keep the live stream state if the initial history fetch fails.
      }
    };
    void load();
    if (!config.quiet)
      return () => {
        cancelled = true;
      };
    const timer = setInterval(() => void load(), 15000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [options.active, config?.enabled, config?.quiet]);

  React.useEffect(() => {
    if (!options.active || config?.enabled === false) return;
    if (!config?.enabled || !config.realtime || config.quiet) {
      setConnection("closed");
      return;
    }
    return openAssistantEvents((record) => {
      setNotifications((current) =>
        [record, ...current.filter((item) => item.id !== record.id)].slice(0, MAX_NOTIFICATIONS),
      );
      if (!viewingEventsRef.current) setUnread((count) => Math.min(count + 1, MAX_NOTIFICATIONS));
      if (record.kind === "approval.pending") {
        void refreshApprovals(false);
        return;
      }
      if (
        optionsRef.current.popupEnabled &&
        !configRef.current?.quiet &&
        configRef.current?.notifications?.[record.kind] !== false
      ) {
        showEventPopup(record);
      }
    }, setConnection);
  }, [options.active, config?.enabled, config?.realtime, config?.quiet, refreshApprovals, showEventPopup]);

  React.useEffect(() => {
    if (!options.active || config?.enabled === false || config?.notifications?.["approval.pending"] === false) return;
    approvalSeenRef.current = new Set();
    void refreshApprovals(true);
    const timer = setInterval(() => {
      if (!document.hidden) void refreshApprovals(false);
    }, APPROVAL_POLL_MS);
    return () => clearInterval(timer);
  }, [options.active, config?.enabled, config?.notifications?.["approval.pending"], refreshApprovals]);

  const hasDeadline = approvals.some((item) => item.deadlineAt !== null);
  React.useEffect(() => {
    if (!hasDeadline && popup?.type !== "approval") return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [hasDeadline, popup?.type]);

  React.useEffect(() => {
    if (popup?.type !== "approval" || !popup.approval.deadlineAt) return;
    // AI 接管期间保持卡片，直到后端裁决后从待审批队列消失；纯规则超时才自动收起。
    if (popup.approval.aiWaitSec > 0 || now - popup.approval.deadlineAt < 2000) return;
    const id = popup.approval.id;
    dismissPopup();
    void refreshApprovals(true);
    toast(`审批 #${id} 超时未处理，提醒已自动关闭`);
  }, [dismissPopup, now, popup, refreshApprovals]);

  React.useEffect(() => () => clearPopupTimer(), [clearPopupTimer]);

  const decide = React.useCallback(
    async (id: number, decision: "allowed" | "denied") => {
      if (decidingId !== null) return;
      setDecidingId(id);
      try {
        await api.interceptDecide(id, decision);
        toast.success(decision === "allowed" ? "已批准，工具继续执行" : "已拒绝，模型会收到拦截消息");
        setApprovals((current) => current.filter((item) => item.id !== id));
        setDetailApproval((current) => (current?.id === id ? null : current));
        setPopup((current) => (current?.type === "approval" && current.approval.id === id ? null : current));
        void refreshApprovals(true);
      } catch (error) {
        toast.error(`审批裁决失败：${(error as Error).message}`);
        void refreshApprovals(true);
      } finally {
        setDecidingId(null);
      }
    },
    [decidingId, refreshApprovals],
  );

  const markNotificationsRead = React.useCallback(() => {
    viewingEventsRef.current = true;
    setUnread(0);
  }, []);

  const leaveNotifications = React.useCallback(() => {
    viewingEventsRef.current = false;
  }, []);

  const clearNotifications = React.useCallback(() => {
    setNotifications([]);
    setUnread(0);
  }, []);

  return {
    config,
    connection,
    notifications,
    unread,
    approvals,
    popup,
    decidingId,
    detailApproval,
    now,
    setDetailApproval,
    dismissPopup,
    decide,
    refreshApprovals,
    markNotificationsRead,
    leaveNotifications,
    clearNotifications,
  };
}

export function AssistantPopupCard({
  popup,
  now,
  decidingId,
  decidingLabel,
  onDecide,
  onDetail,
  onDismiss,
  onOpenApprovals,
  position,
}: {
  popup: AssistantPopup;
  now: number;
  decidingId: number | null;
  decidingLabel: string;
  onDecide: (id: number, decision: "allowed" | "denied") => void;
  onDetail: (approval: AssistantApproval) => void;
  onDismiss: () => void;
  onOpenApprovals: () => void;
  position: { x: number; y: number } | null;
}) {
  const style: React.CSSProperties = position
    ? {
        left: Math.max(
          12,
          Math.min(position.x - 340, (typeof window !== "undefined" ? window.innerWidth : 1200) - 368),
        ),
        top: Math.max(12, Math.min(position.y - 10, (typeof window !== "undefined" ? window.innerHeight : 900) - 260)),
      }
    : {};
  const isApproval = popup.type === "approval";
  const approval = popup.type === "approval" ? popup.approval : null;
  const left = approval?.deadlineAt ? approval.deadlineAt - now : null;
  const expired = left !== null && left <= 0;
  let popupDetail = "点击查看通知记录";
  if (approval) popupDetail = approvalReason(approval);
  else if (popup.type === "event" && popup.record.detail?.trim()) popupDetail = popup.record.detail;
  let countdownText = "";
  if (approval) {
    if (expired) countdownText = approval.aiWaitSec > 0 ? "AI 接管审批中，等待模型裁决…" : "已超时";
    else {
      countdownText = `剩余 ${formatCountdown(left ?? 0)}`;
      if (approval.aiWaitSec > 0) {
        countdownText += ` · ${approval.aiWaitSec} 秒未裁决将由 AI 自行审批`;
      }
    }
  }

  return (
    <div
      role="alert"
      aria-label={isApproval ? "待审批提醒" : "助手通知提醒"}
      style={style}
      className={cn(
        "fixed z-50 w-[min(22rem,calc(100vw-2rem))] rounded-xl border bg-popover p-3.5 text-popover-foreground shadow-xl ring-1 ring-foreground/10",
        !position && "right-4 bottom-28 sm:right-5 sm:bottom-28",
      )}
    >
      <div className="flex items-start gap-2">
        <span
          className={cn(
            "mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-full",
            isApproval ? "bg-amber-500/15 text-amber-600" : "bg-primary/10 text-primary",
          )}
        >
          {isApproval ? <ShieldCheckIcon className="size-4" /> : <BellIcon className="size-4" />}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <p className="truncate font-medium text-sm">
              {isApproval ? `待审批 · ${popup.approval.tool_name ?? "工具调用"}` : popup.record.title}
            </p>
            <time className="ml-auto shrink-0 text-[11px] text-muted-foreground">
              {formatTime(isApproval ? popup.approval.created_at : popup.record.created_at)}
            </time>
          </div>
          <p className="mt-1 line-clamp-3 break-words text-muted-foreground text-xs">{popupDetail}</p>
          {isApproval ? (
            <>
              <p className="mt-1 truncate text-[11px] text-muted-foreground">
                {approvalWho(popup.approval)}
                {popup.total > 1 ? ` · 另有 ${popup.total - 1} 条待审批` : ""}
              </p>
              {popup.approval.deadlineAt !== null && left !== null ? (
                <p
                  className={cn(
                    "mt-1.5 flex items-center gap-1 text-[11px]",
                    expired || left < 60000 ? "text-destructive" : "text-muted-foreground",
                  )}
                >
                  <ClockIcon className="size-3" />
                  {countdownText}
                </p>
              ) : null}
            </>
          ) : null}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          className="shrink-0"
          aria-label="关闭提醒"
          onClick={onDismiss}
        >
          <XIcon />
        </Button>
      </div>
      {isApproval ? (
        <div className="mt-3 flex flex-wrap items-center justify-end gap-1.5">
          <Button type="button" size="sm" variant="ghost" onClick={() => onDetail(popup.approval)}>
            入参
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={onOpenApprovals}>
            全部审批
          </Button>
          <Button
            type="button"
            size="sm"
            variant="destructive"
            disabled={decidingId === popup.approval.id}
            onClick={() => onDecide(popup.approval.id, "denied")}
          >
            {decidingId === popup.approval.id ? decidingLabel : "拒绝"}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={decidingId === popup.approval.id}
            onClick={() => onDecide(popup.approval.id, "allowed")}
          >
            <CheckIcon /> 批准执行
          </Button>
        </div>
      ) : (
        <div className="mt-3 flex justify-end gap-1.5">
          <Button asChild size="sm" variant="outline">
            <Link href={recordDeepLink(popup.record)} onClick={onDismiss}>
              查看详情 <ExternalLinkIcon />
            </Link>
          </Button>
        </div>
      )}
    </div>
  );
}

export function AssistantNotificationList({
  records,
  onRead,
}: {
  records: AssistantRecord[];
  onRead: (record: AssistantRecord) => void;
}) {
  if (!records.length) {
    return (
      <div className="flex flex-col items-center justify-center gap-1 py-8 text-center text-muted-foreground">
        <BellOffIcon className="size-6 opacity-60" />
        <p className="text-sm">暂无通知</p>
        <p className="text-xs">任务、漏洞、蜜罐和审批提醒会实时出现在这里</p>
      </div>
    );
  }
  return (
    <div className="space-y-1.5">
      {records.map((record) => (
        <Link
          key={record.id}
          href={recordDeepLink(record)}
          onClick={() => onRead(record)}
          className="block rounded-lg border p-2.5 transition-colors hover:bg-accent"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="truncate font-medium text-xs">{record.title}</span>
            <time className="shrink-0 text-[10px] text-muted-foreground">{formatTime(record.created_at)}</time>
          </div>
          {record.detail ? (
            <p className="mt-1 line-clamp-2 break-words text-[11px] text-muted-foreground">{record.detail}</p>
          ) : null}
        </Link>
      ))}
      {records.length >= MAX_NOTIFICATIONS ? (
        <p className="pt-1 text-center text-[11px] text-muted-foreground">仅显示最近 {MAX_NOTIFICATIONS} 条</p>
      ) : null}
    </div>
  );
}

export function AssistantApprovalList({
  approvals,
  now,
  decidingId,
  onDecide,
  onDetail,
  onOpenApprovals,
}: {
  approvals: AssistantApproval[];
  now: number;
  decidingId: number | null;
  onDecide: (id: number, decision: "allowed" | "denied") => void;
  onDetail: (approval: AssistantApproval) => void;
  onOpenApprovals: () => void;
}) {
  if (!approvals.length) {
    return (
      <div className="flex flex-col items-center justify-center gap-1 py-8 text-center text-muted-foreground">
        <ClipboardListIcon className="size-6 opacity-60" />
        <p className="text-sm">没有待审批请求</p>
        <p className="text-xs">工具调用命中「转人工审批」规则后会在这里出现</p>
      </div>
    );
  }
  return (
    <div className="space-y-2">
      {approvals.map((item) => {
        const left = item.deadlineAt === null ? null : item.deadlineAt - now;
        const expired = left !== null && left <= 0;
        const busy = decidingId === item.id;
        let countdownLabel = formatCountdown(left ?? 0);
        if (expired) countdownLabel = item.aiWaitSec > 0 ? "AI 接管中" : "已超时";
        return (
          <div key={item.id} className="rounded-lg border bg-muted/20 p-2.5">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-medium text-xs">{item.tool_name || "工具调用"}</span>
              <Badge variant="outline" className="ml-auto shrink-0 font-mono text-[10px]">
                #{item.id}
              </Badge>
              {left !== null ? (
                <span
                  className={cn(
                    "flex shrink-0 items-center gap-0.5 text-[10px]",
                    expired || left < 60000 ? "text-destructive" : "text-muted-foreground",
                  )}
                >
                  <ClockIcon className="size-3" />
                  {countdownLabel}
                </span>
              ) : null}
            </div>
            {item.aiWaitSec > 0 ? (
              <p className="mt-1 text-[10px] text-amber-600">
                {expired ? "AI 正在按保守策略裁决，请稍候" : `${item.aiWaitSec} 秒未裁决将由 AI 自行审批`}
              </p>
            ) : null}
            <p className="mt-1 line-clamp-2 break-words text-[11px] text-muted-foreground">{approvalReason(item)}</p>
            <p className="mt-1 truncate text-[10px] text-muted-foreground">
              {approvalWho(item)} · {formatTime(item.created_at)}
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="h-7 px-2 text-xs"
                onClick={() => onDetail(item)}
              >
                入参
              </Button>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="h-7 px-2 text-xs"
                disabled={busy}
                onClick={() => onDecide(item.id, "denied")}
              >
                拒绝
              </Button>
              <Button
                type="button"
                size="sm"
                className="h-7 px-2 text-xs"
                disabled={busy}
                onClick={() => onDecide(item.id, "allowed")}
              >
                {busy ? <Loader2Icon className="size-3 animate-spin" /> : <CheckIcon className="size-3" />} 批准
              </Button>
            </div>
          </div>
        );
      })}
      <Button type="button" size="sm" variant="outline" className="w-full" onClick={onOpenApprovals}>
        <ExternalLinkIcon /> 打开审批记录页
      </Button>
    </div>
  );
}

export function AssistantApprovalDetailDialog({
  approval,
  decidingId,
  onDecide,
  onClose,
}: {
  approval: AssistantApproval | null;
  decidingId: number | null;
  onDecide: (id: number, decision: "allowed" | "denied") => void;
  onClose: () => void;
}) {
  const facts = React.useMemo(() => (approval ? extractInputFacts(approval.tool_input) : []), [approval]);
  return (
    <Dialog open={approval !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            审批 #{approval?.id} · {approval?.tool_name || "工具调用"}
          </DialogTitle>
          <DialogDescription>
            {approval ? approvalWho(approval) : ""} · {approval ? formatTime(approval.created_at) : ""}
          </DialogDescription>
        </DialogHeader>
        {approval ? (
          <div className="space-y-3">
            <div className="rounded-lg border bg-muted/30 p-3 text-xs">
              <p className="font-medium">审批理由</p>
              <p className="mt-1 whitespace-pre-wrap break-words text-muted-foreground">{approvalReason(approval)}</p>
            </div>
            {facts.length ? (
              <div className="rounded-lg border p-3 text-xs">
                <p className="font-medium">关键目标</p>
                <ul className="mt-1.5 space-y-1">
                  {facts.map((fact) => (
                    <li key={fact} className="flex items-start gap-1.5 break-all font-mono text-[11px]">
                      <AlertTriangleIcon className="mt-0.5 size-3 shrink-0 text-amber-500" />
                      <span>{fact}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div>
              <p className="mb-1.5 font-medium text-xs">工具入参</p>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/30 p-3 font-mono text-[11px]">
                {formatInput(approval.tool_input)}
              </pre>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={onClose}>
                关闭
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={decidingId === approval.id}
                onClick={() => onDecide(approval.id, "denied")}
              >
                拒绝
              </Button>
              <Button
                type="button"
                disabled={decidingId === approval.id}
                onClick={() => onDecide(approval.id, "allowed")}
              >
                {decidingId === approval.id ? (
                  <Loader2Icon className="size-4 animate-spin" />
                ) : (
                  <CheckIcon className="size-4" />
                )}
                批准执行
              </Button>
            </div>
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
