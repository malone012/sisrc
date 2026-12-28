"use client";

import * as React from "react";

import Link from "next/link";

import {
  DatabaseIcon,
  EyeIcon,
  Globe2Icon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import AssetsPage from "../assets/page";
import AssetSyncPage from "../sync/page";
import {
  type AssetFindItem,
  type AssetFindJob,
  type AssetFindProvider,
  type AssetFindTaskOption,
  createAssetFindJob,
  createAssetFindTask,
  deleteAssetFindJob,
  getAssetFindItems,
  getAssetFindJob,
  getAssetFindProviders,
  importAssetFindItems,
  listAssetFindJobs,
  listAssetFindTaskOptions,
  syncAssetFindAssets,
} from "@/lib/assetfind-api";
import { cn } from "@/lib/utils";

const kindLabels = { root_domain: "根域名", subdomain: "子域名", ip: "IP", web: "Web" } as const;
const providerLabels: Record<string, string> = {
  fofa: "FOFA", quake_360: "Quake", hunter_qax: "Hunter", zoomeye: "ZoomEye",
  dns: "DNS", http_probe: "HTTP探测",
  active_ports: "主动·端口", active_endpoints: "主动·接口", active_subdomain: "主动·子域",
  intel_ct_certspotter: "证书日志", intel_ct_crtsh: "证书透明",
  intel_search_bing: "必应", intel_search_baidu: "百度", intel_search_360: "360搜索",
  intel_search_ddg: "DuckDuckGo", intel_rapiddns: "RapidDNS",
  intel_wayback: "Wayback", intel_otx: "OTX", intel_anubis: "Anubis",
  intel_dns_mx: "DNS关联", intel_hackertarget: "HackerTarget", intel_crtsh: "证书透明",
  intel_certspotter: "证书日志", intel_360: "360搜索", intel_bing: "必应",
  intel_baidu: "百度", intel_ddg: "DuckDuckGo",
  intel_viewdns: "ViewDNS", intel_urlscan: "urlscan", intel_commoncrawl: "CommonCrawl",
  intel_github: "GitHub", intel_gitlab: "GitLab", intel_gitee: "Gitee",
  intel_fofa: "FOFA", intel_quake: "Quake", intel_shodan: "Shodan",
  intel_hunter: "Hunter", intel_zoomeye: "ZoomEye", intel_censys: "Censys",
  intel_netlas: "Netlas", intel_passivedns: "被动DNS",
  intel_appstore: "应用宝",
  intel_dns_ns: "DNS·NS", intel_dns_cname: "DNS·CNAME", intel_dns_names: "DNS·记录",
  intel_search_sogou: "搜狗", intel_search_pubwww: "PublicWWW",
  intel_urlhaus: "URLhaus", intel_dnsdumpster: "DNSdumpster",
  intel_github_code: "GitHub代码", intel_github_repo: "GitHub仓库", intel_github_gist: "GitHub Gist",
  intel_zerozero: "0.0.0.0",
};
const providerLabel = (id: string) => providerLabels[id] ?? id;

// Category switcher: domain/IP/Web are asset kinds; the rest are source-based
// groups so the same result can be browsed by evidence type.
function matchCategory(item: AssetFindItem, cat: string): boolean {
  if (cat === "all") return true;
  if (cat === "domain") return item.kind === "root_domain" || item.kind === "subdomain";
  if (cat === "ip" || cat === "web") return item.kind === cat;
  const provs = item.providers.join(" ");
  const ev = JSON.stringify(item.evidence).toLowerCase();
  switch (cat) {
    case "dns":
      return /(^|\s)(dns|intel_dns_|intel_hackertarget|intel_rapiddns|intel_viewdns|intel_dnsdumpster)/.test(provs) ||
        ev.includes('"type":"dns"');
    case "cert":
      return /intel_ct_|intel_certspotter|intel_crtsh/.test(provs) ||
        ev.includes('"type":"ct"') || ev.includes('"type":"cert');
    case "mobile":
      return provs.includes("intel_appstore") || ev.includes('"type":"appstore"') ||
        ev.includes('"kind":"app"') || ev.includes("移动端");
    case "mini":
      return provs.includes("intel_miniprogram") || ev.includes("小程序") || ev.includes("miniprogram");
    case "search":
      return provs.includes("intel_search_") || /intel_(bing|baidu|360|ddg|sogou|pubwww)/.test(provs);
    default:
      return true;
  }
}

const CATEGORY_TABS = [
  ["all", "全部"],
  ["domain", "域名"],
  ["ip", "IP"],
  ["web", "Web"],
  ["dns", "DNS"],
  ["cert", "证书"],
  ["mobile", "移动端"],
  ["mini", "小程序"],
  ["search", "搜索引擎"],
] as const;
const statusLabels = {
  queued: "等待运行",
  running: "运行中",
  completed: "已完成",
  failed: "失败",
  interrupted: "已中断",
} as const;
const phaseLabels: Record<string, string> = {
  queued: "等待调度",
  providers: "查询提供商",
  dns: "收集 DNS 证据",
  web: "受限 Web 探测",
  completed: "完成",
  failed: "失败",
  interrupted: "服务重启后中断",
};

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

function activeJob(job?: AssetFindJob) {
  return job?.status === "queued" || job?.status === "running";
}

function evidenceString(item: AssetFindItem, keys: string[]): string {
  for (const ev of item.evidence ?? []) {
    for (const k of keys) {
      const v = ev?.[k];
      if (typeof v === "string" && v.trim()) return v.trim();
    }
  }
  return "";
}

function itemAPKURL(item: AssetFindItem): string {
  const direct = evidenceString(item, ["apk_url"]);
  if (direct) return direct;
  const text = evidenceString(item, ["evidence"]);
  const m = text.match(/APK 路径：(https?:\/\/\S+)/);
  return m ? m[1] : "";
}

function itemMiniProgramName(item: AssetFindItem): string {
  return evidenceString(item, ["name"]) || item.value.replace(/^小程序:\s*/, "");
}

function weixinSearchURL(name: string): string {
  return `https://weixin.sogou.com/weixin?type=1&query=${encodeURIComponent(name)}`;
}

function itemObservationSummary(item: AssetFindItem) {
  if (item.kind === "web") return `HTTP ${String(item.http?.status_code ?? "—")}`;
  if (Array.isArray(item.dns?.addresses) && item.dns.addresses.length > 0) return `${item.dns.addresses.length} 个地址`;
  if (item.kind === "ip") return "DNS 关联";
  return "—";
}

function EvidenceDialog({ item, onClose }: { item: AssetFindItem | null; onClose: () => void }) {
  return (
    <Dialog open={item !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[85dvh] sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>证据详情</DialogTitle>
          <DialogDescription>
            {item ? `${kindLabels[item.kind]} · ${item.value}` : "发现结果的原始结构化证据"}
          </DialogDescription>
        </DialogHeader>
        {item && (
          <div className="space-y-4 overflow-y-auto pr-1">
            <div className="flex flex-wrap gap-2">
              {item.providers.map((provider) =>
                provider === "intel_miniprogram" ? (
                  <a
                    key={provider}
                    href={weixinSearchURL(itemMiniProgramName(item))}
                    target="_blank"
                    rel="noreferrer"
                  >
                    <Badge variant="outline" className="cursor-pointer border-green-500/60 text-green-700 dark:text-green-300">
                      {providerLabel(provider)} ↗
                    </Badge>
                  </a>
                ) : (
                  <Badge key={provider} variant="outline">{providerLabel(provider)}</Badge>
                ),
              )}
              {item.imported_at && <Badge variant="secondary">已入库 · 资产 ID {item.asset_id}</Badge>}
            </div>
            {itemAPKURL(item) && (
              <div className="text-xs">
                <span className="text-muted-foreground">APK 路径：</span>
                <a
                  href={itemAPKURL(item)}
                  target="_blank"
                  rel="noreferrer"
                  className="break-all text-blue-600 underline dark:text-blue-400"
                >
                  {itemAPKURL(item)}
                </a>
              </div>
            )}
            <div>
              <h3 className="mb-2 font-medium">DNS 证据</h3>
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
                {JSON.stringify(item.dns ?? {}, null, 2)}
              </pre>
            </div>
            <div>
              <h3 className="mb-2 font-medium">HTTP/HTTPS 证据</h3>
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
                {JSON.stringify(item.http ?? {}, null, 2)}
              </pre>
            </div>
            <div>
              <h3 className="mb-2 font-medium">来源与观测记录</h3>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
                {JSON.stringify(item.evidence, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

export default function AssetFindPage() {
  const [tab, setTab] = React.useState("discover");
  const [providers, setProviders] = React.useState<AssetFindProvider[]>([]);
  const [providerMessage, setProviderMessage] = React.useState("");
  const [jobs, setJobs] = React.useState<AssetFindJob[]>([]);
  const [selectedJobID, setSelectedJobID] = React.useState("");
  const [items, setItems] = React.useState<AssetFindItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [creating, setCreating] = React.useState(false);
  const [name, setName] = React.useState("");
  const [targets, setTargets] = React.useState("");
  const [kindFilter, setKindFilter] = React.useState("all");
  const [selectedItems, setSelectedItems] = React.useState<Set<number>>(new Set());
  const [evidenceItem, setEvidenceItem] = React.useState<AssetFindItem | null>(null);
  const [mutating, setMutating] = React.useState(false);
  const [syncing, setSyncing] = React.useState(false);
  const [taskDialogOpen, setTaskDialogOpen] = React.useState(false);
  const [taskMode, setTaskMode] = React.useState<"new" | "existing">("new");
  const [taskOptions, setTaskOptions] = React.useState<AssetFindTaskOption[]>([]);
  const [existingTaskID, setExistingTaskID] = React.useState("");
  const [taskName, setTaskName] = React.useState("");
  const [taskGoal, setTaskGoal] = React.useState("");
  const [authorizationScopes, setAuthorizationScopes] = React.useState("");
  const [authorizationConfirmed, setAuthorizationConfirmed] = React.useState(false);
  const [createdTaskID, setCreatedTaskID] = React.useState("");

  const selectedJob = jobs.find((job) => job.id === selectedJobID);
  const selectedJobStatus = selectedJob?.status;

  const loadJobs = React.useCallback(async () => {
    const response = await listAssetFindJobs();
    setJobs(response.jobs);
    setSelectedJobID((current) => {
      if (current && response.jobs.some((job) => job.id === current)) return current;
      return response.jobs[0]?.id ?? "";
    });
  }, []);

  const initialize = React.useCallback(async () => {
    setLoading(true);
    try {
      const [providerResponse, jobResponse] = await Promise.all([getAssetFindProviders(), listAssetFindJobs()]);
      setProviders(providerResponse.providers);
      setProviderMessage(providerResponse.message);
      setJobs(jobResponse.jobs);
      setSelectedJobID(jobResponse.jobs[0]?.id ?? "");
    } catch (error) {
      toast.error(`加载资产发现失败：${errorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void initialize();
  }, [initialize]);

  const refreshSelected = React.useCallback(async () => {
    if (!selectedJobID) {
      setItems([]);
      return;
    }
    try {
      const [job, result] = await Promise.all([getAssetFindJob(selectedJobID), getAssetFindItems(selectedJobID)]);
      setItems(result.items);
      setJobs((current) => current.map((candidate) => (candidate.id === job.id ? job : candidate)));
    } catch (error) {
      toast.error(`刷新任务失败：${errorMessage(error)}`);
    }
  }, [selectedJobID]);

  React.useEffect(() => {
    setSelectedItems(new Set());
    setEvidenceItem(null);
    void refreshSelected();
    if (selectedJobStatus !== "queued" && selectedJobStatus !== "running") return;
    const interval = window.setInterval(() => void refreshSelected(), 1600);
    return () => window.clearInterval(interval);
  }, [refreshSelected, selectedJobStatus]);

  const filteredItems = React.useMemo(
    () => items.filter((item) => matchCategory(item, kindFilter)),
    [items, kindFilter],
  );

  // 系统已配置并启用的提供商：自动全部调用，不再由用户手动勾选。
  const readyProviders = React.useMemo(
    () => providers.filter((provider) => provider.configured && provider.enabled).map((provider) => provider.id),
    [providers],
  );

  const submitJob = async () => {
    const inputs = targets.split(/\n|，|,/).map((v) => v.trim()).filter(Boolean);
    if (inputs.length === 0) {
      toast.error("请输入域名或名称");
      return;
    }
    setCreating(true);
    try {
      const job = await createAssetFindJob({
        name,
        targets: inputs,
        providers: readyProviders,
        mode: "quick",
      });
      toast.success("一键发现已启动（情报源 + 主动检测）");
      setSelectedJobID(job.id);
      await loadJobs();
    } catch (error) {
      toast.error(`创建失败：${errorMessage(error)}`);
    } finally {
      setCreating(false);
    }
  };

  const removeJob = async () => {
    if (!selectedJobID) return;
    try {
      await deleteAssetFindJob(selectedJobID);
      toast.success("任务及其发现证据已删除；已入库资产不受影响");
      setSelectedJobID("");
      setItems([]);
      await loadJobs();
    } catch (error) {
      toast.error(`删除失败：${errorMessage(error)}`);
    }
  };

  const importSelected = async () => {
    if (!selectedJobID || selectedItems.size === 0) return;
    setMutating(true);
    try {
      const response = await importAssetFindItems(selectedJobID, Array.from(selectedItems));
      toast.success(`已去重入库 ${response.imported} 条结果`);
      setSelectedItems(new Set());
      await refreshSelected();
    } catch (error) {
      toast.error(`入库失败：${errorMessage(error)}`);
    } finally {
      setMutating(false);
    }
  };

  const syncAllToAssets = async () => {
    if (!selectedJobID) return;
    setSyncing(true);
    try {
      const result = await syncAssetFindAssets(selectedJobID);
      const byType = Object.entries(result.by_type)
        .filter(([, count]) => count > 0)
        .map(([type, count]) => `${type} ${count}`)
        .join("、");
      toast.success(
        `已同步 ${result.synced} 条到资产${byType ? `（${byType}）` : ""}${result.already ? `，${result.already} 条已同步` : ""}${result.skipped ? `，跳过 ${result.skipped} 条` : ""}`,
      );
      await refreshSelected();
      setTab("assets");
    } catch (error) {
      toast.error(`同步到资产失败：${errorMessage(error)}`);
    } finally {
      setSyncing(false);
    }
  };

  const openTaskDialog = () => {
    if (!selectedJob) return;
    setTaskDialogOpen(true);
    setAuthorizationConfirmed(false);
    setCreatedTaskID("");
    setAuthorizationScopes(selectedJob.targets.join("\n"));
    setTaskName(`授权测试 · ${selectedJob.name}`);
    void listAssetFindTaskOptions()
      .then(setTaskOptions)
      .catch((error: unknown) => toast.error(`读取现有任务失败：${errorMessage(error)}`));
  };

  const submitTask = async () => {
    if (!selectedJobID || selectedItems.size === 0 || !authorizationConfirmed) return;
    if (taskMode === "existing" && !existingTaskID) {
      toast.error("请选择要加入的现有任务");
      return;
    }
    setMutating(true);
    try {
      const response = await createAssetFindTask(selectedJobID, {
        item_ids: Array.from(selectedItems),
        task_id: taskMode === "existing" ? Number(existingTaskID) : undefined,
        name: taskName,
        goal: taskGoal,
        authorization_confirmed: authorizationConfirmed,
        authorization_scopes: authorizationScopes.split("\n").filter((line) => line.trim()),
      });
      setCreatedTaskID(response.task_id);
      toast.success(response.created ? "授权测试任务已创建" : "选择资产已加入现有任务范围");
      await refreshSelected();
    } catch (error) {
      toast.error(`操作失败：${errorMessage(error)}`);
    } finally {
      setMutating(false);
    }
  };

  const allFilteredSelected = filteredItems.length > 0 && filteredItems.every((item) => selectedItems.has(item.id));
  const kindCounts = Object.fromEntries(
    CATEGORY_TABS.map(([value]) => [value, items.filter((i) => matchCategory(i, value)).length]),
  ) as Record<string, number>;
  const progress =
    selectedJob?.status === "completed"
      ? 100
      : selectedJob && selectedJob.total > 0
        ? Math.min(100, Math.round((selectedJob.done / selectedJob.total) * 100))
        : 0;

  return (
    <Tabs value={tab} onValueChange={setTab} className="gap-0">
      <div className="border-b px-6 pt-4">
        <TabsList variant="line">
          <TabsTrigger value="discover">资产发现</TabsTrigger>
          <TabsTrigger value="assets">资产</TabsTrigger>
          <TabsTrigger value="sync">资产同步</TabsTrigger>
        </TabsList>
      </div>
      <TabsContent value="discover" className="mt-0">
        <div className="space-y-6 p-6">

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-2xl">
            <Globe2Icon className="size-6" /> 资产发现
          </h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">
            输入域名或机构名称，一键执行情报源采集（证书日志 / DNS / 搜索引擎 / 开放源）与三阶段主动检测
            （子域枚举 → 端口扫描 → 接口扫描），结果合并展示、统一入库。
          </p>
        </div>
        <Button variant="outline" onClick={() => void initialize()} disabled={loading}>
          <RefreshCwIcon className={cn(loading && "animate-spin")} /> 刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>新建发现</CardTitle>
          <CardDescription>
            每行一个域名或机构名称。名称将通过 LLM 线索补充候选域名；情报源按默认勾选采集。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {providerMessage && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-amber-700 text-sm dark:text-amber-400">
              {providerMessage}{" "}
              <Link className="underline" href="/system/cyberspace-search">
                前往配置
              </Link>
            </div>
          )}
          <div className="grid gap-4 lg:grid-cols-[1fr_2fr]">
            <div className="space-y-2">
              <Label htmlFor="assetfind-name">任务名称（可选）</Label>
              <Input
                id="assetfind-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="本月外部资产盘点"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="assetfind-targets">域名或名称（每行一个）</Label>
              <Textarea
                id="assetfind-targets"
                value={targets}
                onChange={(event) => setTargets(event.target.value)}
                placeholder={"example.com\n某某科技"}
                rows={3}
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={() => void submitJob()} disabled={creating || !targets.trim()}>
              {creating ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              一键发现
            </Button>
            <span className="text-xs text-muted-foreground">
              情报源（证书日志 / DNS / 搜索引擎 / 开放源）+ 主动检测（子域 / 端口 / 接口）
            </span>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6">
        <Card className="min-w-0">
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <CardTitle>{selectedJob?.name ?? "任务进度与结果"}</CardTitle>
                <CardDescription>
                  {selectedJob
                    ? `${phaseLabels[selectedJob.phase] ?? selectedJob.phase} · ${selectedJob.item_count} 条去重结果`
                    : "创建任务后查看进度与结果"}
                </CardDescription>
              </div>
              {selectedJob && (
                <AlertDialog>
                  <AlertDialogTrigger asChild>
                    <Button variant="ghost" size="sm">
                      <Trash2Icon /> 删除任务
                    </Button>
                  </AlertDialogTrigger>
                  <AlertDialogContent>
                    <AlertDialogHeader>
                      <AlertDialogTitle>删除发现任务？</AlertDialogTitle>
                      <AlertDialogDescription>
                        将删除任务进度和未入库证据，已入库资产及已创建的测试任务不会删除。
                      </AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogCancel>取消</AlertDialogCancel>
                      <AlertDialogAction onClick={() => void removeJob()}>确认删除</AlertDialogAction>
                    </AlertDialogFooter>
                  </AlertDialogContent>
                </AlertDialog>
              )}
            </div>
          </CardHeader>
          <CardContent className="space-y-5">
            {selectedJob ? (
              <>
                <div>
                  <div className="mb-2 flex justify-between text-sm">
                    <span>{statusLabels[selectedJob.status]}</span>
                    <span>{progress}%</span>
                  </div>
                  <Progress value={progress} />
                  {selectedJob.last_error && <p className="mt-2 text-destructive text-sm">{selectedJob.last_error}</p>}
                  {selectedJob.warnings.length > 0 && (
                    <details className="mt-3 rounded-lg border p-3 text-xs">
                      <summary className="cursor-pointer">运行提示（{selectedJob.warnings.length}）</summary>
                      <ul className="mt-2 max-h-32 space-y-1 overflow-auto text-muted-foreground">
                        {selectedJob.warnings.map((warning) => (
                          <li key={warning}>{warning}</li>
                        ))}
                      </ul>
                    </details>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1 rounded-lg border p-1">
                  {CATEGORY_TABS.map(([value, label]) => (
                    <button
                      key={value}
                      type="button"
                      onClick={() => setKindFilter(value)}
                      className={cn(
                        "rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                        kindFilter === value
                          ? "bg-primary text-primary-foreground"
                          : "text-muted-foreground hover:bg-muted hover:text-foreground",
                      )}
                    >
                      {label} {kindCounts[value]}
                    </button>
                  ))}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void importSelected()}
                    disabled={mutating || selectedItems.size === 0}
                  >
                    <DatabaseIcon /> 选择入库（{selectedItems.size}）
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void syncAllToAssets()}
                    disabled={syncing || !selectedJob}
                  >
                    {syncing ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
                    同步全部到资产
                  </Button>
                  <Button size="sm" onClick={openTaskDialog} disabled={mutating || selectedItems.size === 0}>
                    <ShieldCheckIcon /> 授权后创建/加入测试任务
                  </Button>
                </div>

                <div className="overflow-x-auto rounded-lg border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            checked={allFilteredSelected}
                            onCheckedChange={() =>
                              setSelectedItems(
                                allFilteredSelected ? new Set() : new Set(filteredItems.map((item) => item.id)),
                              )
                            }
                          />
                        </TableHead>
                        <TableHead>类型</TableHead>
                        <TableHead>结果</TableHead>
                        <TableHead>来源</TableHead>
                        <TableHead>DNS / HTTP</TableHead>
                        <TableHead>状态</TableHead>
                        <TableHead className="w-16">证据</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredItems.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={7} className="h-28 text-center text-muted-foreground">
                            {activeJob(selectedJob) ? "任务运行中，结果将逐条出现" : "没有匹配结果"}
                          </TableCell>
                        </TableRow>
                      ) : (
                        filteredItems.map((item) => {
                          return (
                            <TableRow key={item.id}>
                              <TableCell>
                                <Checkbox
                                  checked={selectedItems.has(item.id)}
                                  onCheckedChange={() =>
                                    setSelectedItems((current) => {
                                      const next = new Set(current);
                                      if (next.has(item.id)) next.delete(item.id);
                                      else next.add(item.id);
                                      return next;
                                    })
                                  }
                                />
                              </TableCell>
                              <TableCell>
                                <div className="flex flex-wrap gap-1">
                                  <Badge variant="outline">{kindLabels[item.kind]}</Badge>
                                </div>
                              </TableCell>
                              <TableCell className="max-w-md break-all font-mono text-xs">
                                <div>{item.value}</div>
                                {itemAPKURL(item) && (
                                  <a
                                    href={itemAPKURL(item)}
                                    target="_blank"
                                    rel="noreferrer"
                                    title={itemAPKURL(item)}
                                    className="mt-1 block truncate text-[11px] text-blue-600 underline decoration-dotted hover:text-blue-800 dark:text-blue-400"
                                  >
                                    APK: {itemAPKURL(item)}
                                  </a>
                                )}
                                {item.providers.includes("intel_miniprogram") && (
                                  <a
                                    href={weixinSearchURL(itemMiniProgramName(item))}
                                    target="_blank"
                                    rel="noreferrer"
                                    title={`在微信搜一搜中查找「${itemMiniProgramName(item)}」`}
                                    className="mt-1 block text-[11px] text-blue-600 underline decoration-dotted hover:text-blue-800 dark:text-blue-400"
                                  >
                                    点击微信搜一搜打开小程序
                                  </a>
                                )}
                              </TableCell>
                              <TableCell>
                                <div className="flex flex-wrap gap-1">
                                  {item.providers.length > 0 ? (
                                    item.providers.map((p) =>
                                      p === "intel_miniprogram" ? (
                                        <a
                                          key={p}
                                          href={weixinSearchURL(itemMiniProgramName(item))}
                                          target="_blank"
                                          rel="noreferrer"
                                          title={`点击进入微信搜一搜：${itemMiniProgramName(item)}`}
                                        >
                                          <Badge
                                            variant="outline"
                                            className="cursor-pointer border-green-500/60 bg-green-500/10 text-xs whitespace-nowrap text-green-700 hover:bg-green-500/20 dark:text-green-300"
                                          >
                                            {providerLabel(p)} ↗
                                          </Badge>
                                        </a>
                                      ) : (
                                        <Badge
                                          key={p}
                                          variant={p.startsWith("active_") ? "default" : "outline"}
                                          className={cn(
                                            "text-xs whitespace-nowrap",
                                            p.startsWith("intel_appstore") && "border-blue-500 bg-blue-500/10 text-blue-700 dark:text-blue-300",
                                            p.startsWith("intel_") && !p.startsWith("intel_appstore") && "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300",
                                          )}
                                        >
                                          {providerLabel(p)}
                                        </Badge>
                                      ),
                                    )
                                  ) : (
                                    <span className="text-xs text-muted-foreground">输入目标</span>
                                  )}
                                </div>
                              </TableCell>
                              <TableCell className="text-xs">{itemObservationSummary(item)}</TableCell>
                              <TableCell>
                                {item.imported_at ? (
                                  <Badge variant="secondary">已入库</Badge>
                                ) : (
                                  <span className="text-muted-foreground text-xs">未入库</span>
                                )}
                              </TableCell>
                              <TableCell>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  aria-label={`查看 ${item.value} 证据`}
                                  onClick={() => setEvidenceItem(item)}
                                >
                                  <EyeIcon />
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        })
                      )}
                    </TableBody>
                  </Table>
                </div>
                <p className="text-muted-foreground text-xs">
                  显示 {filteredItems.length} / {items.length} 条。单任务 API 最多返回 500 条；域名 DNS 上限 100，Web
                  探测上限 40 个域名。
                </p>
              </>
            ) : (
              <p className="py-16 text-center text-muted-foreground">创建任务后查看进度、结果和证据。</p>
            )}
          </CardContent>
        </Card>
      </div>

      <EvidenceDialog item={evidenceItem} onClose={() => setEvidenceItem(null)} />

      <Dialog open={taskDialogOpen} onOpenChange={setTaskDialogOpen}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>明确授权后创建测试任务</DialogTitle>
            <DialogDescription>
              将先对所选 {selectedItems.size}{" "}
              条结果去重入库，再创建新测试任务或加入现有任务范围。此操作不会自动启动端口扫描。
            </DialogDescription>
          </DialogHeader>
          {createdTaskID ? (
            <div className="space-y-4 rounded-lg border border-emerald-500/40 bg-emerald-500/5 p-4">
              <p className="font-medium text-emerald-700 dark:text-emerald-400">操作完成，任务 ID：{createdTaskID}</p>
              <Button asChild>
                <Link href={`/function/tasks/detail?id=${encodeURIComponent(createdTaskID)}`}>打开测试任务</Link>
              </Button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-2">
                <Button
                  type="button"
                  variant={taskMode === "new" ? "default" : "outline"}
                  onClick={() => setTaskMode("new")}
                >
                  创建新任务
                </Button>
                <Button
                  type="button"
                  variant={taskMode === "existing" ? "default" : "outline"}
                  onClick={() => setTaskMode("existing")}
                >
                  加入现有任务
                </Button>
              </div>
              {taskMode === "new" ? (
                <>
                  <div className="space-y-2">
                    <Label htmlFor="assetfind-task-name">测试任务名称</Label>
                    <Input
                      id="assetfind-task-name"
                      value={taskName}
                      onChange={(event) => setTaskName(event.target.value)}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="assetfind-task-goal">测试目标</Label>
                    <Textarea
                      id="assetfind-task-goal"
                      value={taskGoal}
                      onChange={(event) => setTaskGoal(event.target.value)}
                      placeholder="仅测试明确授权的资产范围"
                      rows={2}
                    />
                  </div>
                </>
              ) : (
                <div className="space-y-2">
                  <Label>现有任务</Label>
                  <Select value={existingTaskID} onValueChange={setExistingTaskID}>
                    <SelectTrigger>
                      <SelectValue placeholder="选择任务" />
                    </SelectTrigger>
                    <SelectContent>
                      {taskOptions.map((task) => (
                        <SelectItem key={task.id} value={task.id}>
                          {task.name || task.description} · {task.status}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              <div className="space-y-2">
                <Label htmlFor="assetfind-scopes">确认的授权范围（每行域名、IP 或 CIDR）</Label>
                <Textarea
                  id="assetfind-scopes"
                  value={authorizationScopes}
                  onChange={(event) => setAuthorizationScopes(event.target.value)}
                  rows={4}
                />
                <p className="text-muted-foreground text-xs">所选 IP、根域名及其子域名的根范围会由后端补充并去重。</p>
              </div>
              <label
                htmlFor="assetfind-authorization-confirmed"
                className="flex cursor-pointer items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3"
              >
                <Checkbox
                  id="assetfind-authorization-confirmed"
                  checked={authorizationConfirmed}
                  onCheckedChange={(checked) => setAuthorizationConfirmed(checked === true)}
                />
                <span className="text-sm">
                  我确认已获得对上述范围及所选资产进行测试的明确授权，并承担本次操作责任。
                </span>
              </label>
            </div>
          )}
          <DialogFooter>
            {!createdTaskID && (
              <Button
                onClick={() => void submitTask()}
                disabled={mutating || !authorizationConfirmed || selectedItems.size === 0}
              >
                {mutating ? <Loader2Icon className="animate-spin" /> : <ShieldCheckIcon />}确认授权并执行
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
        </div>
      </TabsContent>
      <TabsContent value="assets" className="mt-0">
        <AssetsPage />
      </TabsContent>
      <TabsContent value="sync" className="mt-0">
        <AssetSyncPage />
      </TabsContent>
    </Tabs>
  );
}
