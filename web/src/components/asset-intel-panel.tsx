"use client";

import * as React from "react";
import {
  DatabaseIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  SearchIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import {
  type IntelKeys,
  type IntelSources,
  type IntelView,
  collectIntel,
  deleteIntelJob,
  getIntelJob,
} from "@/lib/assetintel-api";

const SOURCE_OPTIONS: { id: keyof IntelSources; label: string; note: string }[] = [
  { id: "ct", label: "证书透明日志", note: "crt.sh / Cert Spotter" },
  { id: "dns", label: "DNS 关联", note: "被动 DNS 记录" },
  { id: "search", label: "搜索引擎", note: "Bing/Baidu/360/DDG 等" },
  { id: "open", label: "开放数据源", note: "Wayback/RapidDNS/OTX 等" },
  { id: "cyber", label: "网络测绘", note: "FOFA/Quake/Hunter 等（需 key）" },
  { id: "github", label: "GitHub", note: "代码/仓库/Gist 搜索（需 token）" },
  { id: "code", label: "代码托管", note: "GitLab / Gitee" },
];

const KEY_FIELDS: { id: keyof IntelKeys; label: string; placeholder: string }[] = [
  { id: "fofa", label: "FOFA", placeholder: "email + key" },
  { id: "quake", label: "Quake", placeholder: "token" },
  { id: "shodan", label: "Shodan", placeholder: "api key" },
  { id: "hunter", label: "Hunter", placeholder: "api key" },
  { id: "zoomeye", label: "ZoomEye", placeholder: "api key" },
  { id: "censys", label: "Censys", placeholder: "api id:secret" },
  { id: "netlas", label: "Netlas", placeholder: "api key" },
  { id: "zerozero", label: "0.0.0.0", placeholder: "api key" },
  { id: "github_token", label: "GitHub Token", placeholder: "ghp_..." },
];

export default function AssetIntelPanel({ embedded = false }: { embedded?: boolean }) {
  const [roots, setRoots] = React.useState("");
  const [name, setName] = React.useState("");
  const [useLLM, setUseLLM] = React.useState(true);
  const [sources, setSources] = React.useState<IntelSources>({
    ct: true, dns: true, search: true, open: true, cyber: false, github: false, code: false,
  });
  const [keys, setKeys] = React.useState<IntelKeys>({});
  const [showKeys, setShowKeys] = React.useState(false);
  const [jid, setJid] = React.useState("");
  const [view, setView] = React.useState<IntelView | null>(null);
  const [starting, setStarting] = React.useState(false);

  const poll = React.useCallback(async (id: string) => {
    try {
      const v = await getIntelJob(id);
      setView(v);
    } catch {
      /* expired — keep last view */
    }
  }, []);

  React.useEffect(() => {
    if (!jid) return;
    void poll(jid);
    const timer = window.setInterval(() => void poll(jid), 2000);
    return () => window.clearInterval(timer);
  }, [jid, poll]);

  const onStart = async () => {
    const list = roots.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
    if (list.length === 0) {
      toast.error("请至少填写一个根域名");
      return;
    }
    const any = Object.values(sources).some(Boolean);
    if (!any) {
      toast.error("请至少勾选一个情报源");
      return;
    }
    setStarting(true);
    try {
      const res = await collectIntel({ roots: list, name: name.trim(), use_llm: useLLM, sources, keys });
      setJid(res.job_id);
      setView(null);
      toast.success(`情报采集已启动：${res.job_id}`);
    } catch (err) {
      toast.error(`启动失败：${err instanceof Error ? err.message : "未知错误"}`);
    } finally {
      setStarting(false);
    }
  };

  const onDelete = async () => {
    if (!jid) return;
    try {
      await deleteIntelJob(jid);
      setJid("");
      setView(null);
      toast.success("情报任务已清除");
    } catch (err) {
      toast.error(`清除失败：${err instanceof Error ? err.message : "未知错误"}`);
    }
  };

  const toggleSource = (id: keyof IntelSources, checked: boolean) => {
    setSources((prev) => ({ ...prev, [id]: checked }));
  };

  const hitsBySource = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const h of view?.hits ?? []) m.set(h.source, (m.get(h.source) ?? 0) + 1);
    return Array.from(m.entries()).sort((a, b) => b[1] - a[1]);
  }, [view]);

  const running = view?.status === "running";

  return (
    <div className={embedded ? "flex flex-col gap-6" : "flex flex-col gap-6 p-6"}>
      {!embedded && (
        <div>
          <h1 className="text-xl font-medium">情报源采集</h1>
          <p className="text-sm text-muted-foreground">
            证书日志 / 搜索引擎 / 代码托管 / 网络测绘等多源被动发现，结果可导入资产发现
          </p>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>新建采集</CardTitle>
            <CardDescription>输入根域名，选择情报源；测绘/GitHub 源需填写对应 key</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="roots">根域名（每行一个）</Label>
              <Textarea
                id="roots"
                rows={4}
                placeholder={"example.com\nexample.org"}
                value={roots}
                onChange={(e) => setRoots(e.target.value)}
              />
            </div>

            <div className="flex flex-col gap-2">
              <Label htmlFor="org-name">机构 / 品牌名称（用于 AI 线索，留空则取第一个根域）</Label>
              <Input
                id="org-name"
                placeholder="例如：某某科技"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>

            <label className="flex items-center gap-2 rounded-lg border p-3 text-sm">
              <Checkbox checked={useLLM} onCheckedChange={(v) => setUseLLM(Boolean(v))} />
              <span>
                <span className="font-medium">用模型补充线索</span>
                <span className="ml-1 text-muted-foreground">— 多模型交叉验证域名/应用/品牌，结果仍需 DNS 核实</span>
              </span>
            </label>

            <div className="flex flex-col gap-2">
              <Label>情报源</Label>
              <div className="grid grid-cols-1 gap-2">
                {SOURCE_OPTIONS.map((opt) => (
                  <label key={opt.id} className="flex items-center gap-2 text-sm">
                    <Checkbox
                      checked={sources[opt.id]}
                      onCheckedChange={(v) => toggleSource(opt.id, Boolean(v))}
                    />
                    <span className="font-medium">{opt.label}</span>
                    <span className="text-muted-foreground">— {opt.note}</span>
                  </label>
                ))}
              </div>
            </div>

            <Button variant="outline" size="sm" onClick={() => setShowKeys((v) => !v)}>
              {showKeys ? "收起" : "展开"} API Key 配置
            </Button>
            {showKeys && (
              <div className="grid grid-cols-1 gap-3 rounded-lg border p-3 sm:grid-cols-2">
                {KEY_FIELDS.map((f) => (
                  <div key={f.id} className="flex flex-col gap-1">
                    <Label htmlFor={`key-${f.id}`} className="text-xs">{f.label}</Label>
                    <Input
                      id={`key-${f.id}`}
                      type="password"
                      placeholder={f.placeholder}
                      value={keys[f.id] ?? ""}
                      onChange={(e) => setKeys((prev) => ({ ...prev, [f.id]: e.target.value }))}
                    />
                  </div>
                ))}
              </div>
            )}

            <Button onClick={() => void onStart()} disabled={starting}>
              {starting ? <Loader2Icon className="mr-1 size-4 animate-spin" /> : <PlayIcon className="mr-1 size-4" />}
              开始采集
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>采集结果</CardTitle>
            <CardDescription>{jid ? `任务 ${jid}` : "尚未启动采集任务"}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {!view ? (
              <div className="flex min-h-[180px] items-center justify-center text-sm text-muted-foreground">
                <SearchIcon className="mr-2 size-5" /> 启动后这里显示实时进度和结果
              </div>
            ) : (
              <>
                <div className="flex items-center gap-2">
                  <Badge variant={running ? "default" : "secondary"}>
                    {running ? "采集中" : "已完成"}
                  </Badge>
                  <span className="text-sm text-muted-foreground">发现 {view.total} 个资产</span>
                </div>

                {view.llm_used && view.ai_stats && (
                  <div className="rounded-lg border border-blue-500/40 bg-blue-500/5 p-3 text-xs">
                    <p className="font-medium">{view.ai_stats.mode}</p>
                    <p className="mt-1 text-muted-foreground">
                      AI 线索：{view.ai_stats.domains} 个域名 / {view.ai_stats.brands} 个品牌 / {view.ai_stats.apps} 个应用
                    </p>
                  </div>
                )}

                {running && (
                  <div className="flex items-center gap-2 text-sm text-muted-foreground">
                    <Loader2Icon className="size-4 animate-spin" /> 正在查询多个情报源…
                  </div>
                )}

                {hitsBySource.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {hitsBySource.map(([src, n]) => (
                      <Badge key={src} variant="outline" className="font-normal">
                        {src}: {n}
                      </Badge>
                    ))}
                  </div>
                )}

                {view.warnings.length > 0 && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
                    {view.warnings.slice(0, 5).map((w, i) => (
                      <p key={i} className="text-amber-700 dark:text-amber-300">{w}</p>
                    ))}
                  </div>
                )}

                <div className="flex gap-2">
                  <Button variant="outline" size="sm" onClick={() => void poll(jid)}>
                    <RefreshCwIcon className="mr-1 size-4" /> 刷新
                  </Button>
                  <Button variant="destructive" size="sm" onClick={() => void onDelete()}>
                    <Trash2Icon className="mr-1 size-4" /> 清除
                  </Button>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {view && view.hits.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>发现清单</CardTitle>
            <CardDescription>共 {view.total} 个去重资产，可据此创建资产发现任务</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="max-h-[500px] overflow-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>主机</TableHead>
                    <TableHead>来源</TableHead>
                    <TableHead>证据</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {view.hits.map((h, i) => (
                    <TableRow key={i}>
                      <TableCell className="font-mono text-xs">{h.host}</TableCell>
                      <TableCell className="text-xs">{h.source}</TableCell>
                      <TableCell className="max-w-[400px] truncate text-xs text-muted-foreground" title={h.evidence}>
                        {h.evidence || "-"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
