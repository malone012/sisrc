"use client";

import * as React from "react";

import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  BellIcon,
  ClipboardListIcon,
  Loader2Icon,
  MessageSquareIcon,
  RotateCcwIcon,
  SendIcon,
  Settings2Icon,
  ShieldAlertIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AssistantApprovalDetailDialog,
  AssistantApprovalList,
  AssistantNotificationList,
  AssistantPopupCard,
  useAssistantInbox,
} from "@/components/assistant-inbox";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { assistantApi } from "@/lib/assistant-api";
import { cn } from "@/lib/utils";

// crypto.randomUUID 仅在安全上下文（https / localhost）可用；经 http://<IP>
// 访问时会返回 undefined，直接调用会让 sendChat 在发请求前抛错、表现为
// “点击发送无反应”。这里与任务页/旁路问题保持一致的降级实现。
function newAssistantMessageId(): string {
  return (
    globalThis.crypto?.randomUUID?.() ??
    `m${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`
  );
}

type PersonaStyle = { id: string; name: string; en: string; desc: string };

const PERSONA_STYLES: PersonaStyle[] = [
  { id: "baize", name: "白泽", en: "Baize", desc: "霜羽金冠、灵瞳映星的天界守护神兽" },
  { id: "diting", name: "谛听", en: "Diting", desc: "俯地听声、辨识真假虚实的灵兽" },
  { id: "zhulong", name: "烛龙", en: "Zhulong", desc: "掌昼夜明暗、身具赤鳞的上古神龙" },
  { id: "qilin", name: "麒麟", en: "Qilin", desc: "鹿角龙鳞、踏云而行的仁德瑞兽" },
  { id: "qingluan", name: "青鸾", en: "Qingluan", desc: "青羽长翎、声如玉磬的祥瑞神鸟" },
  { id: "yinglong", name: "应龙", en: "Yinglong", desc: "生有双翼、兴云布雨的苍龙" },
  { id: "jiuweihu", name: "九尾狐", en: "Jiuweihu", desc: "青丘九尾、通灵魅惑的灵狐" },
  { id: "kunpeng", name: "鲲鹏", en: "Kunpeng", desc: "北冥化鹏、扶摇九万里的巨翼" },
  { id: "taotie", name: "饕餮", en: "Taotie", desc: "青铜纹面、巨口獠牙的上古凶兽" },
  { id: "bifang", name: "毕方", en: "Bifang", desc: "独足赤羽、衔火而行的火鸟" },
  { id: "prism", name: "光棱机兵", en: "Prism", desc: "棱镜装甲、折射能量护盾的机兵" },
  { id: "quantum", name: "量子幽影", en: "Quantum", desc: "半透明量子态、可穿墙的幽影" },
  { id: "cyber", name: "义体判官", en: "Cyber", desc: "全身义体、眼带裁定光轨的判官" },
  { id: "orbital", name: "轨道守望", en: "Orbital", desc: "卫星级外骨骼、背负环状载荷的守望者" },
  { id: "neural", name: "神经织网", en: "Neural", desc: "神经接口外露、数据流缠绕的织网者" },
  { id: "ironveil", name: "铁幕守卫", en: "Ironveil", desc: "金红动力甲、胸口聚能核的守卫" },
  { id: "stormhammer", name: "雷霆之锤", en: "Stormhammer", desc: "披风战甲、手握雷电战锤的战士" },
  { id: "webline", name: "蛛丝游侠", en: "Webline", desc: "猩红战衣、腕射丝线的游侠" },
  { id: "starshield", name: "星盾队长", en: "Starshield", desc: "星纹装甲、手持圆盾的队长" },
  { id: "psiweave", name: "幽能女巫", en: "Psiweave", desc: "绯红斗篷、双手幽能符文的女巫" },
  { id: "neonblade", name: "霓虹疾影", en: "Neonblade", desc: "全身霓虹流光、双刃拖出残影的刀客" },
  { id: "meltcore", name: "熔核暴走", en: "Meltcore", desc: "装甲缝隙渗出熔岩的暴走者" },
  { id: "darkmatter", name: "暗物质", en: "Darkmatter", desc: "吞噬光线的黑色结晶体" },
  { id: "liquidmetal", name: "液态金属", en: "Liquidmetal", desc: "铬银流动躯体、不断重铸" },
  { id: "cybermirage", name: "赛博蜃楼", en: "Cybermirage", desc: "全息碎块拼合的虚影" },
  { id: "ruri", name: "琉璃歌姬", en: "Ruri", desc: "青绿双马尾、耳侧声波环的歌姬" },
  { id: "stardust", name: "星屑歌姬", en: "Stardust", desc: "淡金短发、身周星屑漂浮的歌姬" },
  { id: "cyberfay", name: "电子精灵", en: "Cyberfay", desc: "冰蓝长发、指尖绽放数据花的精灵" },
  { id: "pixelpop", name: "像素偶像", en: "Pixelpop", desc: "像素化裙摆、粉紫应援光的偶像" },
  { id: "sonique", name: "声波少女", en: "Sonique", desc: "电紫挑染、脚踏音波环的少女" },
  { id: "agent", name: "冷面特工", en: "Agent", desc: "石墨风衣、耳麦与墨镜的特工" },
  { id: "commander", name: "战术教官", en: "Commander", desc: "军绿战术背心、臂章醒目的教官" },
  { id: "streetkid", name: "街头黑客", en: "Streetkid", desc: "连帽衫、颈挂多屏终端的黑客" },
  { id: "merc", name: "沙漠佣兵", en: "Merc", desc: "沙色斗篷、围巾遮面的佣兵" },
  { id: "swordsman", name: "银发剑客", en: "Swordsman", desc: "冷银长发、背负长刀的剑客" },
  { id: "whitehat", name: "白帽宗师", en: "Whitehat", desc: "纯白连帽、手持笔记本的宗师" },
  { id: "reverser", name: "逆向鬼才", en: "Reverser", desc: "荧光护目镜、满屏汇编的鬼才" },
  { id: "protohunter", name: "协议猎手", en: "Protohunter", desc: "电青战术服、腕上协议嗅探器" },
  { id: "ghost", name: "社工幽灵", en: "Ghost", desc: "雾灰兜帽、半透明虚影" },
  { id: "rootbreaker", name: "提权者", en: "Rootbreaker", desc: "危险红护甲、手按提示符的提权者" },
];

const DEFAULT_STYLE = PERSONA_STYLES[0].id;
const STYLE_KEY = "sisrc.companion.style.v1";
const PREFS_KEY = "sisrc.companion.appearance.v1";
const POSITION_KEY = "sisrc.companion.position.v1";

type PersonaReaction =
  | "hop"
  | "pet"
  | "spin"
  | "settle"
  | "nod"
  | "shake"
  | "bounce"
  | "peek"
  | "wake"
  | "jelly"
  | "dizzy";

const REACTION_CLASS: Record<PersonaReaction, string> = {
  hop: "sisrc-assistant-hop",
  pet: "sisrc-assistant-pet",
  spin: "sisrc-assistant-spin",
  settle: "sisrc-assistant-settle",
  nod: "sisrc-assistant-nod",
  shake: "sisrc-assistant-shake",
  bounce: "sisrc-assistant-bounce",
  peek: "sisrc-assistant-peek",
  wake: "sisrc-assistant-wake",
  jelly: "sisrc-assistant-jelly",
  dizzy: "sisrc-assistant-dizzy",
};

const PREVIEW_REACTIONS: PersonaReaction[] = [
  "hop",
  "pet",
  "spin",
  "nod",
  "shake",
  "bounce",
  "peek",
  "wake",
  "jelly",
  "dizzy",
];

const PLAYFUL_REACTIONS: PersonaReaction[] = ["pet", "spin", "shake", "bounce", "peek", "jelly"];

const SPARKLES = [
  { left: "8%", top: "22%", dx: "-14px", dy: "-22px" },
  { left: "82%", top: "14%", dx: "16px", dy: "-24px" },
  { left: "90%", top: "52%", dx: "20px", dy: "-4px" },
  { left: "14%", top: "58%", dx: "-18px", dy: "-2px" },
];

const INTERACTION_LINES = [
  "嗯？在叫我吗？",
  "我在认真盯着系统呢。",
  "转个圈给你看！",
  "有异常我会第一时间告诉你的。",
  "任务状态我都记着呢。",
  "需要我做什么？",
];

const HOLD_LINES = ["抓稳我～", "轻点轻点，我恐高。", "要带我去哪儿？"];
const DROP_LINES = ["这里视野不错。", "落地成功！", "就待这儿吧。"];

type PersonaPosition = { x: number; y: number };

type PersonaPreferences = {
  visible: boolean;
  animations: boolean;
  popup: boolean;
  size: number;
  opacity: number;
};

const DEFAULT_PREFERENCES: PersonaPreferences = {
  visible: true,
  animations: true,
  popup: true,
  size: 100,
  opacity: 100,
};

type PersonaContextValue = {
  styleID: string;
  style: PersonaStyle;
  preferences: PersonaPreferences;
  resetTick: number;
  setStyle: (id: string) => void;
  updatePreferences: (patch: Partial<PersonaPreferences>) => void;
  reset: () => void;
};

const PersonaContext = React.createContext<PersonaContextValue | null>(null);

function clamp(value: unknown, minimum: number, maximum: number, fallback: number): number {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(maximum, Math.max(minimum, number)) : fallback;
}

function readBrowserPreferences(): { styleID: string; preferences: PersonaPreferences } {
  let styleID = DEFAULT_STYLE;
  let preferences = { ...DEFAULT_PREFERENCES };
  try {
    const savedStyle = localStorage.getItem(STYLE_KEY) || localStorage.getItem("sisrc.companion.style");
    if (savedStyle && PERSONA_STYLES.some((style) => style.id === savedStyle)) styleID = savedStyle;
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) {
      const saved = JSON.parse(raw) as Partial<PersonaPreferences>;
      preferences = {
        visible: typeof saved.visible === "boolean" ? saved.visible : true,
        animations: typeof saved.animations === "boolean" ? saved.animations : true,
        popup: typeof saved.popup === "boolean" ? saved.popup : true,
        size: clamp(saved.size, 100, 500, 100),
        opacity: clamp(saved.opacity, 30, 100, 100),
      };
    } else {
      const legacyRaw = localStorage.getItem("sisrc.companion.prefs.v1");
      if (legacyRaw) {
        const legacy = JSON.parse(legacyRaw) as Record<string, unknown>;
        preferences = {
          visible: typeof legacy.enabled === "boolean" ? legacy.enabled : true,
          animations: typeof legacy.animations === "boolean" ? legacy.animations : true,
          popup: typeof legacy.popup === "boolean" ? legacy.popup : true,
          size: clamp(Number(legacy.size) * 100, 100, 500, 100),
          opacity: clamp(Number(legacy.figureOpacity) * 100, 30, 100, 100),
        };
      }
    }
  } catch {
    // Browser storage may be unavailable; the appearance still works in memory.
  }
  return { styleID, preferences };
}

export function AssistantPersonaProvider({ children }: { children: React.ReactNode }) {
  const [styleID, setStyleID] = React.useState(DEFAULT_STYLE);
  const [preferences, setPreferences] = React.useState<PersonaPreferences>(DEFAULT_PREFERENCES);
  const [resetTick, setResetTick] = React.useState(0);
  const [hydrated, setHydrated] = React.useState(false);

  React.useEffect(() => {
    const saved = readBrowserPreferences();
    setStyleID(saved.styleID);
    setPreferences(saved.preferences);
    setHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!hydrated) return;
    try {
      localStorage.setItem(STYLE_KEY, styleID);
      localStorage.setItem(PREFS_KEY, JSON.stringify(preferences));
    } catch {
      // Keep the current in-memory selection if storage is disabled.
    }
  }, [hydrated, preferences, styleID]);

  const style = PERSONA_STYLES.find((item) => item.id === styleID) ?? PERSONA_STYLES[0];
  const value: PersonaContextValue = {
    styleID: style.id,
    style,
    preferences,
    resetTick,
    setStyle: (id) => {
      if (PERSONA_STYLES.some((item) => item.id === id)) setStyleID(id);
    },
    updatePreferences: (patch) => setPreferences((current) => ({ ...current, ...patch })),
    reset: () => {
      setStyleID(DEFAULT_STYLE);
      setPreferences(DEFAULT_PREFERENCES);
      setResetTick((tick) => tick + 1);
    },
  };
  return <PersonaContext.Provider value={value}>{children}</PersonaContext.Provider>;
}

function usePersona(): PersonaContextValue {
  const context = React.useContext(PersonaContext);
  if (!context) throw new Error("Assistant persona components require AssistantPersonaProvider");
  return context;
}

function PersonaImage({
  styleID,
  variant,
  className,
  decorative = false,
}: {
  styleID: string;
  variant: "body" | "bust";
  className?: string;
  decorative?: boolean;
}) {
  const style = PERSONA_STYLES.find((item) => item.id === styleID) ?? PERSONA_STYLES[0];
  const source = `/assets/beasts/${style.id}-${variant}.webp`;
  const [failedSource, setFailedSource] = React.useState("");
  const failed = failedSource === source;
  return (
    <Image
      src={failed ? "/assets/beasts/placeholder.webp" : source}
      alt={decorative ? "" : `${style.name}助手形象`}
      width={512}
      height={512}
      unoptimized
      draggable={false}
      className={cn("h-full w-full object-contain", className)}
      onError={() => setFailedSource(source)}
    />
  );
}

function AppearanceSwitch({
  id,
  checked,
  onChange,
  title,
  description,
  disabled,
}: {
  id: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  title: string;
  description: string;
  disabled?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
      <div>
        <Label htmlFor={id}>{title}</Label>
        <p className="mt-1 text-muted-foreground text-xs">{description}</p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} disabled={disabled} />
    </div>
  );
}

export function AssistantPersonaSettings({
  config,
  onConfigChange,
}: {
  config?: { enabled: boolean; quiet: boolean; realtime: boolean };
  onConfigChange?: (patch: { enabled?: boolean; quiet?: boolean }) => void;
} = {}) {
  const { styleID, style, preferences, setStyle, updatePreferences, reset } = usePersona();
  const [previewReaction, setPreviewReaction] = React.useState<PersonaReaction | null>(null);
  function playPreviewReaction() {
    if (!preferences.animations) return;
    const next = PREVIEW_REACTIONS[Math.floor(Math.random() * PREVIEW_REACTIONS.length)];
    setPreviewReaction(null);
    requestAnimationFrame(() => setPreviewReaction(next));
  }
  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex flex-row items-start justify-between gap-3 border-b bg-muted/20">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <CardTitle>人物形象</CardTitle>
            <Badge variant="outline">偏好保存在本机</Badge>
          </div>
          <CardDescription>
            选择助手立绘、悬浮形象与助手开关。悬浮形象可拖动、甩出回弹、长按打瞌睡，悬停会朝鼠标微微探身，单击对话、双击随机互动，闲置时会自己张望或打盹；通知与待审批请求会在助手旁实时弹出提醒并可直接裁决。外观偏好保存在本机，启用与安静模式修改后自动保存生效。
          </CardDescription>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={reset} className="shrink-0">
          <RotateCcwIcon /> 恢复默认形象
        </Button>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="grid gap-5 rounded-xl border bg-[radial-gradient(circle_at_20%_20%,var(--color-accent),transparent_60%)] p-4 md:grid-cols-[220px_1fr] md:p-5">
          <button
            type="button"
            title="点击和助手互动"
            aria-label={`与${style.name}互动`}
            onClick={playPreviewReaction}
            className={cn(
              "relative mx-auto block h-56 w-52 cursor-pointer rounded-xl outline-none focus-visible:ring-2 focus-visible:ring-ring",
              preferences.animations && !previewReaction && "sisrc-assistant-float",
            )}
            style={{ opacity: preferences.opacity / 100 }}
          >
            <div className="absolute inset-x-8 bottom-3 h-8 rounded-[50%] bg-primary/15 blur-xl" />
            <span
              className={cn(
                "relative block h-full w-full origin-bottom",
                previewReaction && REACTION_CLASS[previewReaction],
              )}
              onAnimationEnd={() => setPreviewReaction(null)}
            >
              <PersonaImage styleID={styleID} variant="body" className="relative drop-shadow-2xl" />
            </span>
          </button>
          <div className="flex min-w-0 flex-col justify-center gap-4">
            <div>
              <p className="text-muted-foreground text-xs uppercase tracking-[0.2em]">WHITE HAT COMPANION</p>
              <h2 className="mt-1 font-semibold text-2xl">
                {style.name} <span className="font-normal text-muted-foreground text-sm">{style.en}</span>
              </h2>
              <p className="mt-2 text-muted-foreground text-sm">{style.desc}</p>
            </div>
            <div className="grid gap-3 lg:grid-cols-2">
              <AppearanceSwitch
                id="persona-visible"
                checked={preferences.visible}
                onChange={(visible) => updatePreferences({ visible })}
                title="显示悬浮形象"
                description="在主界面悬浮显示，可拖动、甩出、长按打盹；单击对话、双击互动。"
              />
              <AppearanceSwitch
                id="persona-animations"
                checked={preferences.animations}
                onChange={(animations) => updatePreferences({ animations })}
                title="动态效果"
                description="启用轻微漂浮；系统减少动态效果设置优先。"
              />
              {config ? (
                <>
                  <AppearanceSwitch
                    id="assistant-enabled"
                    checked={config.enabled}
                    onChange={(enabled) => onConfigChange?.({ enabled })}
                    title="启用助手"
                    description="控制问答和自动动作；关闭时不执行任何自动动作。"
                  />
                  <AppearanceSwitch
                    id="assistant-quiet"
                    checked={config.quiet}
                    onChange={(quiet) => onConfigChange?.({ quiet })}
                    title="安静模式"
                    description="仍写入事件记录与待审批角标，但不向前端实时弹送提醒。"
                    disabled={!config.realtime}
                  />
                </>
              ) : null}
              <AppearanceSwitch
                id="persona-popup"
                checked={preferences.popup}
                onChange={(popup) => updatePreferences({ popup })}
                title="弹窗提醒"
                description="新通知与待审批卡片在助手旁弹出；关闭后仍保留角标和面板内的通知、审批列表。"
              />
            </div>
          </div>
        </div>

        <div className="grid gap-5 rounded-lg border p-4 lg:grid-cols-2">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <Label>人物大小</Label>
                <p className="text-muted-foreground text-xs">只调整右下角悬浮形象，100% 为默认大小。</p>
              </div>
              <span className="font-mono text-sm">{preferences.size}%</span>
            </div>
            <Slider
              aria-label="人物大小"
              min={100}
              max={500}
              step={5}
              value={[preferences.size]}
              onValueChange={([size]) => updatePreferences({ size })}
            />
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <Label>形象透明度</Label>
                <p className="text-muted-foreground text-xs">同步作用于预览和悬浮形象。</p>
              </div>
              <span className="font-mono text-sm">{preferences.opacity}%</span>
            </div>
            <Slider
              aria-label="形象透明度"
              min={30}
              max={100}
              step={1}
              value={[preferences.opacity]}
              onValueChange={([opacity]) => updatePreferences({ opacity })}
            />
          </div>
        </div>

        <div className="grid gap-2 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-5 2xl:grid-cols-6">
          {PERSONA_STYLES.map((item) => (
            <button
              key={item.id}
              type="button"
              title={item.desc}
              aria-pressed={item.id === styleID}
              onClick={() => setStyle(item.id)}
              className={cn(
                "group flex min-w-0 flex-col items-center rounded-lg border p-2 text-center transition-colors hover:bg-accent",
                item.id === styleID && "border-primary bg-accent ring-1 ring-primary",
              )}
            >
              <div className="h-20 w-full" style={{ opacity: preferences.opacity / 100 }}>
                <PersonaImage styleID={item.id} variant="bust" decorative />
              </div>
              <span className="mt-1 font-medium text-xs">{item.name}</span>
              <span className="truncate text-[10px] text-muted-foreground">{item.en}</span>
            </button>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

export function AssistantPersonaFloating() {
  const router = useRouter();
  const { style, preferences, resetTick } = usePersona();
  const [open, setOpen] = React.useState(false);
  const [tab, setTab] = React.useState<"chat" | "events" | "approvals">("chat");
  const inbox = useAssistantInbox({ active: preferences.visible, popupEnabled: preferences.popup });
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [statusError, setStatusError] = React.useState("");
  const [chatInput, setChatInput] = React.useState("");
  const [chatBusy, setChatBusy] = React.useState(false);
  const [messages, setMessages] = React.useState<{ id: string; role: "user" | "assistant"; content: string }[]>([]);
  const messageListRef = React.useRef<HTMLDivElement>(null);
  const inputRef = React.useRef<HTMLTextAreaElement>(null);

  const buttonRef = React.useRef<HTMLButtonElement>(null);
  const dragRef = React.useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    originLeft: number;
    originTop: number;
    width: number;
    height: number;
    moved: boolean;
    lastX: number;
    lastY: number;
    lastT: number;
    vx: number;
    vy: number;
    lastDir: number;
    lastReversalAt: number;
    reversals: number;
  } | null>(null);
  const clickTimerRef = React.useRef<number | null>(null);
  const bubbleTimerRef = React.useRef<number | null>(null);
  const reactionTimerRef = React.useRef<number | null>(null);
  const inertiaRef = React.useRef<number | null>(null);
  const longPressRef = React.useRef<number | null>(null);
  const positionRef = React.useRef<PersonaPosition | null>(null);
  const justDraggedRef = React.useRef(false);
  const suppressClickRef = React.useRef(false);
  const longPressDozedRef = React.useRef(false);
  const dozingRef = React.useRef(false);
  const lastInteractionRef = React.useRef(0);
  const idlePeekDoneRef = React.useRef(false);
  const lastResetRef = React.useRef(resetTick);
  const [position, setPosition] = React.useState<PersonaPosition | null>(null);
  const [dragging, setDragging] = React.useState(false);
  const [dragTilt, setDragTilt] = React.useState(0);
  const [reaction, setReaction] = React.useState<PersonaReaction | null>(null);
  const [fxTick, setFxTick] = React.useState(0);
  const [dozing, setDozing] = React.useState(false);
  const [look, setLook] = React.useState({ x: 0, y: 0 });
  const [bubble, setBubble] = React.useState("");

  const playReaction = React.useCallback(
    (next: PersonaReaction) => {
      if (!preferences.animations) return;
      if (typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return;
      setReaction(null);
      requestAnimationFrame(() => {
        setReaction(next);
        setFxTick((tick) => tick + 1);
        if (reactionTimerRef.current !== null) window.clearTimeout(reactionTimerRef.current);
        reactionTimerRef.current = window.setTimeout(() => {
          setReaction(null);
          reactionTimerRef.current = null;
        }, 1200);
      });
    },
    [preferences.animations],
  );

  const updateDozing = React.useCallback((value: boolean) => {
    dozingRef.current = value;
    setDozing(value);
  }, []);

  const markInteraction = React.useCallback(() => {
    lastInteractionRef.current = Date.now();
    idlePeekDoneRef.current = false;
  }, []);

  const persistPosition = React.useCallback(() => {
    if (!positionRef.current) return;
    try {
      localStorage.setItem(POSITION_KEY, JSON.stringify(positionRef.current));
    } catch {
      // Position still works in memory when storage is disabled.
    }
  }, []);

  const stopInertia = React.useCallback(() => {
    if (inertiaRef.current !== null) {
      cancelAnimationFrame(inertiaRef.current);
      inertiaRef.current = null;
    }
  }, []);

  const clearLongPress = React.useCallback(() => {
    if (longPressRef.current !== null) {
      window.clearTimeout(longPressRef.current);
      longPressRef.current = null;
    }
  }, []);

  const say = React.useCallback((text: string) => {
    setBubble(text);
    if (bubbleTimerRef.current !== null) window.clearTimeout(bubbleTimerRef.current);
    bubbleTimerRef.current = window.setTimeout(() => {
      setBubble("");
      bubbleTimerRef.current = null;
    }, 2400);
  }, []);

  const wakeFromDoze = React.useCallback(() => {
    if (!dozingRef.current) return false;
    dozingRef.current = false;
    setDozing(false);
    longPressDozedRef.current = false;
    lastInteractionRef.current = Date.now();
    idlePeekDoneRef.current = false;
    playReaction("wake");
    if (Math.random() < 0.6) say("唔…我没睡着，我在盯着系统呢。");
    return true;
  }, [playReaction, say]);

  // Idle behaviors: a curious peek after a while, then doze off with floating "z" glyphs.
  React.useEffect(() => {
    if (!preferences.animations || !preferences.visible || open || chatBusy || dragging) return;
    lastInteractionRef.current = Date.now();
    const timer = window.setInterval(() => {
      const idleFor = Date.now() - lastInteractionRef.current;
      if (!dozingRef.current && idleFor > 22000) {
        setReaction(null);
        updateDozing(true);
        idlePeekDoneRef.current = true;
      } else if (!dozingRef.current && idleFor > 9000 && !idlePeekDoneRef.current) {
        idlePeekDoneRef.current = true;
        playReaction("peek");
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [preferences.animations, preferences.visible, open, chatBusy, dragging, playReaction, updateDozing]);

  React.useEffect(() => {
    if (!preferences.animations && dozingRef.current) updateDozing(false);
  }, [preferences.animations, updateDozing]);

  React.useEffect(() => {
    if (!open && !chatBusy) return;
    markInteraction();
    if (dozingRef.current) {
      dozingRef.current = false;
      setDozing(false);
    }
  }, [open, chatBusy, markInteraction]);

  // Subtle lean toward the cursor when it is near the floating avatar.
  React.useEffect(() => {
    if (!preferences.animations || !preferences.visible || open) return;
    let frame = 0;
    let lastEvent: PointerEvent | null = null;
    const flush = () => {
      frame = 0;
      const event = lastEvent;
      const el = buttonRef.current;
      if (!event || !el || dragRef.current || dozingRef.current) return;
      const rect = el.getBoundingClientRect();
      const dx = event.clientX - (rect.left + rect.width / 2);
      const dy = event.clientY - (rect.top + rect.height / 2);
      const radius = Math.max(rect.width, rect.height) * 2.2;
      const dist = Math.hypot(dx, dy);
      let nx = 0;
      let ny = 0;
      if (dist <= radius) {
        const strength = (1 - dist / radius) ** 1.5;
        nx = Math.max(-1, Math.min(1, dx / (rect.width * 0.9))) * strength;
        ny = Math.max(-1, Math.min(1, dy / (rect.height * 0.9))) * strength;
      }
      setLook((current) => {
        if (Math.abs(current.x - nx) < 0.03 && Math.abs(current.y - ny) < 0.03) return current;
        return { x: nx, y: ny };
      });
    };
    const onMove = (event: PointerEvent) => {
      if (event.pointerType !== "mouse") return;
      lastEvent = event;
      if (frame) return;
      frame = requestAnimationFrame(flush);
    };
    const onLeave = () => {
      lastEvent = null;
      setLook((current) => (current.x === 0 && current.y === 0 ? current : { x: 0, y: 0 }));
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    document.documentElement.addEventListener("mouseleave", onLeave);
    return () => {
      if (frame) cancelAnimationFrame(frame);
      window.removeEventListener("pointermove", onMove);
      document.documentElement.removeEventListener("mouseleave", onLeave);
    };
  }, [preferences.animations, preferences.visible, open]);

  React.useEffect(() => {
    try {
      const raw = localStorage.getItem(POSITION_KEY);
      if (!raw) return;
      const saved = JSON.parse(raw) as Partial<PersonaPosition>;
      if (
        typeof saved.x === "number" &&
        typeof saved.y === "number" &&
        Number.isFinite(saved.x) &&
        Number.isFinite(saved.y)
      ) {
        const loaded = { x: saved.x, y: saved.y };
        positionRef.current = loaded;
        setPosition(loaded);
      }
    } catch {
      // Ignore unavailable storage or malformed saved position.
    }
  }, []);

  const positioned = position !== null;
  React.useEffect(() => {
    if (!positioned) return;
    const clampPosition = () => {
      const el = buttonRef.current;
      const current = positionRef.current;
      if (!el || !current) return;
      const rect = el.getBoundingClientRect();
      const maxX = Math.max(8, window.innerWidth - rect.width - 8);
      const maxY = Math.max(8, window.innerHeight - rect.height - 8);
      const x = Math.min(maxX, Math.max(8, current.x));
      const y = Math.min(maxY, Math.max(8, current.y));
      if (x === current.x && y === current.y) return;
      const next = { x, y };
      positionRef.current = next;
      setPosition(next);
    };
    clampPosition();
    window.addEventListener("resize", clampPosition);
    const el = buttonRef.current;
    const observer = typeof ResizeObserver === "undefined" || !el ? null : new ResizeObserver(clampPosition);
    if (observer && el) observer.observe(el);
    return () => {
      window.removeEventListener("resize", clampPosition);
      observer?.disconnect();
    };
  }, [positioned]);

  React.useEffect(() => {
    if (resetTick === lastResetRef.current) return;
    lastResetRef.current = resetTick;
    stopInertia();
    positionRef.current = null;
    setPosition(null);
    updateDozing(false);
    try {
      localStorage.removeItem(POSITION_KEY);
    } catch {
      // Storage may be unavailable; the in-memory reset still applies.
    }
    say("回到原来的位置啦～");
    playReaction("settle");
  }, [resetTick, say, playReaction, stopInertia, updateDozing]);

  React.useEffect(() => {
    return () => {
      if (clickTimerRef.current !== null) window.clearTimeout(clickTimerRef.current);
      if (bubbleTimerRef.current !== null) window.clearTimeout(bubbleTimerRef.current);
      if (reactionTimerRef.current !== null) window.clearTimeout(reactionTimerRef.current);
      if (longPressRef.current !== null) window.clearTimeout(longPressRef.current);
      if (inertiaRef.current !== null) cancelAnimationFrame(inertiaRef.current);
    };
  }, []);

  function startInertia(initialVx: number, initialVy: number, dizzy: boolean) {
    stopInertia();
    const el = buttonRef.current;
    if (!el) return;
    const width = el.offsetWidth;
    const height = el.offsetHeight;
    const rect = el.getBoundingClientRect();
    const current = positionRef.current ?? { x: rect.left, y: rect.top };
    let x = current.x;
    let y = current.y;
    let vx = initialVx;
    let vy = initialVy;
    let last = performance.now();
    const step = (now: number) => {
      const dt = Math.min(32, Math.max(1, now - last));
      last = now;
      const maxX = Math.max(8, window.innerWidth - width - 8);
      const maxY = Math.max(8, window.innerHeight - height - 8);
      x += vx * dt;
      y += vy * dt;
      let hitEdge = false;
      if (x <= 8) {
        x = 8;
        vx = Math.abs(vx) * 0.5;
        hitEdge = true;
      } else if (x >= maxX) {
        x = maxX;
        vx = -Math.abs(vx) * 0.5;
        hitEdge = true;
      }
      if (y <= 8) {
        y = 8;
        vy = Math.abs(vy) * 0.5;
        hitEdge = true;
      } else if (y >= maxY) {
        y = maxY;
        vy = -Math.abs(vy) * 0.5;
        hitEdge = true;
      }
      if (hitEdge && !dizzy) playReaction("settle");
      const decay = Math.exp(-dt / 170);
      vx *= decay;
      vy *= decay;
      const next = { x, y };
      positionRef.current = next;
      setPosition(next);
      if (Math.hypot(vx, vy) > 0.02) {
        inertiaRef.current = requestAnimationFrame(step);
        return;
      }
      inertiaRef.current = null;
      persistPosition();
      if (!dizzy) {
        playReaction("settle");
        say(DROP_LINES[Math.floor(Math.random() * DROP_LINES.length)]);
      }
    };
    inertiaRef.current = requestAnimationFrame(step);
  }

  function handlePointerDown(event: React.PointerEvent<HTMLButtonElement>) {
    if (event.pointerType === "mouse" && event.button !== 0) return;
    markInteraction();
    justDraggedRef.current = false;
    suppressClickRef.current = false;
    stopInertia();
    persistPosition();
    longPressDozedRef.current = false;
    wakeFromDoze();
    const rect = event.currentTarget.getBoundingClientRect();
    const now = performance.now();
    dragRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      originLeft: rect.left,
      originTop: rect.top,
      width: rect.width,
      height: rect.height,
      moved: false,
      lastX: event.clientX,
      lastY: event.clientY,
      lastT: now,
      vx: 0,
      vy: 0,
      lastDir: 0,
      lastReversalAt: 0,
      reversals: 0,
    };
    clearLongPress();
    const pointerId = event.pointerId;
    longPressRef.current = window.setTimeout(() => {
      longPressRef.current = null;
      const active = dragRef.current;
      if (!active || active.pointerId !== pointerId || active.moved) return;
      setReaction(null);
      setDragTilt(0);
      longPressDozedRef.current = true;
      updateDozing(true);
      lastInteractionRef.current = Date.now();
      idlePeekDoneRef.current = true;
    }, 700);
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      // Pointer capture is best-effort.
    }
  }

  function handlePointerMove(event: React.PointerEvent<HTMLButtonElement>) {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    if (!drag.moved) {
      if (Math.hypot(dx, dy) < 5) return;
      drag.moved = true;
      clearLongPress();
      markInteraction();
      setDragging(true);
      setOpen(false);
      updateDozing(false);
      if (Math.random() < 0.5) say(HOLD_LINES[Math.floor(Math.random() * HOLD_LINES.length)]);
    }
    const now = performance.now();
    const stepX = event.clientX - drag.lastX;
    const stepY = event.clientY - drag.lastY;
    const dt = Math.max(1, now - drag.lastT);
    drag.vx = drag.vx * 0.55 + (stepX / dt) * 0.45;
    drag.vy = drag.vy * 0.55 + (stepY / dt) * 0.45;
    drag.lastX = event.clientX;
    drag.lastY = event.clientY;
    drag.lastT = now;
    if (Math.abs(stepX) >= 8) {
      const dir = stepX > 0 ? 1 : -1;
      if (drag.lastDir !== 0 && dir !== drag.lastDir) {
        drag.reversals = now - drag.lastReversalAt < 450 ? drag.reversals + 1 : 1;
        drag.lastReversalAt = now;
      }
      drag.lastDir = dir;
    }
    setDragTilt((current) => Math.max(-18, Math.min(18, current * 0.6 + stepX * 1.1)));
    const maxX = Math.max(8, window.innerWidth - drag.width - 8);
    const maxY = Math.max(8, window.innerHeight - drag.height - 8);
    const next = {
      x: Math.min(maxX, Math.max(8, drag.originLeft + dx)),
      y: Math.min(maxY, Math.max(8, drag.originTop + dy)),
    };
    positionRef.current = next;
    setPosition(next);
  }

  function handlePointerEnd(event: React.PointerEvent<HTMLButtonElement>) {
    clearLongPress();
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    dragRef.current = null;
    try {
      event.currentTarget.releasePointerCapture(event.pointerId);
    } catch {
      // Pointer capture may already be released.
    }
    if (!drag.moved) {
      if (longPressDozedRef.current) {
        wakeFromDoze();
        suppressClickRef.current = true;
        window.setTimeout(() => {
          suppressClickRef.current = false;
        }, 0);
      }
      return;
    }
    setDragging(false);
    setDragTilt(0);
    justDraggedRef.current = true;
    window.setTimeout(() => {
      justDraggedRef.current = false;
    }, 0);
    markInteraction();
    const dizzy = drag.reversals >= 3;
    const speed = Math.hypot(drag.vx, drag.vy);
    if (dizzy) {
      playReaction("dizzy");
      say("头好晕～别晃啦！");
    }
    if (speed > 0.18) {
      startInertia(drag.vx * 0.85, drag.vy * 0.85, dizzy);
      return;
    }
    persistPosition();
    if (!dizzy) {
      playReaction("settle");
      say(DROP_LINES[Math.floor(Math.random() * DROP_LINES.length)]);
    }
  }

  function handleTriggerClick(event: React.MouseEvent<HTMLButtonElement>) {
    if (justDraggedRef.current || suppressClickRef.current) {
      justDraggedRef.current = false;
      suppressClickRef.current = false;
      event.preventDefault();
      return;
    }
    markInteraction();
    playReaction("hop");
    if (clickTimerRef.current !== null) window.clearTimeout(clickTimerRef.current);
    clickTimerRef.current = window.setTimeout(() => {
      clickTimerRef.current = null;
      if (open) {
        setOpen(false);
        return;
      }
      setOpen(true);
      say("我在，想了解什么？");
      playReaction("nod");
    }, 220);
  }

  function handleTriggerDoubleClick() {
    if (clickTimerRef.current !== null) {
      window.clearTimeout(clickTimerRef.current);
      clickTimerRef.current = null;
    }
    markInteraction();
    const next = PLAYFUL_REACTIONS[Math.floor(Math.random() * PLAYFUL_REACTIONS.length)];
    playReaction(next);
    if (Math.random() < 0.75) say(INTERACTION_LINES[Math.floor(Math.random() * INTERACTION_LINES.length)]);
  }

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setEnabled(null);
    setStatusError("");
    assistantApi
      .status()
      .then((status) => {
        if (!cancelled) setEnabled(status.enabled);
      })
      .catch((error: unknown) => {
        if (cancelled) return;
        const message = (error as Error).message;
        setEnabled(false);
        setStatusError(message);
        toast.error(`读取助手状态失败：${message}`);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  const { markNotificationsRead, leaveNotifications, refreshApprovals } = inbox;
  React.useEffect(() => {
    if (tab === "events" && open) markNotificationsRead();
    else leaveNotifications();
    if (tab === "approvals" && open) void refreshApprovals(true);
  }, [leaveNotifications, markNotificationsRead, open, refreshApprovals, tab]);

  const approvalPopup = inbox.popup;
  React.useEffect(() => {
    if (approvalPopup?.type !== "approval") return;
    playReaction("nod");
    say("有新的待审批请求，请裁决");
  }, [approvalPopup, playReaction, say]);

  React.useEffect(() => {
    if (!open || (!messages.length && !chatBusy)) return;
    const list = messageListRef.current;
    if (list) list.scrollTop = list.scrollHeight;
  }, [chatBusy, messages, open]);

  async function sendChat() {
    const content = chatInput.trim();
    if (!content || chatBusy || enabled !== true) return;
    const previousMessages = messages;
    const next = [...messages, { id: newAssistantMessageId(), role: "user" as const, content }];
    setMessages(next);
    setChatInput("");
    setChatBusy(true);
    try {
      const result = await assistantApi.chat(next.slice(-24).map(({ role, content }) => ({ role, content })));
      setMessages((current) => [...current, { id: newAssistantMessageId(), role: "assistant", content: result.reply }]);
      playReaction("nod");
    } catch (error) {
      toast.error(`助手回答失败：${(error as Error).message}`);
      setChatInput(content);
      setMessages(previousMessages);
    } finally {
      setChatBusy(false);
    }
  }

  let inputPlaceholder = "助手当前不可用";
  if (enabled === null) inputPlaceholder = "正在读取助手状态…";
  else if (enabled) inputPlaceholder = "询问态势，或让我配置 MCP…";

  const badgeCount = inbox.approvals.length || inbox.unread;
  const badgeIsApproval = inbox.approvals.length > 0;
  const tabItems = [
    { key: "chat" as const, label: "对话", icon: MessageSquareIcon, count: 0 },
    { key: "events" as const, label: "通知", icon: BellIcon, count: inbox.unread },
    { key: "approvals" as const, label: "审批", icon: ClipboardListIcon, count: inbox.approvals.length },
  ];
  let footerHint = "实时提醒按助手设置中的通知树过滤";
  const assistantConfig = inbox.config;
  if (assistantConfig && assistantConfig.enabled === false) footerHint = "助手未启用，实时提醒与待审批轮询已暂停";
  else if (assistantConfig?.quiet) footerHint = "安静模式：仅保留角标与列表";
  else if (assistantConfig && assistantConfig.approval_ai_wait_sec > 0) {
    footerHint = `待审批 ${assistantConfig.approval_ai_wait_sec} 秒未裁决将由 AI 自行审批`;
  }

  if (!preferences.visible) return null;
  const bubbleBelow = position !== null && position.y < 72;
  const reactionActive = reaction !== null && !dragging;
  const showDoze = preferences.animations && dozing && !reactionActive && !dragging;
  const showThink = preferences.animations && chatBusy && !reactionActive && !dragging && !showDoze;
  const lookActive =
    preferences.animations &&
    !dragging &&
    !dozing &&
    !reaction &&
    !chatBusy &&
    (Math.abs(look.x) > 0.02 || Math.abs(look.y) > 0.02);
  const sparkleFx = reaction === "pet" || reaction === "spin" || reaction === "bounce";
  let innerStyle: React.CSSProperties | undefined;
  if (dragging) {
    innerStyle = {
      transform: `rotate(${dragTilt.toFixed(2)}deg) scale(1.08)`,
      transitionDuration: "80ms",
    };
  } else if (lookActive) {
    innerStyle = {
      transform: `translate(${(look.x * 4).toFixed(2)}px, ${(look.y * 3).toFixed(2)}px) rotate(${(look.x * 6).toFixed(2)}deg)`,
    };
  }
  return (
    <>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverAnchor asChild>
          <button
            ref={buttonRef}
            type="button"
            aria-label={`${open ? "关闭" : "打开"}${style.name}助手${
              badgeCount > 0 ? `，${badgeCount} 条${badgeIsApproval ? "待审批" : "未读通知"}` : ""
            }`}
            aria-expanded={open}
            aria-haspopup="dialog"
            title={`${style.name} · 拖动可移动或甩出，长按打瞌睡，单击对话，双击互动；通知与审批在此提醒`}
            className={cn(
              "group fixed z-40 flex touch-none select-none flex-col items-center rounded-xl outline-none focus-visible:ring-2 focus-visible:ring-ring",
              position ? "" : "right-4 bottom-4 sm:right-5 sm:bottom-5",
              dragging ? "cursor-grabbing" : "cursor-grab",
            )}
            style={{
              width: `min(${88 * (preferences.size / 100)}px, 18vw)`,
              maxWidth: "80vw",
              ...(position ? { left: position.x, top: position.y } : {}),
            }}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerEnd}
            onPointerCancel={handlePointerEnd}
            onPointerEnter={(event) => {
              if (event.pointerType === "mouse" && dozingRef.current) wakeFromDoze();
            }}
            onClick={handleTriggerClick}
            onDoubleClick={handleTriggerDoubleClick}
          >
            {bubble ? (
              <span
                role="status"
                className={cn(
                  "pointer-events-none absolute left-1/2 z-10 w-max max-w-48 -translate-x-1/2 whitespace-normal rounded-2xl border bg-background/95 px-2.5 py-1 text-center text-[11px] leading-snug shadow-md backdrop-blur",
                  bubbleBelow ? "top-full mt-2" : "bottom-full mb-2",
                  preferences.animations && "sisrc-assistant-bubble",
                )}
              >
                {bubble}
              </span>
            ) : null}
            {preferences.animations && (showDoze || (reactionActive && sparkleFx)) ? (
              <span aria-hidden className="pointer-events-none absolute inset-0">
                {showDoze ? (
                  <span className="absolute top-2 right-5 font-bold font-mono text-sky-500 text-xs">
                    {[0, 1, 2].map((index) => (
                      <span
                        key={index}
                        className="sisrc-assistant-zzz absolute"
                        style={{ animationDelay: `${index * 0.75}s`, left: index * 5, top: -index * 7 }}
                      >
                        z
                      </span>
                    ))}
                  </span>
                ) : (
                  SPARKLES.map((sparkle, index) => (
                    <span
                      key={`${fxTick}-${sparkle.left}-${sparkle.top}`}
                      className="sisrc-assistant-sparkle absolute font-bold text-amber-400 text-xs"
                      style={
                        {
                          left: sparkle.left,
                          top: sparkle.top,
                          "--dx": sparkle.dx,
                          "--dy": sparkle.dy,
                          animationDelay: `${index * 0.05}s`,
                        } as React.CSSProperties
                      }
                    >
                      ✦
                    </span>
                  ))
                )}
              </span>
            ) : null}
            <span
              className={cn(
                "block aspect-square w-full",
                preferences.animations && !dragging && !showDoze && "sisrc-assistant-float",
              )}
              style={{ opacity: preferences.opacity / 100 }}
            >
              <span
                className={cn(
                  "block h-full w-full origin-bottom transition-transform duration-200 ease-out group-hover:scale-105 group-focus-visible:ring-2 group-focus-visible:ring-ring",
                  reactionActive && reaction ? REACTION_CLASS[reaction] : "",
                  showDoze && "sisrc-assistant-doze",
                  showThink && "sisrc-assistant-think",
                )}
                style={innerStyle}
                onAnimationEnd={() => setReaction(null)}
              >
                <PersonaImage styleID={style.id} variant="body" decorative className="drop-shadow-xl" />
              </span>
            </span>
            <span className="pointer-events-none -mt-1 max-w-full truncate rounded-full border bg-background/90 px-2 py-0.5 text-[10px] shadow-sm backdrop-blur group-hover:bg-accent">
              {style.name}
            </span>
            {badgeCount > 0 ? (
              <span
                title={badgeIsApproval ? `${badgeCount} 条待审批` : `${badgeCount} 条未读通知`}
                aria-hidden="true"
                className={cn(
                  "pointer-events-none absolute -top-1 -right-1 flex min-w-5 items-center justify-center rounded-full px-1 font-semibold text-[10px] text-white shadow-sm",
                  badgeIsApproval ? "bg-destructive" : "bg-amber-500",
                )}
              >
                {badgeCount > 99 ? "99+" : badgeCount}
              </span>
            ) : null}
          </button>
        </PopoverAnchor>
        <PopoverContent
          side="left"
          align="end"
          sideOffset={16}
          collisionPadding={16}
          aria-label={`${style.name}助手对话`}
          className="h-[min(32rem,calc(100dvh-2rem))] w-[min(24rem,calc(100vw-7rem))] gap-0 overflow-hidden p-0"
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            inputRef.current?.focus();
          }}
        >
          <div className="flex shrink-0 items-center gap-3 border-b p-3">
            <div className="h-12 w-12 shrink-0">
              <PersonaImage styleID={style.id} variant="bust" decorative />
            </div>
            <div className="min-w-0 flex-1">
              <h2 className="truncate font-medium">{style.name}</h2>
              <p className="mt-0.5 text-muted-foreground text-xs">态势问答 · 通知提醒 · 审批裁决</p>
            </div>
            {tab === "chat" ? (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="shrink-0"
                aria-label="清空聊天记录"
                title="清空聊天记录"
                disabled={!messages.length || chatBusy}
                onClick={() => setMessages([])}
              >
                <Trash2Icon />
              </Button>
            ) : null}
            {tab === "events" && inbox.notifications.length ? (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="shrink-0"
                aria-label="清空通知提醒"
                title="清空通知提醒"
                onClick={inbox.clearNotifications}
              >
                <Trash2Icon />
              </Button>
            ) : null}
            <Button asChild variant="ghost" size="icon-sm" className="shrink-0">
              <Link href="/system/assistant/" aria-label="打开助手设置" onClick={() => setOpen(false)}>
                <Settings2Icon />
              </Link>
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="shrink-0"
              aria-label="关闭助手对话"
              onClick={() => setOpen(false)}
            >
              <XIcon />
            </Button>
          </div>
          <div className="grid shrink-0 grid-cols-3 gap-1 border-b bg-muted/20 p-1.5" role="tablist">
            {tabItems.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.key}
                  type="button"
                  role="tab"
                  aria-selected={tab === item.key}
                  onClick={() => setTab(item.key)}
                  className={cn(
                    "flex items-center justify-center gap-1.5 rounded-md px-2 py-1.5 font-medium text-xs transition-colors",
                    tab === item.key
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Icon className="size-3.5" />
                  {item.label}
                  {item.count > 0 ? (
                    <span
                      className={cn(
                        "rounded-full px-1.5 font-mono text-[10px] text-white",
                        item.key === "approvals" ? "bg-destructive" : "bg-amber-500",
                      )}
                    >
                      {item.count > 99 ? "99+" : item.count}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>

          {tab === "chat" ? (
            <div ref={messageListRef} className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
              {!messages.length ? (
                <p className="text-muted-foreground text-sm">可以询问“现在有哪些暂停任务？”或“最近发现了什么？”。</p>
              ) : null}
              {messages.map((message) => (
                <div key={message.id} className={message.role === "user" ? "text-right" : "text-left"}>
                  <div
                    className={cn(
                      "inline-block max-w-[90%] whitespace-pre-wrap break-words rounded-lg px-3 py-2 text-sm",
                      message.role === "user" ? "bg-primary text-primary-foreground" : "bg-muted",
                    )}
                  >
                    {message.content}
                  </div>
                </div>
              ))}
              {chatBusy ? (
                <div className="flex items-center gap-2 text-muted-foreground text-sm">
                  <Loader2Icon className="size-4 animate-spin" /> 模型正在回答…
                </div>
              ) : null}
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-y-auto p-3">
              {tab === "events" ? (
                <AssistantNotificationList records={inbox.notifications} onRead={() => inbox.markNotificationsRead()} />
              ) : (
                <AssistantApprovalList
                  approvals={inbox.approvals}
                  now={inbox.now}
                  decidingId={inbox.decidingId}
                  onDecide={(id, decision) => void inbox.decide(id, decision)}
                  onDetail={inbox.setDetailApproval}
                  onOpenApprovals={() => {
                    setOpen(false);
                    router.push("/system/intercept/approvals");
                  }}
                />
              )}
            </div>
          )}

          {tab === "chat" ? (
            <div className="shrink-0 border-t p-3">
              {statusError ? <p className="mb-2 text-destructive text-xs">助手状态读取失败：{statusError}</p> : null}
              {enabled === false && !statusError ? (
                <p className="mb-2 text-muted-foreground text-xs">助手未启用，请先在助手设置中启用并保存配置。</p>
              ) : null}
              <div className="flex items-end gap-2">
                <Textarea
                  ref={inputRef}
                  value={chatInput}
                  onChange={(event) => setChatInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
                      event.preventDefault();
                      void sendChat();
                    }
                  }}
                  rows={1}
                  maxLength={4000}
                  aria-label="向助手提问"
                  placeholder={inputPlaceholder}
                  disabled={enabled === false || chatBusy}
                  className="max-h-28 min-h-10 flex-1 resize-none"
                />
                <Button
                  type="button"
                  className="shrink-0"
                  disabled={enabled !== true || chatBusy || !chatInput.trim()}
                  onClick={() => void sendChat()}
                >
                  <SendIcon className="size-4" /> 发送
                </Button>
              </div>
              <p className="mt-2 text-[10px] text-muted-foreground">Enter 发送，Shift + Enter 换行</p>
            </div>
          ) : (
            <div className="flex shrink-0 items-center justify-between gap-2 border-t px-3 py-2 text-[10px] text-muted-foreground">
              <span className="flex items-center gap-1">
                {inbox.config?.enabled === false || inbox.config?.quiet ? (
                  <ShieldAlertIcon className="size-3" />
                ) : (
                  <BellIcon className="size-3" />
                )}
                {footerHint}
              </span>
              <Link
                href="/system/assistant/"
                className="shrink-0 underline-offset-2 hover:underline"
                onClick={() => setOpen(false)}
              >
                通知设置
              </Link>
            </div>
          )}
        </PopoverContent>
      </Popover>
      {inbox.popup ? (
        <AssistantPopupCard
          popup={inbox.popup}
          now={inbox.now}
          decidingId={inbox.decidingId}
          decidingLabel="处理中…"
          onDecide={(id, decision) => void inbox.decide(id, decision)}
          onDetail={inbox.setDetailApproval}
          onDismiss={inbox.dismissPopup}
          onOpenApprovals={() => {
            setOpen(false);
            setTab("approvals");
            inbox.dismissPopup();
          }}
          position={position}
        />
      ) : null}
      <AssistantApprovalDetailDialog
        approval={inbox.detailApproval}
        decidingId={inbox.decidingId}
        onDecide={(id, decision) => void inbox.decide(id, decision)}
        onClose={() => inbox.setDetailApproval(null)}
      />
    </>
  );
}
