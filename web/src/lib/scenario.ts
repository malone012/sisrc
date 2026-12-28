// 测试场景：后端 internal/scenario 的前端镜像。
// 场景决定 worker / planner 的工具集与运行时策略（不改写提示词）。
import type { TaskScenario } from "@/lib/types";

export interface TaskScenarioOption {
  mode: TaskScenario;
  label: string;
  desc: string;
  goalPlaceholder: string;
}

export const TASK_SCENARIOS: TaskScenarioOption[] = [
  {
    mode: "src",
    label: "漏洞挖掘",
    desc: "Web 业务功能面：接口化、鉴权矩阵、业务逻辑、利用链",
    goalPlaceholder: "要达成什么，例如：入口挖全挖透，逐类验证越权、注入、上传与敏感信息",
  },
  {
    mode: "pentest",
    label: "外网渗透",
    desc: "主机 / 端口 / 服务：存活识别、服务指纹、弱口令、已知漏洞、影响验证",
    goalPlaceholder: "例如：对授权主机与端口做暴露面评估，优先未授权、默认口令与已知组件漏洞",
  },
  {
    mode: "intranet",
    label: "内网渗透",
    desc: "内网网段资产：可达性、端口与服务、未授权访问、默认配置、敏感服务面",
    goalPlaceholder: "例如：评估 10.20.0.0/24 内网暴露面，重点找未授权访问与默认口令，不做横向",
  },
  {
    mode: "audit",
    label: "源码审计",
    desc: "源码 / 代码包：入口点梳理、source→sink 污点追踪、鉴权与硬编码、可复现验证",
    goalPlaceholder: "例如：审计项目源码，找注入、越权、任意文件读写与硬编码密钥，结论落到文件行号",
  },
  {
    mode: "highrisk",
    label: "高危专项",
    desc: "只盯能直接拿权限的高危类型：RCE、注入、反序列化、上传、未授权、认证绕过",
    goalPlaceholder: "例如：只找能直接拿权限或拿数据的高危，命中即做到可复现 PoC",
  },
  {
    mode: "mobile",
    label: "移动端",
    desc: "App / 小程序 / 设备：解包、抓包、接口还原、服务端鉴权",
    goalPlaceholder: "例如：对 App 做解包与抓包，还原接口并测服务端鉴权与越权",
  },
  {
    mode: "ai",
    label: "自主规划",
    desc: "自主规划 / RAG / Agent：先判型，再打检索组件、文档写路径、工具参数",
    goalPlaceholder: "例如：先判定入口类型，再打检索组件、文档写路径与工具参数",
  },
];

const SCENARIO_MAP = new Map(TASK_SCENARIOS.map((item) => [item.mode, item]));

export function scenarioLabel(mode?: string): string {
  if (!mode) return "漏洞挖掘";
  return SCENARIO_MAP.get(mode as TaskScenario)?.label ?? "漏洞挖掘";
}

export function scenarioDesc(mode?: string): string {
  if (!mode) return TASK_SCENARIOS[0].desc;
  return SCENARIO_MAP.get(mode as TaskScenario)?.desc ?? TASK_SCENARIOS[0].desc;
}
