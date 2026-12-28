package assetintel

var KindOrder = []string{"web", "app", "api", "mail", "vpn", "ip", "cidr", "asn", "icp", "cloud", "registrant", "email", "person", "social"}

type KindInfo struct {
	Label string `json:"label"`
	Auto  bool   `json:"auto"`
	Hint  string `json:"hint"`
}

var Kinds = map[string]KindInfo{
	"web": {
		Label: "网站 / 域名", Auto: true,
		Hint: "DNS 解析 + 首页探测，自动核实并记录标题、指纹、状态码",
	},
	"app": {
		Label: "移动应用", Auto: true,
		Hint: "在应用宝按名称检索，核对包名与开发者主体；官网下载页链接也一并收",
	},
	"miniprogram": {
		Label: "微信小程序", Auto: true,
		Hint: "官网出现小程序入口、二维码或 wxaurl 短链时登记，其余待人工核实",
	},
	"mp": {
		Label: "微信公众号", Auto: true,
		Hint: "官网页脚 / 关于我们里的公众号名称与二维码，其余待人工核实",
	},
	"api": {
		Label: "接口 / 开放平台", Auto: true,
		Hint: "首页与文档入口里的开放平台、开发者中心、API 文档",
	},
	"mail": {
		Label: "邮件服务", Auto: true,
		Hint: "mail / webmail / owa 等子域，以及页面里出现的企业邮箱域名",
	},
	"vpn": {
		Label: "远程接入 / OA", Auto: true,
		Hint: "vpn / oa / sso 等子域，对应远程办公入口",
	},
	"ip": {
		Label: "公网 IP", Auto: true,
		Hint: "域名解析到的公网地址，按 /24 归并展示",
	},
	"cidr": {
		Label: "C 段 / 网段", Auto: true,
		Hint: "按 IP 的 /24 归并出的网段，可据此反查同段关联资产",
	},
	"asn": {
		Label: "ASN / 归属", Auto: true,
		Hint: "公网 IP 的自治系统号与运营机构，用于识别云服务商与网络归属",
	},
	"registrant": {
		Label: "注册主体", Auto: true,
		Hint: "RDAP 反查到的域名注册组织与注册邮箱，用于关联同一主体的其他资产",
	},
	"email": {
		Label: "邮箱地址", Auto: true,
		Hint: "官网与公开来源出现的主体域名邮箱地址",
	},
	"person": {
		Label: "人员", Auto: true,
		Hint: "官网联系页 / 公开来源出现的关联人员姓名，仅供核实",
	},
	"social": {
		Label: "社交 / 新媒体账号", Auto: true,
		Hint: "官网关联的微博、公众号、LinkedIn 等公开账号",
	},
	"icp": {
		Label: "备案号", Auto: true,
		Hint: "从站点页脚提取 ICP 备案号，可反查主体、核验域名归属",
	},
	"cloud": {
		Label: "对象存储 / 云服务", Auto: true,
		Hint: "页面里出现的 OSS / COS / S3 / OBS 桶与 CDN 域名",
	},
}

var LegacyKindLabels = map[string]string{
	"component": "组件 / 中间件",
	"social":    "社交账号 / 视频号",
	"other":     "其他线索",
}

func KindLabel(key string) string {
	if info, ok := Kinds[key]; ok && info.Label != "" {
		return info.Label
	}
	if label, ok := LegacyKindLabels[key]; ok {
		return label
	}
	return key
}

func KindItems() []map[string]any {
	out := make([]map[string]any, 0, len(KindOrder))
	for _, k := range KindOrder {
		info := Kinds[k]
		out = append(out, map[string]any{
			"key": k, "label": info.Label, "auto": info.Auto, "hint": info.Hint,
		})
	}
	return out
}
