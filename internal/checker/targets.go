// Package checker implements the hybrid network route and exit IP verification engine
// for all domains and IP-CIDR blocks required by Claude.
package checker

// TargetKind distinguishes domain rules from direct IP-CIDR rules.
type TargetKind string

const (
	KindDomain TargetKind = "domain"
	KindIPCIDR TargetKind = "ip_cidr"
)

// ProbeStrategy indicates the primary probing method best suited for a target.
type ProbeStrategy string

const (
	StrategyCFTrace     ProbeStrategy = "cf_trace"      // HTTPS /cdn-cgi/trace returns exact client IP
	StrategyCFHTTPTrace ProbeStrategy = "cf_http_trace" // HTTP /cdn-cgi/trace (for raw IP or CDN CNAME)
	StrategyHTTPS       ProbeStrategy = "https"         // HTTPS HEAD/GET + CDN PoP header inspection
	StrategyTCP         ProbeStrategy = "tcp"           // Raw TCP:443 reachability + route/proxy check
	StrategyApexNoData  ProbeStrategy = "apex_nodata"   // Defensive/wildcard domain without public apex A record
)

// CategoryID groups targets into user-understandable functional modules.
type CategoryID string

const (
	CatClaudeCore CategoryID = "claude_core"
	CatClaudeEco  CategoryID = "claude_eco"
	CatAuth       CategoryID = "auth"
	CatSecurity   CategoryID = "security"
	CatCDN        CategoryID = "cdn"
	CatBilling    CategoryID = "billing_support"
	CatGoogle     CategoryID = "google"
	CatTelemetry  CategoryID = "telemetry"
	CatIPCIDR     CategoryID = "ip_cidr"
)

// CategoryMeta describes a display group in the UI and report.
type CategoryMeta struct {
	ID          CategoryID `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
}

// Target defines one domain or IP-CIDR block from the Claude network setup guide.
type Target struct {
	ID            string        `json:"id"`
	Value         string        `json:"value"`                   // Canonical domain or CIDR, e.g. "claude.ai" or "160.79.104.0/21"
	Kind          TargetKind    `json:"kind"`                    // "domain" or "ip_cidr"
	Category      CategoryID    `json:"category"`                // Functional category
	CategoryTitle string        `json:"categoryTitle"`           // Display title of category
	Purpose       string        `json:"purpose"`                 // Plain-Chinese explanation for ordinary users
	Rule          string        `json:"rule"`                    // Clash/Surge rule snippet
	ProbeHost     string        `json:"probeHost,omitempty"`     // Subdomain or host to probe when apex has dummy/empty A record
	ProbeIP       string        `json:"probeIp,omitempty"`       // Representative IP inside CIDR for KindIPCIDR
	TraceHostHdr  string        `json:"traceHostHdr,omitempty"`  // Optional HTTP Host header for raw-IP trace
	Strategy      ProbeStrategy `json:"strategy"`                // Preferred probing strategy
	Critical      bool          `json:"critical"`                // Core login/session/risk-control endpoint
}

// Categories returns the ordered list of target categories.
func Categories() []CategoryMeta {
	return []CategoryMeta{
		{ID: CatClaudeCore, Title: "Claude 核心服务", Description: "主站网页、API、控制台与用户内容托管域名"},
		{ID: CatClaudeEco, Title: "Claude 生态与 MCP", Description: "MCP 客户端连接器、官方短链与周边站点"},
		{ID: CatAuth, Title: "身份认证与核验", Description: "Auth0 登录鉴权与 Persona / Yoti 身份验证"},
		{ID: CatSecurity, Title: "风控与人机验证", Description: "hCaptcha、Cloudflare Turnstile、PerimeterX 与 Sift 风控"},
		{ID: CatCDN, Title: "CDN 与静态资源", Description: "Cloudflare、BunnyCDN 与 jsDelivr 前端脚本分发"},
		{ID: CatBilling, Title: "支付与在线客服", Description: "Stripe 订阅扣款风控与 Intercom 客服组件"},
		{ID: CatGoogle, Title: "Google 登录与组件", Description: "Google 快捷登录、字体静态资源与安全组件"},
		{ID: CatTelemetry, Title: "监控上报与统计", Description: "Datadog、Sentry、Statsig 等前端遥测（漏直连易暴露真实地区）"},
		{ID: CatIPCIDR, Title: "直连 IP 段规则", Description: "不经域名直接按 IP 发起的连接（需配置 no-resolve）"},
	}
}

var categoryTitles = func() map[CategoryID]string {
	m := make(map[CategoryID]string)
	for _, c := range Categories() {
		m[c.ID] = c.Title
	}
	return m
}()

// DefaultTargets returns all 59 domains and 4 IP-CIDR blocks (63 items total)
// from https://madouai.store/blog/claude-network-setup.
func DefaultTargets() []Target {
	raw := []Target{
		// 1. Claude Core & Content (12)
		{Value: "anthropic.com", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Anthropic 官网与 API 主域名", Strategy: StrategyCFTrace, Critical: true},
		{Value: "claude.com", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 产品主域名", Strategy: StrategyCFTrace, Critical: true},
		{Value: "claude.ai", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 网页对话主入口", Strategy: StrategyCFTrace, Critical: true},
		{Value: "claude.app", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 桌面与客户端入口", Strategy: StrategyCFTrace, Critical: true},
		{Value: "clau.de", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 官方短链接", Strategy: StrategyCFTrace},
		{Value: "claude.new", Kind: KindDomain, Category: CatClaudeCore, Purpose: "新建对话快捷入口", Strategy: StrategyCFTrace},
		{Value: "claudeusercontent.com", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Artifacts 与用户生成内容沙盒", Strategy: StrategyCFTrace, Critical: true},
		{Value: "claude.site", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 分享站点托管", Strategy: StrategyCFTrace},
		{Value: "claudemcpcontent.com", Kind: KindDomain, Category: CatClaudeCore, Purpose: "MCP 内容资源子域专用根域名", Strategy: StrategyApexNoData},
		{Value: "claude.dev", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 开发者入口", Strategy: StrategyCFTrace},
		{Value: "claudeacademy.com", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Claude 官方教程学院", Strategy: StrategyCFTrace},
		{Value: "anthropic-com.ghost.io", Kind: KindDomain, Category: CatClaudeCore, Purpose: "Anthropic 博客内容托管", Strategy: StrategyHTTPS},

		// 2. CDN & Static Assets (4)
		{Value: "servd-anthropic-website.b-cdn.net", Kind: KindDomain, Category: CatCDN, Purpose: "Anthropic 官网媒体图片 CDN", Strategy: StrategyHTTPS},
		{Value: "anthropic.com.cdn.cloudflare.net", Kind: KindDomain, Category: CatCDN, Purpose: "Anthropic Cloudflare CNAME 边缘接入", Strategy: StrategyCFHTTPTrace},
		{Value: "cloudflare.com", Kind: KindDomain, Category: CatCDN, Purpose: "Cloudflare 核心网络服务", Strategy: StrategyCFTrace, Critical: true},
		{Value: "jsdelivr.net", ProbeHost: "cdn.jsdelivr.net", Kind: KindDomain, Category: CatCDN, Purpose: "前端公共脚本 CDN (检测 cdn.jsdelivr.net)", Strategy: StrategyHTTPS},

		// 3. Auth & Identity (3)
		{Value: "anthropic.auth0.com", Kind: KindDomain, Category: CatAuth, Purpose: "账号登录认证中心 (Auth0)", Strategy: StrategyCFTrace, Critical: true},
		{Value: "withpersona.com", Kind: KindDomain, Category: CatAuth, Purpose: "Persona 身份核验服务", Strategy: StrategyCFTrace, Critical: true},
		{Value: "yoti.com", Kind: KindDomain, Category: CatAuth, Purpose: "Yoti 年龄与身份核验服务", Strategy: StrategyCFTrace},

		// 4. Security & Anti-Bot (4)
		{Value: "hcaptcha.com", Kind: KindDomain, Category: CatSecurity, Purpose: "hCaptcha 人机验证", Strategy: StrategyCFTrace, Critical: true},
		{Value: "challenges.cloudflare.com", Kind: KindDomain, Category: CatSecurity, Purpose: "Cloudflare Turnstile 安全盾验证", Strategy: StrategyCFTrace, Critical: true},
		{Value: "px-cloud.net", Kind: KindDomain, Category: CatSecurity, Purpose: "PerimeterX 行为风控检测", Strategy: StrategyHTTPS, Critical: true},
		{Value: "siftscience.com", Kind: KindDomain, Category: CatSecurity, Purpose: "Sift 账号欺诈与多地区登录风控", Strategy: StrategyCFTrace, Critical: true},

		// 5. Billing & Customer Support (7)
		{Value: "r.stripe.com", Kind: KindDomain, Category: CatBilling, Purpose: "Stripe 支付设备指纹与风控上报", Strategy: StrategyHTTPS, Critical: true},
		{Value: "stripe.network", Kind: KindDomain, Category: CatBilling, Purpose: "Stripe 支付安全网络检测", Strategy: StrategyHTTPS, Critical: true},
		{Value: "stripecdn.com", Kind: KindDomain, Category: CatBilling, Purpose: "Stripe 结账静态资源", Strategy: StrategyHTTPS},
		{Value: "intercom.io", Kind: KindDomain, Category: CatBilling, Purpose: "Intercom 在线客服与申诉主站", Strategy: StrategyHTTPS},
		{Value: "intercom-messenger.com", Kind: KindDomain, Category: CatBilling, Purpose: "Intercom 消息通道专用域名", Strategy: StrategyApexNoData},
		{Value: "intercomcdn.com", Kind: KindDomain, Category: CatBilling, Purpose: "Intercom 客服脚本资源", Strategy: StrategyHTTPS},
		{Value: "intercomassets.com", Kind: KindDomain, Category: CatBilling, Purpose: "Intercom 附件静态专用域名", Strategy: StrategyApexNoData},

		// 6. Google Login & Services (9)
		{Value: "googleapis.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 登录与基础 API 接口", Strategy: StrategyHTTPS, Critical: true},
		{Value: "fcmtoken.googleapis.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 消息推送令牌服务", Strategy: StrategyHTTPS},
		{Value: "googleusercontent.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 账号头像与内容资源", Strategy: StrategyHTTPS},
		{Value: "gstatic.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 字体与前端核心脚本", Strategy: StrategyHTTPS},
		{Value: "gvt1.com", ProbeHost: "edgedl.me.gvt1.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 组件分发节点 (检测 edgedl.me.gvt1.com)", Strategy: StrategyHTTPS},
		{Value: "withgoogle.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 平台关联服务", Strategy: StrategyHTTPS},
		{Value: "googletagmanager.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 标签统计脚本", Strategy: StrategyHTTPS},
		{Value: "googleadservices.com", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 转化归因服务", Strategy: StrategyHTTPS},
		{Value: "doubleclick.net", Kind: KindDomain, Category: CatGoogle, Purpose: "Google 跨站环境统计", Strategy: StrategyHTTPS},

		// 7. Telemetry, Analytics & Error Reporting (13)
		{Value: "us5.datadoghq.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 性能监控上报 (US5)", Strategy: StrategyHTTPS, Critical: true},
		{Value: "browser-intake-datadoghq.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集入口", Strategy: StrategyHTTPS, Critical: true},
		{Value: "browser-intake-us3-datadoghq.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集 (US3)", Strategy: StrategyHTTPS},
		{Value: "browser-intake-us5-datadoghq.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集 (US5)", Strategy: StrategyHTTPS, Critical: true},
		{Value: "browser-intake-ap1-datadoghq.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集 (AP1)", Strategy: StrategyHTTPS},
		{Value: "browser-intake-ap2-datadoghq.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集 (AP2)", Strategy: StrategyHTTPS},
		{Value: "browser-intake-datadoghq.eu", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集 (EU)", Strategy: StrategyHTTPS},
		{Value: "browser-intake-ddog-gov.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Datadog 浏览器日志收集 (Gov)", Strategy: StrategyHTTPS},
		{Value: "sentry.io", Kind: KindDomain, Category: CatTelemetry, Purpose: "Sentry 前端错误追踪上报", Strategy: StrategyHTTPS, Critical: true},
		{Value: "us.sentry.io", Kind: KindDomain, Category: CatTelemetry, Purpose: "Sentry 美国区错误上报入口", Strategy: StrategyHTTPS, Critical: true},
		{Value: "usefathom.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Fathom 访问统计", Strategy: StrategyHTTPS},
		{Value: "cloudflareinsights.com", Kind: KindDomain, Category: CatTelemetry, Purpose: "Cloudflare Web 性能统计", Strategy: StrategyCFTrace, Critical: true},
		{Value: "statsigapi.net", Kind: KindDomain, Category: CatTelemetry, Purpose: "Statsig 特性开关与实验分流上报", Strategy: StrategyHTTPS, Critical: true},

		// 8. Claude Ecosystem & Defensive Domains (7)
		{Value: "claudemcpclient.com", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Claude MCP 客户端专用域名", Strategy: StrategyApexNoData},
		{Value: "ant.dev", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Anthropic 内部/开发者预留域名", Strategy: StrategyApexNoData},
		{Value: "anthropic.team", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Anthropic 团队预留域名", Strategy: StrategyApexNoData},
		{Value: "antspace.dev", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Anthropic 云端沙盒空间", Strategy: StrategyCFTrace},
		{Value: "chatbotclaude.com", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Claude 品牌保护跳转域名", Strategy: StrategyApexNoData},
		{Value: "claudepages.dev", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Claude Pages 页面托管", Strategy: StrategyCFTrace},
		{Value: "claudestudio.com", Kind: KindDomain, Category: CatClaudeEco, Purpose: "Claude Studio 工作台域名", Strategy: StrategyCFTrace},

		// 9. Direct IP-CIDR Rules (4)
		{
			Value: "34.8.0.0/16", ProbeIP: "34.8.1.1", Kind: KindIPCIDR, Category: CatIPCIDR,
			Purpose: "Google Cloud 全球负载均衡 IP 段（直连 IP 流量）", Strategy: StrategyHTTPS, Critical: true,
		},
		{
			Value: "160.79.104.0/21", ProbeIP: "160.79.104.10", TraceHostHdr: "claude.ai", Kind: KindIPCIDR, Category: CatIPCIDR,
			Purpose: "Anthropic 自有 ASN 专属 IP 段 (AS399358)", Strategy: StrategyCFHTTPTrace, Critical: true,
		},
		{
			Value: "153.61.208.0/20", ProbeIP: "153.61.208.1", Kind: KindIPCIDR, Category: CatIPCIDR,
			Purpose: "Google Cloud 预留直连通信网段 (AS396982)", Strategy: StrategyTCP,
		},
		{
			Value: "153.61.224.0/22", ProbeIP: "153.61.224.1", Kind: KindIPCIDR, Category: CatIPCIDR,
			Purpose: "Google Cloud Anycast 边缘通信网段 (AS396982)", Strategy: StrategyTCP, Critical: true,
		},
	}

	for i := range raw {
		raw[i].ID = raw[i].Value
		raw[i].CategoryTitle = categoryTitles[raw[i].Category]
		if raw[i].Kind == KindIPCIDR {
			raw[i].Rule = "IP-CIDR," + raw[i].Value + ",PROXY,no-resolve"
		} else {
			raw[i].Rule = "DOMAIN-SUFFIX," + raw[i].Value + ",PROXY"
		}
	}
	return raw
}
