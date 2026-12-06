import { Channel, isCallError } from "mygo-runtime";
import * as Flags3x2 from "country-flag-icons/string/3x2";
import {
  CheckerService,
  type AppConfig,
  type CategoryMeta,
  type EnvSnapshot,
  type IPGeo,
  type IPv6Report,
  type ScanEvent,
  type ScanReport,
  type Target,
  type TargetResult,
} from "./mygo";

const GUIDE_URL = "https://madouai.store/blog/claude-network-setup";
const SPLIT_GUIDE_URL = "https://madouai.store/blog/claude-split-routing";

type StatusFilter = "all" | "abnormal" | "exact" | "cidr";

interface UIState {
  os: string;
  arch: string;
  version: string;
  config: AppConfig;
  categories: CategoryMeta[];
  targets: Target[];

  scanning: boolean;
  scanMessage: string;
  completed: number;
  total: number;

  env: EnvSnapshot | null;
  primaryExit: IPGeo | null;
  directExit: IPGeo | null;
  ipv6: IPv6Report | null;
  resultsByIndex: Map<number, TargetResult>;
  report: ScanReport | null;

  statusFilter: StatusFilter;
  categoryFilter: string;
  searchQuery: string;

  clashModalOpen: boolean;
  clashDraftEnabled: boolean;
  clashDraftUrl: string;
  clashDraftSecret: string;
  clashTestMsg: string;
  clashTestOk: boolean | null;

  toastText: string;
}

const state: UIState = {
  os: "darwin",
  arch: "arm64",
  version: "0.1.0",
  config: {
    clashEnabled: false,
    clashUrl: "http://127.0.0.1:9090",
    clashSecret: "",
    maskDirectIp: true,
    concurrency: 16,
  },
  categories: [],
  targets: [],

  scanning: false,
  scanMessage: "",
  completed: 0,
  total: 63,

  env: null,
  primaryExit: null,
  directExit: null,
  ipv6: null,
  resultsByIndex: new Map(),
  report: null,

  statusFilter: "all",
  categoryFilter: "all",
  searchQuery: "",

  clashModalOpen: false,
  clashDraftEnabled: false,
  clashDraftUrl: "http://127.0.0.1:9090",
  clashDraftSecret: "",
  clashTestMsg: "",
  clashTestOk: null,

  toastText: "",
};

let activeAbort: AbortController | null = null;
let toastTimer: number | null = null;

const appRoot = document.querySelector<HTMLDivElement>("#app")!;

function esc(s: string | undefined | null): string {
  if (!s) return "";
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function maskIPClient(ip: string | undefined, shouldMask: boolean): string {
  if (!ip) return "";
  if (!shouldMask) return ip;
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (ip.includes(":")) {
    const parts = ip.split(":");
    if (parts.length >= 3) return `${parts[0]}:${parts[1]}:*:*:${parts[parts.length - 1]}`;
  }
  return ip;
}

function redactDirectInText(text: string, directIP?: string, directV6?: string): string {
  if (!state.config.maskDirectIp) return text;
  let out = text;
  if (directIP) {
    out = out.replaceAll(directIP, maskIPClient(directIP, true));
  }
  if (directV6) {
    out = out.replaceAll(directV6, maskIPClient(directV6, true));
  }
  return out;
}

const flagRegistry = Flags3x2 as Record<string, string>;

function flagIconHTML(countryCode: string | undefined | null): string {
  if (!countryCode) return "";
  const code = countryCode.trim().toUpperCase();
  const svg = flagRegistry[code];
  if (!svg) return "";
  return `<span class="flag-icon" title="${esc(code)}" aria-hidden="true">${svg}</span>`;
}

function showToast(msg: string) {
  state.toastText = msg;
  renderToastOnly();
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    state.toastText = "";
    renderToastOnly();
  }, 2400);
}

function brandLogoSVG(): string {
  // Vector banner faithful to claude-network-checker.svg, adapting "Claude" fill to var(--fg) for dark/light clarity
  return `<svg class="brand-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 980 284" role="img" aria-label="Claude Network Checker">
    <defs>
      <linearGradient id="cnc-orange" x2="0.3" y2="1">
        <stop stop-color="#ff9258"/>
        <stop offset="1" stop-color="#d65c36"/>
      </linearGradient>
      <linearGradient id="cnc-blue" x2="1" y2="1">
        <stop stop-color="#8970ff"/>
        <stop offset="1" stop-color="#303bc1"/>
      </linearGradient>
    </defs>
    <g transform="translate(14 6)">
      <g stroke="url(#cnc-orange)" stroke-width="25" stroke-linecap="round">
        <path d="M133 137 99 39 M133 137 153 34 M133 137 209 60 M133 137 225 130 M133 137 190 208 M133 137 110 239 M133 137 57 198 M133 137 32 145 M133 137 51 79"/>
      </g>
      <path d="M208 100 C304 107 272 177 184 219 C95 261 0 254 10 214 C15 193 42 171 68 158" fill="none" stroke="url(#cnc-blue)" stroke-width="12" stroke-linecap="round"/>
      <path d="M193 151 235 166 233 202 Q230 234 193 251 Q156 234 153 202 L151 166Z" fill="url(#cnc-blue)" stroke="#ffffff" stroke-width="3.5"/>
      <path d="m174 197 14 14 25 -29" fill="none" stroke="#ffffff" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
    <g font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI', Arial, sans-serif" font-weight="750">
      <text x="308" y="138" font-size="110" fill="currentColor" letter-spacing="-4.5">Claude</text>
      <text x="311" y="218" font-size="64" fill="url(#cnc-blue)" letter-spacing="-1.8">Network Checker</text>
    </g>
  </svg>`;
}

function computeCounts() {
  let abnormal = 0;
  let exact = 0;
  let cidr = 0;
  for (const t of state.targets) {
    if (t.kind === "ip_cidr") cidr++;
  }
  for (const r of state.resultsByIndex.values()) {
    if (r.verdict !== "pass") abnormal++;
    if (r.exitSource === "exact_trace" || (r.exitSource === "clash_mapped" && r.exitIp)) exact++;
  }
  return { abnormal, exact, cidr };
}

function getFilteredIndices(): number[] {
  const q = state.searchQuery.trim().toLowerCase();
  const indices: number[] = [];

  for (let i = 0; i < state.targets.length; i++) {
    const t = state.targets[i];
    if (!t) continue;
    const r = state.resultsByIndex.get(i);

    if (state.statusFilter === "abnormal") {
      if (!r || r.verdict === "pass") continue;
    } else if (state.statusFilter === "exact") {
      if (!r || !(r.exitSource === "exact_trace" || (r.exitSource === "clash_mapped" && r.exitIp))) continue;
    } else if (state.statusFilter === "cidr") {
      if (t.kind !== "ip_cidr") continue;
    }

    if (state.categoryFilter !== "all" && t.category !== state.categoryFilter) {
      continue;
    }

    if (q) {
      const hay = [
        t.value,
        t.purpose,
        t.categoryTitle,
        t.probeIp ?? "",
        r?.exitIp ?? "",
        r?.exitLabel ?? "",
        r?.clashRoute?.leafNode ?? "",
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) continue;
    }

    indices.push(i);
  }

  // Sort abnormal items to the top when viewing "all" after scan finishes so users never miss a leak!
  if (state.report && state.statusFilter === "all" && state.categoryFilter === "all" && !q) {
    const weight = (v?: string) => {
      if (v === "leak") return 0;
      if (v === "mismatch") return 1;
      if (v === "error") return 2;
      return 3;
    };
    indices.sort((a, b) => {
      const wa = weight(state.resultsByIndex.get(a)?.verdict);
      const wb = weight(state.resultsByIndex.get(b)?.verdict);
      return wa !== wb ? wa - wb : a - b;
    });
  }

  return indices;
}

function renderVerdictSection(): string {
  if (state.scanning) {
    const ratio = state.total > 0 ? Math.max(0.04, state.completed / state.total) : 0.05;
    return `<section class="progress-card">
      <div class="progress-head">
        <span class="progress-msg"><span class="pulse-dot"></span>${esc(state.scanMessage || "正在并发检测网络路由…")}</span>
        <span class="progress-count">${state.completed} / ${state.total}</span>
      </div>
      <div class="progress-track">
        <div class="progress-fill" style="transform: scaleX(${ratio.toFixed(3)})"></div>
      </div>
    </section>`;
  }

  if (!state.report) {
    return `<section class="verdict-banner">
      <div class="verdict-top">
        <div class="verdict-title-wrap">
          <span class="pill pill-brand">准备就绪</span>
          <h2 class="verdict-headline">一键检测本机访问 Claude 全套 59 个域名与 4 个 IP 段的真实出口一致性</h2>
        </div>
        <div class="verdict-actions">
          <button class="btn btn-primary" data-action="start-scan">开始全面检测</button>
          <button class="btn" data-action="copy-all-rules">复制全部 63 条规则</button>
        </div>
      </div>
      <ul class="advice-list">
        <li>零配置开箱即检：自动识别系统代理、TUN 虚拟网卡、宽带直连 IP 与 IPv6 泄露风险。</li>
        <li>如需对不回显 IP 的第三方域名（如 Stripe、Google、Datadog）也精确查看所走节点，可点击右上角「关联 Clash 端口」。</li>
      </ul>
    </section>`;
  }

  const rep = state.report;
  const sum = rep.summary;
  const gradeClass =
    sum.overallGrade === "safe" ? "is-safe" : sum.overallGrade === "warning" ? "is-warning" : "is-danger";
  const gradeLabel =
    sum.overallGrade === "safe" ? "环境安全" : sum.overallGrade === "warning" ? "需要调整" : "高危风险";

  const directIP = rep.directExit?.ip;
  const directV6 = rep.ipv6.directIPv6;

  const adviceHTML =
    sum.adviceItems.length > 0
      ? `<ul class="advice-list">${sum.adviceItems
          .map((item) => `<li>${esc(redactDirectInText(item, directIP, directV6))}</li>`)
          .join("")}</ul>`
      : "";

  let ipv6CmdBox = "";
  if (!rep.ipv6.safe) {
    if (state.os === "darwin") {
      ipv6CmdBox = `<div class="ipv6-help-box">
        <span>macOS 快速关闭 IPv6：系统设置 → 网络 → TCP/IP → 配置 IPv6 选「仅本地链路」，或终端执行 <code>sudo networksetup -setv6off Wi-Fi</code></span>
        <button class="btn btn-sm" data-action="copy-ipv6-cmd">复制终端命令</button>
      </div>`;
    } else if (state.os === "windows") {
      ipv6CmdBox = `<div class="ipv6-help-box">
        <span>Windows 快速关闭 IPv6：按 <code>Win + R</code> 输入 <code>ncpa.cpl</code> 回车 → 右键当前网卡「属性」→ 取消勾选「Internet 协议版本 6 (TCP/IPv6)」</span>
        <button class="btn btn-sm" data-action="copy-ncpa">复制 ncpa.cpl</button>
      </div>`;
    }
  }

  const abnormalRuleBtn =
    sum.leakCount + sum.mismatchCount > 0
      ? `<button class="btn btn-sm" data-action="copy-abnormal-rules">复制异常项修复规则 (${sum.leakCount + sum.mismatchCount})</button>`
      : `<button class="btn btn-sm" data-action="copy-all-rules">复制全部 63 条规则</button>`;

  return `<section class="verdict-banner ${gradeClass}">
    <div class="verdict-top">
      <div class="verdict-title-wrap">
        <span class="verdict-badge">${gradeLabel}</span>
        <h2 class="verdict-headline selectable">${esc(redactDirectInText(sum.headline, directIP, directV6))}</h2>
      </div>
      <div class="verdict-actions">
        <button class="btn btn-sm" data-action="copy-report">复制检测报告</button>
        <button class="btn btn-sm" data-action="save-report">导出报告文件</button>
        ${abnormalRuleBtn}
      </div>
    </div>
    ${adviceHTML}
    ${ipv6CmdBox}
  </section>`;
}

function renderMetricsGrid(): string {
  const primary = state.primaryExit;
  const direct = state.directExit;
  const ipv6 = state.ipv6;
  const env = state.env;
  const rep = state.report;

  // Card 1: Primary Claude Exit IP
  let pVal = "待检测";
  let pBadge = `<span class="pill pill-neutral">未运行</span>`;
  let pSubHTML = esc("点击右上角「开始全面检测」获取");
  if (primary) {
    const isSameAsDirect = direct && primary.ip === direct.ip;
    pVal = isSameAsDirect ? maskIPClient(primary.ip, state.config.maskDirectIp) : primary.ip;
    if (primary.unsupported || isSameAsDirect) {
      pBadge = `<span class="pill pill-leak">受限地区</span>`;
    } else {
      pBadge = `<span class="pill pill-pass">受支持地区</span>`;
    }
    const loc = [primary.countryName, primary.city || primary.region].filter(Boolean).join(" · ");
    const subText = [loc, primary.org].filter(Boolean).join(" · ") || "已获取出口";
    pSubHTML = `${flagIconHTML(primary.countryCode)}${esc(subText)}`;
  } else if (rep) {
    pVal = "连接失败";
    pBadge = `<span class="pill pill-error">不可达</span>`;
    pSubHTML = esc("无法访问 claude.ai，请检查代理连通性");
  }

  // Card 2: Domestic Direct IP
  let dVal = "待检测";
  let dBadge = `<span class="pill pill-neutral">本机基线</span>`;
  let dSubHTML = esc("用于对比识别是否有请求漏回宽带直连");
  if (direct) {
    dVal = maskIPClient(direct.ip, state.config.maskDirectIp);
    const leaked = rep && rep.summary.leakCount > 0;
    dBadge = leaked
      ? `<span class="pill pill-leak">发现泄露</span>`
      : `<span class="pill pill-pass">已隔离保护</span>`;
    const subText = leaked
      ? "部分域名暴露了真实宽带或受限出口"
      : `${direct.countryName || "本地宽带"} · 未泄露给 Claude`;
    dSubHTML = `${flagIconHTML(direct.countryCode || "CN")}${esc(subText)}`;
  } else if (rep) {
    dVal = "全局代理接管";
    dBadge = `<span class="pill pill-pass">无直连暴露</span>`;
    dSubHTML = esc("国内测速点亦走代理（Global 模式或海外网络）");
  }

  // Card 3: Split-Routing Consistency
  let cVal = `0 / ${state.targets.length}`;
  let cBadge = `<span class="pill pill-neutral">59 域名 + 4 IP段</span>`;
  let cSubHTML = esc("要求全部指向同一固定节点");
  if (rep) {
    cVal = `${rep.summary.passCount} / ${rep.summary.total} 通过`;
    const bad = rep.summary.leakCount + rep.summary.mismatchCount + rep.summary.errorCount;
    if (bad === 0) {
      cBadge = `<span class="pill pill-pass">出口一致</span>`;
    } else if (rep.summary.leakCount > 0) {
      cBadge = `<span class="pill pill-leak">${rep.summary.leakCount} 项泄露</span>`;
    } else {
      cBadge = `<span class="pill pill-mismatch">${bad} 项需关注</span>`;
    }
    const uniqueCount = rep.summary.uniqueExitIps?.length ?? 0;
    const uniqueFlags = (rep.summary.uniqueExitIps ?? [])
      .slice(0, 4)
      .map((g) => flagIconHTML(g.countryCode))
      .join("");
    const subText =
      uniqueCount <= 1
        ? `共观测到 ${uniqueCount || 1} 个海外出口 IP`
        : `观测到 ${uniqueCount} 个不同出口 IP，请排查分流`;
    cSubHTML = `${uniqueFlags}${esc(subText)}`;
  } else if (state.scanning && state.resultsByIndex.size > 0) {
    cVal = `已检 ${state.resultsByIndex.size} / ${state.total}`;
    cBadge = `<span class="pill pill-brand">检测中</span>`;
  }

  // Card 4: IPv6 & Local Tunnel Mode
  let vVal = "待检测";
  let vBadge = `<span class="pill pill-neutral">防绕过检查</span>`;
  let vSubHTML = esc("检查宽带 IPv6 与 TUN 虚拟网卡");
  if (ipv6) {
    if (ipv6.status === "disabled") {
      vVal = "无 IPv6 出口";
      vBadge = `<span class="pill pill-pass">已安全关闭</span>`;
    } else if (ipv6.status === "proxied") {
      vVal = "代理同区 IPv6";
      vBadge = `<span class="pill pill-pass">安全</span>`;
    } else {
      vVal = "IPv6 在线";
      vBadge = `<span class="pill pill-leak">存在泄露风险</span>`;
    }
    const tunTag = env?.tun.active ? "TUN 虚拟网卡已开" : env?.proxy.enabled ? "仅系统代理 (无 TUN)" : "未检测到代理";
    const clashTag = rep?.clashConnected ? ` · Clash 已关联` : "";
    const v6Flag = ipv6.directIPv6
      ? flagIconHTML("CN")
      : ipv6.overseasLoc
        ? flagIconHTML(ipv6.overseasLoc)
        : "";
    vSubHTML = `${v6Flag}${esc(`${tunTag}${clashTag}`)}`;
  }

  return `<section class="metrics-grid">
    <div class="metric-card">
      <div class="metric-head"><span>Claude 主出口 IP</span>${pBadge}</div>
      <div class="metric-value selectable">${esc(pVal)}</div>
      <div class="metric-sub selectable">${pSubHTML}</div>
    </div>
    <div class="metric-card">
      <div class="metric-head"><span>本机宽带直连 IP</span>${dBadge}</div>
      <div class="metric-value selectable">${esc(dVal)}</div>
      <div class="metric-sub">${dSubHTML}</div>
    </div>
    <div class="metric-card">
      <div class="metric-head"><span>63 项分流一致性</span>${cBadge}</div>
      <div class="metric-value sans">${esc(cVal)}</div>
      <div class="metric-sub">${cSubHTML}</div>
    </div>
    <div class="metric-card">
      <div class="metric-head"><span>IPv6 与本地接管模式</span>${vBadge}</div>
      <div class="metric-value sans">${esc(vVal)}</div>
      <div class="metric-sub">${vSubHTML}</div>
    </div>
  </section>`;
}

function renderRow(index: number): string {
  const t = state.targets[index];
  if (!t) return "";
  const r = state.resultsByIndex.get(index);
  const directIP = state.directExit?.ip;

  let pillHTML = `<span class="pill pill-neutral">待检测</span>`;
  let rowMod = "";
  if (r) {
    switch (r.verdict) {
      case "pass":
        pillHTML = `<span class="pill pill-pass">通过</span>`;
        break;
      case "mismatch":
        pillHTML = `<span class="pill pill-mismatch">出口不一致</span>`;
        rowMod = "row-warn";
        break;
      case "leak":
        pillHTML = `<span class="pill pill-leak">泄露/高危</span>`;
        rowMod = "row-danger";
        break;
      case "error":
        pillHTML = `<span class="pill pill-error">连接异常</span>`;
        rowMod = "row-warn";
        break;
    }
  } else if (state.scanning) {
    pillHTML = `<span class="pill pill-neutral">排队中…</span>`;
  }

  const criticalTag = t.critical ? `<span class="tag-mini tag-critical">核心风控</span>` : "";
  const kindTag =
    t.kind === "ip_cidr"
      ? `<span class="tag-mini">IP 段 (${esc(t.probeIp)})</span>`
      : `<span class="tag-mini">${esc(t.categoryTitle)}</span>`;

  let routeHTML = `<div class="route-detail">等待发起连接检测…</div>`;
  let latencyHTML = `<span class="latency">—</span>`;

  if (r) {
    let sourceTag = "";
    if (r.exitSource === "exact_trace") {
      sourceTag = `<span class="tag-mini">真实回显</span>`;
    } else if (r.exitSource === "clash_mapped") {
      sourceTag = `<span class="tag-mini">Clash 映射</span>`;
    } else if (r.exitSource === "edge_pop") {
      sourceTag = `<span class="tag-mini">CDN 边缘</span>`;
    }
    const clashNodeTag =
      r.clashRoute?.leafNode ? `<span class="pill pill-brand">${esc(r.clashRoute.leafNode)}</span>` : "";

    const rowCountryCode = r.exitGeo?.countryCode || r.edgePop?.countryCode || "";
    const rowFlagHTML = flagIconHTML(rowCountryCode);
    const dispExit = redactDirectInText(r.exitLabel || "—", directIP, state.ipv6?.directIPv6);
    const dispDetail = redactDirectInText(r.detail || "", directIP, state.ipv6?.directIPv6);

    routeHTML = `
      <div class="route-main">
        ${rowFlagHTML}<span class="route-ip selectable">${esc(dispExit)}</span>
        ${sourceTag}
        ${clashNodeTag}
      </div>
      <div class="route-detail selectable">${esc(dispDetail)}</div>
    `;
    latencyHTML = `<span class="latency">${r.latencyMs} ms</span>`;
  }

  return `<div class="target-row ${rowMod}">
    <div>${pillHTML}</div>
    <div>
      <div class="target-name-line">
        <span class="target-domain selectable">${esc(t.value)}</span>
        ${criticalTag}
        ${kindTag}
      </div>
      <div class="target-purpose">${esc(t.purpose)}</div>
    </div>
    <div class="col-route">${routeHTML}</div>
    <div class="col-meta">
      ${latencyHTML}
      <button class="copy-rule-btn" data-copy-rule="${esc(t.rule)}" title="复制该条分流规则">复制规则</button>
    </div>
  </div>`;
}

function renderClashModal(): string {
  if (!state.clashModalOpen) return "";
  const testFeedback =
    state.clashTestMsg !== ""
      ? `<div class="form-helper" style="color: ${state.clashTestOk ? "var(--safe-fg)" : "var(--danger-fg)"}; font-weight: 500;">${esc(state.clashTestMsg)}</div>`
      : "";

  return `<div class="modal-backdrop" data-action="close-modal-backdrop">
    <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="clash-modal-title">
      <h3 id="clash-modal-title" class="modal-title">关联 Clash / FlClash 控制端口（可选）</h3>
      <p class="modal-desc">
        Stripe、Google、Datadog 等第三方域名自身不会向客户端回显访客 IP。开启本地代理软件的 External Controller 关联后，工具可读取每条请求命中的精确规则与出口节点，并映射出全部 63 项的真实出口 IP。
      </p>
      <label class="privacy-chip" style="width: fit-content;">
        <input type="checkbox" id="clash-enable-chk" ${state.clashDraftEnabled ? "checked" : ""} />
        <span>启用 Clash / Mihomo 控制端口精确映射</span>
      </label>
      <div class="form-field">
        <label for="clash-url-input">控制端口地址 (External Controller)</label>
        <input id="clash-url-input" class="modal-input" type="text" value="${esc(state.clashDraftUrl)}" placeholder="http://127.0.0.1:9090" autocomplete="off" />
        <span class="form-helper">常见默认端口：Clash Verge 为 9097，FlClash / Mihomo / CFW 为 9090</span>
      </div>
      <div class="form-field">
        <label for="clash-secret-input">访问密钥 (Secret，未设置可留空)</label>
        <input id="clash-secret-input" class="modal-input" type="password" value="${esc(state.clashDraftSecret)}" placeholder="留空或填写配置中的 secret" autocomplete="off" />
      </div>
      ${testFeedback}
      <div class="modal-footer">
        <button class="btn" data-action="test-clash">测试连接</button>
        <div class="modal-footer-right">
          <button class="btn" data-action="close-modal">取消</button>
          <button class="btn btn-primary" data-action="save-clash">保存设置</button>
        </div>
      </div>
    </div>
  </div>`;
}

function renderToastOnly() {
  const wrap = document.querySelector<HTMLDivElement>("#toast-root");
  if (!wrap) return;
  wrap.innerHTML = state.toastText ? `<div class="toast">${esc(state.toastText)}</div>` : "";
}

function renderListBodyOnly() {
  const listEl = document.querySelector<HTMLDivElement>("#target-list-body");
  if (!listEl) return;
  const indices = getFilteredIndices();
  if (indices.length === 0) {
    listEl.innerHTML = `<div class="empty-state">当前筛选条件下没有匹配的域名或 IP 段</div>`;
    return;
  }
  listEl.innerHTML = indices.map((i) => renderRow(i)).join("");
}

function renderApp() {
  // Preserve search focus if active
  const activeId = document.activeElement?.id;
  const selectionStart = (document.activeElement as HTMLInputElement | null)?.selectionStart ?? null;

  const counts = computeCounts();
  const indices = getFilteredIndices();

  const clashBtnClass = state.config.clashEnabled ? "btn btn-active-pill" : "btn";
  const clashBtnLabel = state.config.clashEnabled ? "Clash 精确模式：已开" : "关联 Clash 端口 (可选)";

  const primaryCTA = state.scanning
    ? `<button class="btn btn-danger-outline" data-action="cancel-scan">停止检测</button>`
    : `<button class="btn btn-primary" data-action="start-scan">${state.report ? "重新检测" : "开始全面检测"}</button>`;

  appRoot.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand-lockup">
          ${brandLogoSVG()}
          <div class="brand-meta">
            <span class="brand-tag">Claude 分流出口一致性 &amp; IPv6 防泄露检测</span>
            <span class="brand-env">${esc(state.os)}/${esc(state.arch)} · v${esc(state.version)} · 覆盖全部 59 域名 + 4 IP 段</span>
          </div>
        </div>
        <div class="topbar-actions">
          <label class="privacy-chip" title="截图或复制报告时隐藏本机宽带真实 IP 中间段，保护家庭网络隐私">
            <input type="checkbox" data-action="toggle-mask" ${state.config.maskDirectIp ? "checked" : ""} />
            <span>隐藏宽带真实 IP</span>
          </label>
          <button class="${clashBtnClass}" data-action="open-clash-modal">${clashBtnLabel}</button>
          <button class="btn" data-action="open-guide">配置教程</button>
          <button class="btn" data-action="open-split-guide">分流规则写法</button>
          ${primaryCTA}
        </div>
      </header>

      ${renderVerdictSection()}
      ${renderMetricsGrid()}

      <section class="panel">
        <div class="filter-bar">
          <div class="segmented" role="tablist">
            <button class="seg-btn ${state.statusFilter === "all" ? "active" : ""}" data-filter="all">全部 (${state.targets.length})</button>
            <button class="seg-btn ${state.statusFilter === "abnormal" ? "active" : ""}" data-filter="abnormal">异常需处理 (${counts.abnormal})</button>
            <button class="seg-btn ${state.statusFilter === "exact" ? "active" : ""}" data-filter="exact">精确回显 IP (${counts.exact})</button>
            <button class="seg-btn ${state.statusFilter === "cidr" ? "active" : ""}" data-filter="cidr">直连 IP 段 (${counts.cidr})</button>
          </div>
          <div class="filter-controls">
            <select id="cat-select" class="select-ctrl" aria-label="按功能分类筛选">
              <option value="all" ${state.categoryFilter === "all" ? "selected" : ""}>全部分类 (${state.categories.length} 类)</option>
              ${state.categories
                .map(
                  (c) =>
                    `<option value="${esc(c.id)}" ${state.categoryFilter === c.id ? "selected" : ""}>${esc(c.title)}</option>`,
                )
                .join("")}
            </select>
            <input
              id="search-input"
              class="search-ctrl"
              type="search"
              placeholder="搜索域名、IP、节点或用途…"
              value="${esc(state.searchQuery)}"
              autocomplete="off"
            />
          </div>
        </div>
        <div id="target-list-body" class="target-list">
          ${
            indices.length === 0
              ? `<div class="empty-state">当前筛选条件下没有匹配的域名或 IP 段</div>`
              : indices.map((i) => renderRow(i)).join("")
          }
        </div>
      </section>
    </div>

    ${renderClashModal()}
    <div id="toast-root" class="toast-wrap">
      ${state.toastText ? `<div class="toast">${esc(state.toastText)}</div>` : ""}
    </div>
  `;

  if (activeId) {
    const el = document.getElementById(activeId) as HTMLInputElement | null;
    if (el) {
      el.focus();
      if (selectionStart !== null && "setSelectionRange" in el) {
        try {
          el.setSelectionRange(selectionStart, selectionStart);
        } catch {
          // ignore on non-text inputs
        }
      }
    }
  }
}

async function startScan() {
  if (state.scanning) return;

  activeAbort?.abort();
  const ac = new AbortController();
  activeAbort = ac;

  state.scanning = true;
  state.scanMessage = "正在初始化网络环境检查…";
  state.completed = 0;
  state.total = state.targets.length || 63;
  state.resultsByIndex.clear();
  state.report = null;
  renderApp();

  const stream = new Channel<ScanEvent>((ev) => {
    if (ev.kind === "phase") {
      state.scanMessage = ev.message || state.scanMessage;
      state.total = ev.total || state.total;
      if (ev.env) state.env = ev.env;
      renderApp();
    } else if (ev.kind === "baseline") {
      state.scanMessage = ev.message || state.scanMessage;
      if (ev.env) state.env = ev.env;
      state.primaryExit = ev.primary ?? null;
      state.directExit = ev.direct ?? null;
      state.ipv6 = ev.ipv6 ?? null;
      renderApp();
    } else if (ev.kind === "item" && ev.item) {
      state.completed = ev.completed;
      state.total = ev.total;
      state.scanMessage = `正在并发检测域名与 IP 段 (${ev.completed}/${ev.total})：${ev.item.target.value}`;
      state.resultsByIndex.set(ev.item.index, ev.item);
      renderApp();
    } else if (ev.kind === "done" && ev.report) {
      applyFinalReport(ev.report);
    }
  });

  try {
    const rep = await CheckerService.runScan.with({ signal: ac.signal })(
      {
        clashEnabled: state.config.clashEnabled,
        clashUrl: state.config.clashUrl,
        clashSecret: state.config.clashSecret,
        concurrency: state.config.concurrency || 16,
        timeoutMs: 5000,
      },
      stream,
    );
    if (rep) {
      applyFinalReport(rep);
      if (rep.clashError) {
        showToast(`Clash 端口未连上，已自动降级为纯网络探测`);
      }
    }
  } catch (err) {
    if (ac.signal.aborted) {
      showToast("已停止检测");
    } else if (isCallError(err)) {
      showToast(err.message);
    } else {
      showToast("检测过程发生异常");
    }
  } finally {
    state.scanning = false;
    activeAbort = null;
    renderApp();
  }
}

function applyFinalReport(rep: ScanReport) {
  state.report = rep;
  state.env = rep.env;
  state.primaryExit = rep.primaryExit ?? null;
  state.directExit = rep.directExit ?? null;
  state.ipv6 = rep.ipv6;
  state.resultsByIndex.clear();
  for (const item of rep.results) {
    state.resultsByIndex.set(item.index, item);
  }
}

// Event delegation
appRoot.addEventListener("click", async (e) => {
  const target = e.target as HTMLElement;

  // Copy single rule button
  const copyRuleBtn = target.closest<HTMLButtonElement>("[data-copy-rule]");
  if (copyRuleBtn) {
    const rule = copyRuleBtn.dataset.copyRule;
    if (rule) {
      await CheckerService.copyText(rule);
      showToast(`已复制规则：${rule}`);
    }
    return;
  }

  // Segmented filter tabs
  const filterBtn = target.closest<HTMLButtonElement>("[data-filter]");
  if (filterBtn) {
    state.statusFilter = (filterBtn.dataset.filter as StatusFilter) || "all";
    renderApp();
    return;
  }

  // Backdrop click closes modal
  if (target.dataset.action === "close-modal-backdrop") {
    state.clashModalOpen = false;
    renderApp();
    return;
  }

  const actionEl = target.closest<HTMLElement>("[data-action]");
  if (!actionEl) return;
  const action = actionEl.dataset.action;

  switch (action) {
    case "start-scan":
      void startScan();
      break;

    case "cancel-scan":
      activeAbort?.abort();
      break;

    case "open-guide":
      await CheckerService.openExternal(GUIDE_URL);
      break;

    case "open-split-guide":
      await CheckerService.openExternal(SPLIT_GUIDE_URL);
      break;

    case "copy-report":
      try {
        await CheckerService.copyReport(state.config.maskDirectIp);
        showToast(state.config.maskDirectIp ? "已复制检测报告（宽带真实 IP 已打码）" : "已复制完整检测报告");
      } catch (err) {
        if (isCallError(err)) showToast(err.message);
      }
      break;

    case "save-report":
      try {
        const saved = await CheckerService.saveReportFile(state.config.maskDirectIp);
        if (saved) showToast("检测报告已导出保存");
      } catch (err) {
        if (isCallError(err)) showToast(err.message);
      }
      break;

    case "copy-all-rules": {
      const n = await CheckerService.copyClashRules(false, "Claude");
      showToast(`已复制全部 ${n} 条 Clash 分流规则`);
      break;
    }

    case "copy-abnormal-rules": {
      const n = await CheckerService.copyClashRules(true, "Claude");
      showToast(`已复制 ${n} 条异常项修复规则`);
      break;
    }

    case "copy-ipv6-cmd":
      await CheckerService.copyText("sudo networksetup -setv6off Wi-Fi");
      showToast("已复制 macOS 关闭 IPv6 命令");
      break;

    case "copy-ncpa":
      await CheckerService.copyText("ncpa.cpl");
      showToast("已复制 ncpa.cpl（按 Win+R 粘贴回车）");
      break;

    case "open-clash-modal":
      state.clashDraftEnabled = state.config.clashEnabled;
      state.clashDraftUrl = state.config.clashUrl || "http://127.0.0.1:9090";
      state.clashDraftSecret = state.config.clashSecret || "";
      state.clashTestMsg = "";
      state.clashTestOk = null;
      state.clashModalOpen = true;
      renderApp();
      break;

    case "close-modal":
      state.clashModalOpen = false;
      renderApp();
      break;

    case "test-clash": {
      syncModalDraftFromInputs();
      state.clashTestMsg = "正在连接控制端口…";
      state.clashTestOk = true;
      renderApp();
      try {
        const ver = await CheckerService.testClash(state.clashDraftUrl, state.clashDraftSecret);
        state.clashTestOk = true;
        state.clashTestMsg = `连接成功！内核版本：${ver.version || "Clash Compatible"}`;
      } catch (err) {
        state.clashTestOk = false;
        state.clashTestMsg = isCallError(err) ? err.message : "连接失败，请检查端口与密钥";
      }
      renderApp();
      break;
    }

    case "save-clash": {
      syncModalDraftFromInputs();
      const updated = await CheckerService.saveConfig({
        ...state.config,
        clashEnabled: state.clashDraftEnabled,
        clashUrl: state.clashDraftUrl,
        clashSecret: state.clashDraftSecret,
      });
      state.config = updated;
      state.clashModalOpen = false;
      renderApp();
      showToast(updated.clashEnabled ? "已开启 Clash 控制端口精确关联" : "已保存设置");
      break;
    }
  }
});

appRoot.addEventListener("change", async (e) => {
  const target = e.target as HTMLElement;
  if (target.id === "cat-select") {
    state.categoryFilter = (target as HTMLSelectElement).value;
    renderApp();
    return;
  }
  if (target.dataset.action === "toggle-mask") {
    const checked = (target as HTMLInputElement).checked;
    state.config = await CheckerService.saveConfig({
      ...state.config,
      maskDirectIp: checked,
    });
    renderApp();
    return;
  }
  if (target.id === "clash-enable-chk") {
    state.clashDraftEnabled = (target as HTMLInputElement).checked;
  }
});

appRoot.addEventListener("input", (e) => {
  const target = e.target as HTMLElement;
  if (target.id === "search-input") {
    state.searchQuery = (target as HTMLInputElement).value;
    renderListBodyOnly();
  }
});

window.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && state.clashModalOpen) {
    state.clashModalOpen = false;
    renderApp();
  }
});

function syncModalDraftFromInputs() {
  const chk = document.querySelector<HTMLInputElement>("#clash-enable-chk");
  const urlIn = document.querySelector<HTMLInputElement>("#clash-url-input");
  const secIn = document.querySelector<HTMLInputElement>("#clash-secret-input");
  if (chk) state.clashDraftEnabled = chk.checked;
  if (urlIn) state.clashDraftUrl = urlIn.value.trim() || "http://127.0.0.1:9090";
  if (secIn) state.clashDraftSecret = secIn.value.trim();
}

async function init() {
  try {
    const boot = await CheckerService.bootstrap();
    state.os = boot.os;
    state.arch = boot.arch;
    state.version = boot.version;
    state.config = boot.config;
    state.categories = boot.categories;
    state.targets = boot.targets;
    state.total = boot.targets.length;
  } catch {
    // Fallback when previewed in plain browser outside MyGo runtime
  }
  renderApp();
}

void init();
