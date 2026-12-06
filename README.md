<p align="center">
  <img src="./claude-network-checker.svg" width="560" alt="Claude Network Checker" />
</p>

<p align="center">
  <strong>检查本机访问 Claude 全套关联域名与直连 IP 段走的是什么出口 IP · 支持 macOS 与 Windows</strong>
</p>

---

使用 Claude 时，浏览器和客户端不仅会连接 `claude.ai`，还会同时访问 Google 登录、hCaptcha / Turnstile 人机验证、Stripe 支付风控、Intercom 客服以及 Datadog / Sentry 遥测上报服务，外加 4 段不带域名的直连 IP。一旦其中部分请求漏到了本机宽带直连、其它国家节点或宽带 IPv6，账号就容易因「同一次会话出现在多个地区」触发风控停用。

**Claude Network Checker** 基于 [MyGo](https://github.com/egoist/mygo)（纯 Go 跨平台桌面框架，`CGO_ENABLED=0`）构建，完整覆盖《[使用 Claude 时的网络配置：分流的域名与关闭 IPv6](https://madouai.store/blog/claude-network-setup)》中的 **59 个域名与 4 个 IP-CIDR 网段（共 63 项）**。

## 核心特性

- **零配置开箱即检**：双击即可运行，自动识别 macOS (`scutil`) 与 Windows（注册表系统代理）设置、TUN 虚拟网卡（Fake-IP `198.18.0.0/15`）及默认路由接口。
- **混合出口检测引擎**：
  1. **真实出口 IP 直读**：对支持 `/cdn-cgi/trace` 的 22 项核心目标（含 `claude.ai`、`anthropic.com`、`siftscience.com`、`hcaptcha.com` 及 `160.79.104.0/21` 专属网段）直接获取远端看到的真实公网 IP 与归属地；
  2. **系统路由与 CDN 边缘推断**：对 Stripe、Google、Datadog 等不回显访客 IP 的服务，结合代理接管状态与 CloudFront / Fastly / BunnyCDN / Cloudflare 边缘接入点（PoP）识别是否发生大陆直连或香港分流偏移；
  3. **Clash / FlClash / Mihomo 控制端口联动（可选）**：填写本地 External Controller（如 `127.0.0.1:9090`）后，实时采集活跃连接并评估规则链，将全部 63 项精确映射到具体出口节点与公网 IP。
- **IPv6 防泄露与受限地区预警**：同时检测海外与国内双栈 IPv6 出口，识别中国大陆、中国香港等 Claude 不支持地区并给出对应系统的关闭指引。
- **隐私打码与一键报告导出**：默认隐藏本机宽带真实 IP 中间段（如 `124.128.*.*`），支持一键复制诊断报告、导出 Markdown 报告文件或复制缺失的 Clash 分流规则。

## 本地开发与构建

环境要求：[Go](https://go.dev/dl/) 1.27.3+ 与 [Bun](https://bun.sh)。

```bash
# 安装前端与 CLI 依赖
bun install

# 启动桌面热重载开发模式
bun run dev

# 运行 Go 单元测试与竞态检查
go test -race ./...

# 打包当前系统桌面安装包
bun run build

# 在任意平台交叉编译 macOS Universal (.app/.dmg) 与 Windows x64 (.exe)
bun run build -- -platform darwin/universal,windows/amd64 -skip-installer
```

构建产物位于 `build/<os>-<arch>/` 目录下。

## 参考资料

- [使用 Claude 时的网络配置：分流的域名与关闭 IPv6](https://madouai.store/blog/claude-network-setup)
- [怎么配置 Claude 分流：Clash、FlClash、Shadowrocket、Quantumult X](https://madouai.store/blog/claude-split-routing)

## License

MIT © [MadouAI](https://madouai.store)
