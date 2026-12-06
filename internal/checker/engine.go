package checker

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"claude-network-checker/internal/clash"
	"claude-network-checker/internal/sysnet"
)

// Verdict classifies the routing health of a checked target.
type Verdict string

const (
	VerdictPass     Verdict = "pass"     // Routed through the expected consistent proxy exit
	VerdictMismatch Verdict = "mismatch" // Routed through a different proxy exit IP / node / HK edge
	VerdictLeak     Verdict = "leak"     // Direct leak, CN edge, or unsupported Claude region
	VerdictError    Verdict = "error"    // Connection failed / unreachable
)

// ExitSource describes how the target's exit IP or route was determined.
type ExitSource string

const (
	SourceExactTrace   ExitSource = "exact_trace"  // Directly echoed by target's /cdn-cgi/trace
	SourceClashMapped  ExitSource = "clash_mapped" // Mapped via Clash/FlClash rule/connection -> measured node IP
	SourceEdgeInferred ExitSource = "edge_pop"     // Verified via proxy tunnel + CDN Edge PoP header
	SourceTunnelOnly   ExitSource = "tunnel_only"  // Verified via System Proxy / Fake-IP / TUN interception
)

// ScanConfig configures one network check run.
type ScanConfig struct {
	ClashEnabled bool   `json:"clashEnabled"`
	ClashURL     string `json:"clashUrl"`
	ClashSecret  string `json:"clashSecret"`
	Concurrency  int    `json:"concurrency"`
	TimeoutMs    int    `json:"timeoutMs"`
}

// IPv6Report summarizes IPv6 leak detection results.
type IPv6Report struct {
	Status       string `json:"status"` // "disabled" | "proxied" | "leaking"
	Safe         bool   `json:"safe"`
	OverseasIPv6 string `json:"overseasIPv6,omitempty"`
	OverseasLoc  string `json:"overseasLoc,omitempty"`
	DirectIPv6   string `json:"directIPv6,omitempty"`
	Summary      string `json:"summary"`
}

// TargetResult holds the full diagnostic outcome for a single domain or IP-CIDR target.
type TargetResult struct {
	Index        int               `json:"index"`
	Target       Target            `json:"target"`
	Verdict      Verdict           `json:"verdict"`
	ExitIP       string            `json:"exitIp,omitempty"`
	ExitGeo      *IPGeo            `json:"exitGeo,omitempty"`
	ExitSource   ExitSource        `json:"exitSource"`
	ExitLabel    string            `json:"exitLabel"`             // User-facing concise IP / tunnel label
	ResolvedIPs  []string          `json:"resolvedIps,omitempty"` // Local DNS answers
	UsedFakeIP   bool              `json:"usedFakeIp"`            // True if DNS returned 198.18.0.0/15
	UsedSysProxy bool              `json:"usedSysProxy"`          // True if routed via OS HTTP/SOCKS proxy
	EdgePoP      EdgePoP           `json:"edgePop,omitempty"`     // CDN edge PoP if present
	ClashRoute   *clash.RouteMatch `json:"clashRoute,omitempty"`  // Populated when Clash controller is linked
	HTTPStatus   int               `json:"httpStatus,omitempty"`
	LatencyMs    int64             `json:"latencyMs"`
	Detail       string            `json:"detail"` // Plain-Chinese explanation of the result
	ErrorText    string            `json:"errorText,omitempty"`
}

// SummaryCounts aggregates target results and overall risk level.
type SummaryCounts struct {
	Total            int      `json:"total"`
	PassCount        int      `json:"passCount"`
	MismatchCount    int      `json:"mismatchCount"`
	LeakCount        int      `json:"leakCount"`
	ErrorCount       int      `json:"errorCount"`
	ExactIPCount     int      `json:"exactIpCount"`
	UniqueExitIPs    []IPGeo  `json:"uniqueExitIps"`
	UniqueClashNodes []string `json:"uniqueClashNodes,omitempty"`
	OverallGrade     string   `json:"overallGrade"` // "safe" | "warning" | "danger"
	Headline         string   `json:"headline"`     // Top-level plain-Chinese conclusion
	AdviceItems      []string `json:"adviceItems"`  // Concrete remediation steps for ordinary users
}

// ScanReport is the complete result of a network check session.
type ScanReport struct {
	StartedAt      time.Time          `json:"startedAt"`
	FinishedAt     time.Time          `json:"finishedAt"`
	DurationMs     int64              `json:"durationMs"`
	Env            sysnet.EnvSnapshot `json:"env"`
	ClashConnected bool               `json:"clashConnected"`
	ClashVersion   string             `json:"clashVersion,omitempty"`
	ClashError     string             `json:"clashError,omitempty"`
	PrimaryExit    *IPGeo             `json:"primaryExit,omitempty"`
	DirectExit     *IPGeo             `json:"directExit,omitempty"`
	IPv6           IPv6Report         `json:"ipv6"`
	Results        []TargetResult     `json:"results"`
	Summary        SummaryCounts      `json:"summary"`
}

// EventKind identifies incremental streaming updates during a scan.
type EventKind string

const (
	EventPhase    EventKind = "phase"
	EventBaseline EventKind = "baseline"
	EventItem     EventKind = "item"
	EventDone     EventKind = "done"
)

// ScanEvent streams live progress from Go to the frontend via mygo.Channel.
type ScanEvent struct {
	Kind      EventKind           `json:"kind"`
	Message   string              `json:"message,omitempty"`
	Completed int                 `json:"completed"`
	Total     int                 `json:"total"`
	Env       *sysnet.EnvSnapshot `json:"env,omitempty"`
	Primary   *IPGeo              `json:"primary,omitempty"`
	Direct    *IPGeo              `json:"direct,omitempty"`
	IPv6      *IPv6Report         `json:"ipv6,omitempty"`
	Item      *TargetResult       `json:"item,omitempty"`
	Report    *ScanReport         `json:"report,omitempty"`
}

// Engine executes concurrent hybrid network inspections.
type Engine struct{}

// NewEngine creates a new network checker Engine.
func NewEngine() *Engine {
	return &Engine{}
}

// RunScan executes the full environment, baseline, IPv6, and 63-target check.
func (e *Engine) RunScan(ctx context.Context, cfg ScanConfig, emit func(ScanEvent) error) (*ScanReport, error) {
	started := time.Now()
	targets := DefaultTargets()
	total := len(targets)

	concurrency := cfg.Concurrency
	if concurrency <= 0 || concurrency > 32 {
		concurrency = 16
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout < 2*time.Second || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}

	var emitMu sync.Mutex
	send := func(ev ScanEvent) error {
		if emit == nil {
			return nil
		}
		emitMu.Lock()
		defer emitMu.Unlock()
		return emit(ev)
	}

	// Step 1: Inspect OS network, System Proxy, TUN, and local IPv6 interfaces.
	_ = send(ScanEvent{Kind: EventPhase, Message: "正在读取系统代理、虚拟网卡 (TUN) 与网卡 IPv6 状态…", Total: total})
	env := sysnet.Inspect(ctx)

	// Optional Clash / FlClash External Controller setup.
	var (
		clashSnap      *clash.ControllerSnapshot
		clashSampler   *clash.Sampler
		stopSampler    func()
		clashConnected bool
		clashVersion   string
		clashErrText   string
	)
	if cfg.ClashEnabled && strings.TrimSpace(cfg.ClashURL) != "" {
		cc := clash.NewClient(cfg.ClashURL, cfg.ClashSecret)
		snap, err := cc.Snapshot(ctx)
		if err != nil {
			clashErrText = err.Error()
		} else {
			clashSnap = snap
			clashConnected = true
			clashVersion = snap.Version.Version
			clashSampler, stopSampler = cc.StartSampler(ctx, 35*time.Millisecond)
		}
	}
	if stopSampler != nil {
		defer stopSampler()
	}

	// Step 2: Baseline Egress IPv4 (Claude Primary + Domestic Direct) & IPv6 Leak Check in parallel.
	_ = send(ScanEvent{
		Kind:    EventPhase,
		Message: "正在检测 Claude 主出口 IP、本机宽带直连 IP 与 IPv6 防泄露状态…",
		Total:   total,
		Env:     &env,
	})

	geoResolver := NewGeoResolver(env.Proxy)
	httpCli := sysnet.NewHTTPClient(env.Proxy, timeout, "", true)

	var (
		primaryExit *IPGeo
		directExit  *IPGeo
		ipv6Rep     IPv6Report
		baseWG      sync.WaitGroup
	)

	baseWG.Add(3)
	go func() {
		defer baseWG.Done()
		primaryExit = probePrimaryClaudeExit(ctx, httpCli, geoResolver)
	}()
	go func() {
		defer baseWG.Done()
		directExit = ProbeDomesticDirectIP(ctx)
	}()
	go func() {
		defer baseWG.Done()
		ipv6Rep = probeIPv6Status(ctx, env)
	}()
	baseWG.Wait()

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("检测已取消: %w", err)
	}

	finalizeIPv6Verdict(&ipv6Rep, env, primaryExit, directExit)

	_ = send(ScanEvent{
		Kind:    EventBaseline,
		Message: "基础出口检测完成，开始并发验证全部 63 项域名与 IP 段…",
		Total:   total,
		Env:     &env,
		Primary: primaryExit,
		Direct:  directExit,
		IPv6:    &ipv6Rep,
	})

	// Step 3: Concurrent worker pool over all 63 targets.
	results := make([]TargetResult, total)
	type indexedJob struct {
		idx int
		tgt Target
	}
	jobs := make(chan indexedJob, total)
	for i, t := range targets {
		jobs <- indexedJob{idx: i, tgt: t}
	}
	close(jobs)

	var (
		completed int32
		workerWG  sync.WaitGroup
	)

	for w := 0; w < concurrency; w++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					return
				}
				res := probeSingleTarget(ctx, job.idx, job.tgt, env, httpCli, geoResolver, primaryExit, directExit, timeout)
				results[job.idx] = res
				doneNow := int(atomic.AddInt32(&completed, 1))
				resCopy := res
				_ = send(ScanEvent{
					Kind:      EventItem,
					Completed: doneNow,
					Total:     total,
					Item:      &resCopy,
				})
			}
		}()
	}
	workerWG.Wait()

	if stopSampler != nil {
		stopSampler()
		stopSampler = nil
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("检测已取消: %w", err)
	}

	// Step 4: Reconcile Clash routes & Node -> Public Exit IP mapping, enrich Geo for all unique IPs, and evaluate final verdicts.
	reconcileAndEvaluate(ctx, results, env, clashSnap, clashSampler, geoResolver, primaryExit, directExit)

	// If primaryExit was nil (e.g. claude.ai timed out), fall back to the first exact exit IP seen on another Claude core domain.
	if primaryExit == nil {
		for i := range results {
			if results[i].ExitGeo != nil && results[i].Target.Category == CatClaudeCore {
				cp := *results[i].ExitGeo
				primaryExit = &cp
				break
			}
		}
		finalizeIPv6Verdict(&ipv6Rep, env, primaryExit, directExit)
	}

	summary := buildSummary(results, env, primaryExit, directExit, ipv6Rep, clashConnected)
	finished := time.Now()

	report := &ScanReport{
		StartedAt:      started,
		FinishedAt:     finished,
		DurationMs:     finished.Sub(started).Milliseconds(),
		Env:            env,
		ClashConnected: clashConnected,
		ClashVersion:   clashVersion,
		ClashError:     clashErrText,
		PrimaryExit:    primaryExit,
		DirectExit:     directExit,
		IPv6:           ipv6Rep,
		Results:        results,
		Summary:        summary,
	}

	_ = send(ScanEvent{
		Kind:      EventDone,
		Message:   "全部检测完成",
		Completed: total,
		Total:     total,
		Report:    report,
	})

	return report, nil
}

func probePrimaryClaudeExit(ctx context.Context, cli *http.Client, geo *GeoResolver) *IPGeo {
	for _, host := range []string{"claude.ai", "anthropic.com", "claude.com"} {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := cli.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		cancel()

		if ip, loc, _, ok := ParseCFTrace(string(body)); ok {
			geo.SeedHint(ip, loc)
			enriched := geo.Resolve(ctx, ip, loc)
			return &enriched
		}
	}
	return nil
}

func probeIPv6Status(ctx context.Context, env sysnet.EnvSnapshot) IPv6Report {
	var rep IPv6Report
	var wg sync.WaitGroup

	// 1. Overseas IPv6 via Cloudflare IPv6 literal (with System Proxy if enabled)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cli6 := sysnet.NewHTTPClient(env.Proxy, 2800*time.Millisecond, "tcp6", true)
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://[2606:4700:4700::1111]/cdn-cgi/trace", nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "curl/8.0")
		resp, err := cli6.Do(req)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if ip, loc, _, ok := ParseCFTrace(string(body)); ok {
			if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
				rep.OverseasIPv6 = addr.String()
				rep.OverseasLoc = loc
			}
		}
	}()

	// 2. Direct IPv6 check via 6.ipw.cn bypassing System Proxy (catches dual-stack broadband IPv6!)
	wg.Add(1)
	go func() {
		defer wg.Done()
		directCli6 := sysnet.NewHTTPClient(sysnet.SystemProxy{Enabled: false}, 2800*time.Millisecond, "tcp6", true)
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://6.ipw.cn", nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "curl/8.0")
		resp, err := directCli6.Do(req)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		_ = resp.Body.Close()
		s := strings.TrimSpace(string(body))
		if addr, err := netip.ParseAddr(s); err == nil && addr.Is6() {
			rep.DirectIPv6 = addr.String()
		}
	}()

	wg.Wait()
	return rep
}

func finalizeIPv6Verdict(rep *IPv6Report, env sysnet.EnvSnapshot, primary *IPGeo, _ *IPGeo) {
	if rep.OverseasIPv6 == "" && rep.DirectIPv6 == "" && !env.LocalIPv6.HasGlobalIPv6 {
		rep.Status = "disabled"
		rep.Safe = true
		rep.Summary = "未检测到 IPv6 公网出口（已安全关闭）"
		return
	}

	if rep.DirectIPv6 != "" {
		rep.Status = "leaking"
		rep.Safe = false
		rep.Summary = fmt.Sprintf("检测到本机宽带公网 IPv6 (%s)，可能绕过代理暴露真实地区，建议关闭系统 IPv6", rep.DirectIPv6)
		return
	}

	if rep.OverseasIPv6 != "" {
		loc := strings.ToUpper(rep.OverseasLoc)
		if IsUnsupportedClaudeRegion(loc) {
			rep.Status = "leaking"
			rep.Safe = false
			rep.Summary = fmt.Sprintf("检测到 IPv6 出口 (%s) 位于受限地区 (%s)，请关闭系统 IPv6", rep.OverseasIPv6, CountryDisplayName(loc))
			return
		}
		if primary != nil && primary.CountryCode != "" && loc != "" && loc != primary.CountryCode {
			rep.Status = "leaking"
			rep.Safe = false
			rep.Summary = fmt.Sprintf("IPv6 出口地区 (%s) 与 Claude 主出口 (%s) 不一致，请关闭系统 IPv6", CountryDisplayName(loc), primary.CountryName)
			return
		}
		rep.Status = "proxied"
		rep.Safe = true
		rep.Summary = fmt.Sprintf("节点支持 IPv6，且与主出口同属%s（未从宽带泄露）", CountryDisplayName(loc))
		return
	}

	// Interface has global IPv6 address assigned, even though test probes did not complete
	rep.Status = "leaking"
	rep.Safe = false
	rep.Summary = "本机网卡仍分配有公网 IPv6 地址，建议在网络设置中关闭 IPv6 以绝后患"
}

func probeSingleTarget(
	ctx context.Context,
	index int,
	tgt Target,
	env sysnet.EnvSnapshot,
	httpCli *http.Client,
	geo *GeoResolver,
	primary *IPGeo,
	direct *IPGeo,
	timeout time.Duration,
) TargetResult {
	start := time.Now()
	res := TargetResult{
		Index:  index,
		Target: tgt,
	}

	probeHost := tgt.ProbeHost
	if probeHost == "" && tgt.Kind == KindDomain {
		probeHost = tgt.Value
	}
	if tgt.Kind == KindIPCIDR {
		probeHost = tgt.ProbeIP
	}

	res.UsedSysProxy = env.Proxy.Enabled && !sysnet.ShouldBypassProxy(probeHost, env.Proxy.Exceptions)

	// 1. DNS lookup for domain targets (detects Fake-IP 198.18.0.0/15 and DNS availability).
	if tgt.Kind == KindDomain {
		dctx, dcancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		addrs, err := net.DefaultResolver.LookupIPAddr(dctx, probeHost)
		dcancel()
		if err == nil {
			seen := make(map[string]bool, len(addrs))
			for _, a := range addrs {
				if ip, ok := netip.AddrFromSlice(a.IP); ok {
					ip = ip.Unmap()
					s := ip.String()
					if !seen[s] {
						seen[s] = true
						res.ResolvedIPs = append(res.ResolvedIPs, s)
					}
					if sysnet.IsFakeIP(ip) {
						res.UsedFakeIP = true
					}
				}
			}
		}
	} else if tgt.ProbeIP != "" {
		res.ResolvedIPs = []string{tgt.ProbeIP}
	}

	interceptedLocally := res.UsedSysProxy || res.UsedFakeIP || env.TUN.Active || env.DefaultRouteIsTunnel

	// 2. Execute protocol probe according to target strategy.
	switch tgt.Strategy {
	case StrategyCFTrace:
		ip, loc, pop, status, err := tryCFTraceHTTPS(ctx, httpCli, probeHost, timeout)
		res.LatencyMs = time.Since(start).Milliseconds()
		res.HTTPStatus = status
		res.EdgePoP = pop
		if err == nil && ip != "" {
			res.ExitIP = ip
			res.ExitSource = SourceExactTrace
			geo.SeedHint(ip, loc)
			g := geo.Resolve(ctx, ip, loc)
			res.ExitGeo = &g
			assignPreliminaryVerdict(&res, env, primary, direct, interceptedLocally)
			return res
		}
		if status > 0 {
			assignHTTPFallbackVerdict(&res, env, primary, direct, interceptedLocally)
			return res
		}
		res.ErrorText = shortErr(err)
		res.Verdict = VerdictError
		res.ExitLabel = "连接失败"
		res.Detail = "无法建立 HTTPS 连接: " + res.ErrorText
		return res

	case StrategyCFHTTPTrace:
		ip, loc, pop, status, err := tryCFTraceHTTP(ctx, httpCli, probeHost, tgt.TraceHostHdr, timeout)
		res.LatencyMs = time.Since(start).Milliseconds()
		res.HTTPStatus = status
		res.EdgePoP = pop
		if err == nil && ip != "" {
			res.ExitIP = ip
			res.ExitSource = SourceExactTrace
			geo.SeedHint(ip, loc)
			g := geo.Resolve(ctx, ip, loc)
			res.ExitGeo = &g
			assignPreliminaryVerdict(&res, env, primary, direct, interceptedLocally)
			return res
		}
		if status > 0 {
			assignHTTPFallbackVerdict(&res, env, primary, direct, interceptedLocally)
			return res
		}
		res.ErrorText = shortErr(err)
		res.Verdict = VerdictError
		res.ExitLabel = "连接失败"
		res.Detail = "无法访问目标节点: " + res.ErrorText
		return res

	case StrategyHTTPS:
		pop, status, err := tryHTTPSProbe(ctx, httpCli, probeHost, timeout)
		res.LatencyMs = time.Since(start).Milliseconds()
		res.HTTPStatus = status
		res.EdgePoP = pop
		if err == nil && status > 0 {
			assignHTTPFallbackVerdict(&res, env, primary, direct, interceptedLocally)
			return res
		}
		res.ErrorText = shortErr(err)
		res.Verdict = VerdictError
		res.ExitLabel = "连接失败"
		res.Detail = "HTTPS 握手或请求失败: " + res.ErrorText
		return res

	case StrategyTCP:
		cctx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
		conn, usedProxy, err := sysnet.DialTarget(cctx, env.Proxy, net.JoinHostPort(probeHost, "443"), 3*time.Second)
		cancel()
		res.LatencyMs = time.Since(start).Milliseconds()
		if usedProxy {
			res.UsedSysProxy = true
			interceptedLocally = true
		}
		if conn != nil {
			_ = conn.Close()
			assignTunnelOnlyVerdict(&res, interceptedLocally, true, direct)
			return res
		}
		// Reserved IP range (e.g. 153.61.208.0/20) may not listen on :443 publicly,
		// so distinguish "entered local proxy/TUN cleanly" from "unproxied direct leak".
		res.ErrorText = shortErr(err)
		assignTunnelOnlyVerdict(&res, interceptedLocally, false, direct)
		return res

	case StrategyApexNoData:
		// Trigger a brief connection attempt so Clash /connections captures the rule match if running!
		cctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		conn, usedProxy, _ := sysnet.DialTarget(cctx, env.Proxy, net.JoinHostPort(probeHost, "443"), 1600*time.Millisecond)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		if usedProxy {
			res.UsedSysProxy = true
			interceptedLocally = true
		}
		res.LatencyMs = time.Since(start).Milliseconds()
		assignApexNoDataVerdict(&res, interceptedLocally, direct)
		return res
	}

	return res
}

func tryCFTraceHTTPS(ctx context.Context, cli *http.Client, host string, timeout time.Duration) (ip, loc string, pop EdgePoP, status int, err error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return "", "", EdgePoP{}, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := cli.Do(req)
	if err != nil {
		return "", "", EdgePoP{}, 0, err
	}
	defer resp.Body.Close()

	status = resp.StatusCode
	pop = ExtractEdgePoP(resp.Header)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if parsedIP, parsedLoc, colo, ok := ParseCFTrace(string(body)); ok {
		if pop.Code == "" && colo != "" {
			pop = buildPoP("Cloudflare", colo)
		}
		return parsedIP, parsedLoc, pop, status, nil
	}
	return "", "", pop, status, nil
}

func tryCFTraceHTTP(ctx context.Context, cli *http.Client, host, hostHdr string, timeout time.Duration) (ip, loc string, pop EdgePoP, status int, err error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "http://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return "", "", EdgePoP{}, 0, err
	}
	if hostHdr != "" {
		req.Host = hostHdr
	}
	req.Header.Set("User-Agent", "curl/8.6.0")

	resp, err := cli.Do(req)
	if err != nil {
		return "", "", EdgePoP{}, 0, err
	}
	defer resp.Body.Close()

	status = resp.StatusCode
	pop = ExtractEdgePoP(resp.Header)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if parsedIP, parsedLoc, colo, ok := ParseCFTrace(string(body)); ok {
		if pop.Code == "" && colo != "" {
			pop = buildPoP("Cloudflare", colo)
		}
		return parsedIP, parsedLoc, pop, status, nil
	}
	return "", "", pop, status, nil
}

func tryHTTPSProbe(ctx context.Context, cli *http.Client, host string, timeout time.Duration) (EdgePoP, int, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return EdgePoP{}, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := cli.Do(req)
	if err != nil {
		return EdgePoP{}, 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	return ExtractEdgePoP(resp.Header), resp.StatusCode, nil
}

func assignPreliminaryVerdict(res *TargetResult, _ sysnet.EnvSnapshot, primary, direct *IPGeo, _ bool) {
	if res.ExitGeo == nil {
		return
	}
	locLabel := res.ExitGeo.DisplayLocation()
	if locLabel != "" {
		res.ExitLabel = fmt.Sprintf("%s (%s)", res.ExitIP, locLabel)
	} else {
		res.ExitLabel = res.ExitIP
	}

	if direct != nil && direct.IP != "" && res.ExitIP == direct.IP {
		res.Verdict = VerdictLeak
		res.Detail = "直连泄露：走了本机宽带真实公网 IP，未命中代理分流规则！"
		return
	}
	if IsUnsupportedClaudeRegion(res.ExitGeo.CountryCode) {
		res.Verdict = VerdictLeak
		res.Detail = fmt.Sprintf("高危地区：出口位于 %s，属于 Claude 不受支持地区，极易导致封号！", res.ExitGeo.CountryName)
		return
	}
	if primary != nil && primary.IP != "" && res.ExitIP != primary.IP {
		res.Verdict = VerdictMismatch
		res.Detail = fmt.Sprintf("出口不一致：当前走 %s，与 Claude 主出口 (%s) 不同，请固定同一节点！", res.ExitIP, primary.IP)
		return
	}
	res.Verdict = VerdictPass
	res.Detail = "真实出口 IP 与 Claude 主出口完全一致"
}

func assignHTTPFallbackVerdict(res *TargetResult, _ sysnet.EnvSnapshot, primary, direct *IPGeo, intercepted bool) {
	if res.EdgePoP.Code != "" {
		res.ExitSource = SourceEdgeInferred
	} else {
		res.ExitSource = SourceTunnelOnly
	}

	// Check if CDN edge PoP landed in Mainland China -> guaranteed direct leak!
	if res.EdgePoP.CountryCode == "CN" {
		res.Verdict = VerdictLeak
		res.ExitLabel = "直连泄露 · " + res.EdgePoP.Label
		res.Detail = "命中中国大陆 CDN 边缘节点，说明该域名未走海外代理！"
		return
	}

	// Check if CDN edge PoP landed in Hong Kong / Macau when primary exit is elsewhere
	if (res.EdgePoP.CountryCode == "HK" || res.EdgePoP.CountryCode == "MO") &&
		(primary == nil || primary.CountryCode != res.EdgePoP.CountryCode) {
		res.Verdict = VerdictMismatch
		res.ExitLabel = "疑似分流偏移 · " + res.EdgePoP.Label
		res.Detail = fmt.Sprintf("响应来自 %s 边缘节点，可能分流到了香港/澳门节点而非 Claude 固定节点", res.EdgePoP.Label)
		return
	}

	if !intercepted && direct != nil && direct.CountryCode == "CN" {
		res.Verdict = VerdictLeak
		res.ExitLabel = "疑似直连 (" + direct.IP + ")"
		res.Detail = "未检测到系统代理或 TUN 虚拟网卡接管该请求，存在直连泄露风险"
		return
	}

	res.Verdict = VerdictPass
	if res.EdgePoP.Label != "" {
		res.ExitLabel = "经代理隧道 · 边缘 " + res.EdgePoP.Label
		res.Detail = fmt.Sprintf("已通过本地代理/TUN 连通，边缘接入点 %s（关联 Clash 端口可查看精确出口 IP）", res.EdgePoP.Label)
	} else {
		res.ExitLabel = "经代理隧道 · 已连通"
		res.Detail = fmt.Sprintf("已通过本地代理/TUN 正常握手 (HTTP %d)，目标服务不回显访客 IP", res.HTTPStatus)
	}
}

func assignTunnelOnlyVerdict(res *TargetResult, intercepted bool, tcpConnected bool, direct *IPGeo) {
	res.ExitSource = SourceTunnelOnly
	if !intercepted && direct != nil && direct.CountryCode == "CN" {
		res.Verdict = VerdictLeak
		res.ExitLabel = "未接管直连 IP 段"
		res.Detail = "未开启 TUN 模式或系统代理，按裸 IP 发起的连接会直接暴露本机宽带 IP"
		return
	}
	res.Verdict = VerdictPass
	if tcpConnected {
		res.ExitLabel = "经代理隧道 · IP 段已连通"
		res.Detail = "裸 IP 连接已进入本地代理/TUN 并完成握手（请确保规则含 no-resolve）"
	} else {
		res.ExitLabel = "已纳入代理/TUN 接管"
		res.Detail = "预留 IP 段探测点未开放公开页面，已确认流量由本地代理/TUN 接管"
	}
}

func assignApexNoDataVerdict(res *TargetResult, intercepted bool, direct *IPGeo) {
	res.ExitSource = SourceTunnelOnly
	if !intercepted && direct != nil && direct.CountryCode == "CN" {
		res.Verdict = VerdictLeak
		res.ExitLabel = "未开启代理接管"
		res.Detail = "未检测到系统代理或 TUN 接管，子域请求可能走直连"
		return
	}
	res.Verdict = VerdictPass
	if res.UsedFakeIP {
		res.ExitLabel = "TUN Fake-IP 已接管"
		res.Detail = "根域名为子域/品牌保护预留域名（无公开 A 记录），已由 TUN Fake-IP 接管"
	} else {
		res.ExitLabel = "系统代理/TUN 已接管"
		res.Detail = "根域名为子域/品牌保护预留域名（无公开 A 记录），已进入本地代理通道"
	}
}

func reconcileAndEvaluate(
	ctx context.Context,
	results []TargetResult,
	env sysnet.EnvSnapshot,
	clashSnap *clash.ControllerSnapshot,
	clashSampler *clash.Sampler,
	geo *GeoResolver,
	primary *IPGeo,
	direct *IPGeo,
) {
	if clashSnap == nil && clashSampler == nil {
		return
	}

	// Pass 1: Attach Clash route matches and build LeafNode -> Public IPGeo map from exact-trace probes!
	nodeIPMap := make(map[string]IPGeo)
	if direct != nil && direct.IP != "" {
		nodeIPMap["DIRECT"] = *direct
	}

	for i := range results {
		r := &results[i]
		probeHost := r.Target.ProbeHost
		if probeHost == "" && r.Target.Kind == KindDomain {
			probeHost = r.Target.Value
		}
		var targetAddr netip.Addr
		if r.Target.Kind == KindIPCIDR && r.Target.ProbeIP != "" {
			targetAddr, _ = netip.ParseAddr(r.Target.ProbeIP)
			probeHost = ""
		} else if len(r.ResolvedIPs) > 0 {
			if parsed, err := netip.ParseAddr(r.ResolvedIPs[0]); err == nil && !sysnet.IsFakeIP(parsed) {
				targetAddr = parsed
			}
		}

		rm := clash.ResolveTargetRoute(clashSnap, clashSampler, r.Target.Value, probeHost, targetAddr)
		if rm == nil {
			continue
		}
		r.ClashRoute = rm

		if r.ExitSource == SourceExactTrace && r.ExitGeo != nil && rm.LeafNode != "" && !rm.IsDirect() && !rm.IsReject() {
			nodeIPMap[rm.LeafNode] = *r.ExitGeo
		}
	}

	// Determine primary Clash leaf node (the node used by claude.ai / anthropic.com)
	var primaryNode string
	for i := range results {
		if results[i].Target.Value == "claude.ai" && results[i].ClashRoute != nil {
			primaryNode = results[i].ClashRoute.LeafNode
			break
		}
	}
	if primaryNode == "" {
		for i := range results {
			if results[i].Target.Category == CatClaudeCore && results[i].ClashRoute != nil && !results[i].ClashRoute.IsDirect() {
				primaryNode = results[i].ClashRoute.LeafNode
				break
			}
		}
	}

	// Pass 2: Upgrade non-trace targets using Clash route + nodeIPMap!
	for i := range results {
		r := &results[i]
		rm := r.ClashRoute
		if rm == nil {
			continue
		}

		if rm.IsDirect() {
			r.Verdict = VerdictLeak
			r.ExitSource = SourceClashMapped
			if direct != nil && direct.IP != "" {
				r.ExitIP = direct.IP
				cp := *direct
				r.ExitGeo = &cp
				r.ExitLabel = fmt.Sprintf("%s (DIRECT 直连)", direct.IP)
			} else {
				r.ExitLabel = "DIRECT (直连泄露)"
			}
			r.Detail = fmt.Sprintf("分流漏配：Clash 规则 [%s] 将其路由到了 DIRECT 直连！", rm.Rule)
			continue
		}

		if rm.IsReject() {
			r.Verdict = VerdictError
			r.ExitSource = SourceClashMapped
			r.ExitLabel = fmt.Sprintf("REJECT 拦截 (%s)", rm.LeafNode)
			r.Detail = fmt.Sprintf("被代理规则 [%s] 拦截 (%s)，可能导致验证或组件加载失败", rm.Rule, rm.LeafNode)
			continue
		}

		// If target didn't already have an exact trace IP, map it from nodeIPMap!
		if r.ExitSource != SourceExactTrace {
			if mappedGeo, ok := nodeIPMap[rm.LeafNode]; ok {
				r.ExitIP = mappedGeo.IP
				cp := mappedGeo
				r.ExitGeo = &cp
				r.ExitSource = SourceClashMapped
				loc := mappedGeo.DisplayLocation()
				if loc != "" {
					r.ExitLabel = fmt.Sprintf("%s (%s)", mappedGeo.IP, loc)
				} else {
					r.ExitLabel = mappedGeo.IP
				}
			} else {
				r.ExitSource = SourceClashMapped
				r.ExitLabel = "节点: " + rm.LeafNode
			}
		}

		// Re-evaluate consistency with primary exit IP & primary Clash node
		if r.ExitGeo != nil && IsUnsupportedClaudeRegion(r.ExitGeo.CountryCode) {
			r.Verdict = VerdictLeak
			r.Detail = fmt.Sprintf("高危地区：节点 [%s] 出口位于 %s，属于 Claude 受限地区！", rm.LeafNode, r.ExitGeo.CountryName)
			continue
		}
		if primary != nil && r.ExitIP != "" && r.ExitIP != primary.IP {
			r.Verdict = VerdictMismatch
			r.Detail = fmt.Sprintf("出口不一致：命中规则 [%s] 走节点 [%s] (%s)，与主出口 (%s) 不同", rm.Rule, rm.LeafNode, r.ExitIP, primary.IP)
			continue
		}
		if primaryNode != "" && rm.LeafNode != "" && rm.LeafNode != primaryNode && (r.ExitIP == "" || (primary != nil && r.ExitIP != primary.IP)) {
			r.Verdict = VerdictMismatch
			r.Detail = fmt.Sprintf("节点不一致：命中规则 [%s] 走节点 [%s]，而 claude.ai 走 [%s]", rm.Rule, rm.LeafNode, primaryNode)
			continue
		}

		// Even if StrategyApexNoData or StrategyTCP had no HTTP response, if Clash routed it to the exact right proxy node, it passes!
		if r.Verdict != VerdictError || r.Target.Strategy == StrategyApexNoData || r.Target.Strategy == StrategyTCP {
			r.Verdict = VerdictPass
			r.Detail = fmt.Sprintf("命中规则 [%s] → 走节点 [%s]，与 Claude 主出口一致", rm.Rule, rm.LeafNode)
		}
	}
	_ = ctx
	_ = env
	_ = geo
}

func buildSummary(
	results []TargetResult,
	env sysnet.EnvSnapshot,
	primary *IPGeo,
	direct *IPGeo,
	ipv6 IPv6Report,
	clashConnected bool,
) SummaryCounts {
	var s SummaryCounts
	s.Total = len(results)

	seenIP := make(map[string]bool)
	seenNode := make(map[string]bool)
	var leakedNames []string
	var mismatchNames []string

	for _, r := range results {
		switch r.Verdict {
		case VerdictPass:
			s.PassCount++
		case VerdictMismatch:
			s.MismatchCount++
			if len(mismatchNames) < 5 {
				mismatchNames = append(mismatchNames, r.Target.Value)
			}
		case VerdictLeak:
			s.LeakCount++
			if len(leakedNames) < 5 {
				leakedNames = append(leakedNames, r.Target.Value)
			}
		case VerdictError:
			s.ErrorCount++
		}
		if r.ExitSource == SourceExactTrace || (r.ExitSource == SourceClashMapped && r.ExitIP != "") {
			s.ExactIPCount++
		}
		if r.ExitGeo != nil && r.ExitGeo.IP != "" && !seenIP[r.ExitGeo.IP] {
			// Exclude domestic direct IP from "proxy exit IPs" count only if we want all exits; keeping all exits seen on Claude targets is super clear!
			seenIP[r.ExitGeo.IP] = true
			s.UniqueExitIPs = append(s.UniqueExitIPs, *r.ExitGeo)
		}
		if r.ClashRoute != nil && r.ClashRoute.LeafNode != "" && !seenNode[r.ClashRoute.LeafNode] {
			seenNode[r.ClashRoute.LeafNode] = true
			s.UniqueClashNodes = append(s.UniqueClashNodes, r.ClashRoute.LeafNode)
		}
	}

	// Build actionable advice for ordinary users
	if primary == nil {
		s.OverallGrade = "danger"
		s.Headline = "无法连接 Claude 核心服务，请先检查代理软件是否已开启并可连通海外网络"
		s.AdviceItems = append(s.AdviceItems, "请确认 Clash / FlClash / Shadowrocket 等代理软件已打开，且节点本身可正常访问外网。")
		return s
	}

	if primary.Unsupported {
		s.OverallGrade = "danger"
		s.Headline = fmt.Sprintf("高危预警：当前 Claude 主出口位于 %s (%s)，属于不支持地区，极易封号！", primary.CountryName, primary.IP)
		s.AdviceItems = append(s.AdviceItems, fmt.Sprintf("请立即将 Claude 分流组切换到美国、日本、新加坡、英国等受支持地区的固定节点，切勿使用%s节点或自动测速含香港的策略组。", primary.CountryName))
	}

	if direct != nil && primary.IP == direct.IP {
		s.OverallGrade = "danger"
		s.Headline = "高危预警：Claude 流量正在走本机宽带直连，未经过代理！"
		s.AdviceItems = append(s.AdviceItems, "请在代理软件中开启「系统代理」或「TUN 虚拟网卡模式」，并确认出站模式设置为「规则 (Rule)」或「全局 (Global)」。")
	}

	if !ipv6.Safe {
		s.AdviceItems = append(s.AdviceItems, ipv6.Summary+"（Mac 可在系统设置→网络→TCP/IP 将配置 IPv6 设为仅本地链路/关闭；Windows 可在 ncpa.cpl 网卡属性中取消勾选 TCP/IPv6）。")
	}

	if s.LeakCount > 0 {
		s.AdviceItems = append(s.AdviceItems, fmt.Sprintf("共有 %d 项域名或 IP 段发生直连泄露或落入受限地区（如 %s），请将缺失规则排在 GEOIP,CN 和 FINAL/MATCH 之前。", s.LeakCount, strings.Join(leakedNames, "、")))
	}

	if s.MismatchCount > 0 {
		s.AdviceItems = append(s.AdviceItems, fmt.Sprintf("共有 %d 项域名走到了与 claude.ai 不同的出口或节点（如 %s），请让全部 59 个域名和 4 个 IP 段指向同一个手动固定的节点，关闭自动换节点（URL-Test / 负载均衡）。", s.MismatchCount, strings.Join(mismatchNames, "、")))
	}

	if !env.TUN.Active {
		s.AdviceItems = append(s.AdviceItems, "当前未开启 TUN（虚拟网卡）模式：浏览器 WebRTC (UDP) 仍可能绕过系统代理暴露真实宽带 IP。建议开启代理软件的 TUN 模式或在浏览器中限制 WebRTC。")
	}

	if !clashConnected {
		s.AdviceItems = append(s.AdviceItems, "提示：如需对 Stripe、Google、Datadog 等不回显 IP 的域名也精确映射节点与公网 IP，可在右上角「关联 Clash 端口」填写控制端口（默认 127.0.0.1:9090）。")
	}

	// Compute final grade & headline if not already marked danger above
	if s.OverallGrade == "" {
		switch {
		case s.LeakCount > 0 || !ipv6.Safe:
			s.OverallGrade = "danger"
			if s.LeakCount > 0 && !ipv6.Safe {
				s.Headline = fmt.Sprintf("存在高危风险：发现 %d 项分流泄露，且系统 IPv6 尚未安全关闭", s.LeakCount)
			} else if s.LeakCount > 0 {
				s.Headline = fmt.Sprintf("存在分流漏洞：发现 %d 项域名/IP 段直连泄露或地区受限", s.LeakCount)
			} else {
				s.Headline = "存在 IPv6 泄露风险：域名分流正常，但本机公网 IPv6 未关闭"
			}
		case s.MismatchCount > 0 || s.ErrorCount > 2:
			s.OverallGrade = "warning"
			if s.MismatchCount > 0 {
				s.Headline = fmt.Sprintf("需要调整：%d 项规则出口与 Claude 主出口 (%s) 不一致", s.MismatchCount, primary.IP)
			} else {
				s.Headline = fmt.Sprintf("部分域名连接异常（%d 项超时/报错），请检查代理节点稳定性", s.ErrorCount)
			}
		default:
			s.OverallGrade = "safe"
			s.Headline = fmt.Sprintf("检测通过：所有规则出口一致 (%s · %s)，且无 IPv6 泄露", primary.IP, primary.DisplayLocation())
		}
	}

	return s
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if strings.Contains(s, "context deadline exceeded") || strings.Contains(s, "Client.Timeout") || strings.Contains(s, "i/o timeout") {
		return "连接超时"
	}
	if strings.Contains(s, "EOF") {
		return "远端关闭连接 (EOF)"
	}
	if strings.Contains(s, "connection refused") {
		return "目标拒绝连接"
	}
	if strings.Contains(s, "no such host") {
		return "DNS 解析无记录"
	}
	if len(s) > 90 {
		return s[:90] + "…"
	}
	return s
}
