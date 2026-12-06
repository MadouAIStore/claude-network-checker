package checker

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"claude-network-checker/internal/clash"
	"claude-network-checker/internal/sysnet"
)

func TestDefaultTargetsCatalogCompleteness(t *testing.T) {
	targets := DefaultTargets()
	var domains, cidrs int
	seen := make(map[string]bool)

	for _, tgt := range targets {
		if seen[tgt.Value] {
			t.Fatalf("duplicate target in catalog: %s", tgt.Value)
		}
		seen[tgt.Value] = true
		switch tgt.Kind {
		case KindDomain:
			domains++
		case KindIPCIDR:
			cidrs++
			if tgt.ProbeIP == "" {
				t.Fatalf("CIDR target %s missing ProbeIP", tgt.Value)
			}
		default:
			t.Fatalf("unknown target kind %q for %s", tgt.Kind, tgt.Value)
		}
	}

	if domains != 59 {
		t.Fatalf("expected 59 domains from blog setup guide, got %d", domains)
	}
	if cidrs != 4 {
		t.Fatalf("expected 4 IP-CIDR ranges from blog setup guide, got %d", cidrs)
	}
}

func TestExtractEdgePoP(t *testing.T) {
	tests := []struct {
		name        string
		headers     map[string]string
		wantCode    string
		wantCountry string
	}{
		{
			name:        "cloudflare ray",
			headers:     map[string]string{"CF-Ray": "8f99112233445566-LAX"},
			wantCode:    "LAX",
			wantCountry: "US",
		},
		{
			name:        "cloudfront pop",
			headers:     map[string]string{"X-Amz-Cf-Pop": "NRT57-P3"},
			wantCode:    "NRT",
			wantCountry: "JP",
		},
		{
			name:        "fastly shield plus client edge",
			headers:     map[string]string{"X-Served-By": "cache-ams-eham8680085-AMS, cache-sjc10042-SJC"},
			wantCode:    "SJC",
			wantCountry: "US",
		},
		{
			name:        "bunnycdn server header",
			headers:     map[string]string{"Server": "BunnyCDN-LA1-1002"},
			wantCode:    "LAX",
			wantCountry: "US",
		},
		{
			name:        "mainland china leak pop",
			headers:     map[string]string{"CF-Ray": "8f99112233445566-SHA"},
			wantCode:    "SHA",
			wantCountry: "CN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			for k, v := range tc.headers {
				h.Set(k, v)
			}
			pop := ExtractEdgePoP(h)
			if pop.Code != tc.wantCode || pop.CountryCode != tc.wantCountry {
				t.Fatalf("ExtractEdgePoP() = %+v, want code=%s country=%s", pop, tc.wantCode, tc.wantCountry)
			}
		})
	}
}

func TestParseCFTraceAndMaskIP(t *testing.T) {
	raw := "fl=29f50\nh=claude.ai\nip=75.36.80.38\nts=1700000000\ncolo=LAX\nloc=US\n"
	ip, loc, colo, ok := ParseCFTrace(raw)
	if !ok || ip != "75.36.80.38" || loc != "US" || colo != "LAX" {
		t.Fatalf("unexpected ParseCFTrace: ip=%s loc=%s colo=%s ok=%v", ip, loc, colo, ok)
	}

	if got := MaskIP("124.128.172.185"); got != "124.128.*.*" {
		t.Fatalf("MaskIP v4 = %q, want 124.128.*.*", got)
	}
	if got := MaskIP("2408:8207:1234:5678::1"); !strings.Contains(got, ":*:*:") {
		t.Fatalf("MaskIP v6 = %q, expected masked middle segments", got)
	}
}

func TestReconcileClashAndFormatReport(t *testing.T) {
	primary := &IPGeo{IP: "75.36.80.38", CountryCode: "US", CountryName: "美国", City: "Irvine"}
	direct := &IPGeo{IP: "124.128.172.185", CountryCode: "CN", CountryName: "中国大陆 (宽带直连)", Unsupported: true}

	snap := &clash.ControllerSnapshot{
		Proxies: map[string]clash.ProxyEntry{
			"Claude": {Name: "Claude", Type: "Selector", Now: "US-Node-01"},
		},
		Rules: []clash.RuleEntry{
			{Type: "DomainSuffix", Payload: "claude.ai", Proxy: "Claude"},
			{Type: "DomainSuffix", Payload: "stripe.com", Proxy: "Claude"},
			{Type: "Match", Payload: "", Proxy: "DIRECT"},
		},
	}

	results := []TargetResult{
		{
			Index:      0,
			Target:     Target{Value: "claude.ai", Kind: KindDomain, Category: CatClaudeCore, CategoryTitle: "Claude 核心服务"},
			Verdict:    VerdictPass,
			ExitIP:     "75.36.80.38",
			ExitGeo:    primary,
			ExitSource: SourceExactTrace,
			ExitLabel:  "75.36.80.38 (美国 · Irvine)",
		},
		{
			Index:      1,
			Target:     Target{Value: "r.stripe.com", Kind: KindDomain, Category: CatBilling, CategoryTitle: "支付与在线客服"},
			Verdict:    VerdictPass,
			ExitSource: SourceTunnelOnly,
			ExitLabel:  "经代理隧道",
		},
		{
			Index:      2,
			Target:     Target{Value: "siftscience.com", Kind: KindDomain, Category: CatSecurity, CategoryTitle: "风控与人机验证"},
			Verdict:    VerdictPass,
			ExitSource: SourceTunnelOnly,
		},
	}

	reconcileAndEvaluate(context.Background(), results, sysnet.EnvSnapshot{}, snap, nil, nil, primary, direct)

	// r.stripe.com should inherit 75.36.80.38 via US-Node-01!
	if results[1].ExitIP != "75.36.80.38" || results[1].Verdict != VerdictPass {
		t.Fatalf("expected r.stripe.com mapped to 75.36.80.38 pass, got %+v", results[1])
	}
	// siftscience.com fell through to Match -> DIRECT -> VerdictLeak!
	if results[2].Verdict != VerdictLeak || results[2].ExitIP != "124.128.172.185" {
		t.Fatalf("expected siftscience.com flagged as leak via DIRECT, got %+v", results[2])
	}

	ipv6 := IPv6Report{Status: "disabled", Safe: true, Summary: "未检测到 IPv6 公网出口"}
	sum := buildSummary(results, sysnet.EnvSnapshot{OS: "darwin", Arch: "arm64"}, primary, direct, ipv6, true)
	rep := &ScanReport{
		Env:         sysnet.EnvSnapshot{OS: "darwin", Arch: "arm64"},
		PrimaryExit: primary,
		DirectExit:  direct,
		IPv6:        ipv6,
		Results:     results,
		Summary:     sum,
	}

	maskedReport := FormatReport(rep, true)
	if strings.Contains(maskedReport, "124.128.172.185") {
		t.Fatalf("expected masked report to hide raw direct IP, got:\n%s", maskedReport)
	}
	if !strings.Contains(maskedReport, "124.128.*.*") {
		t.Fatalf("expected masked report to contain 124.128.*.*")
	}
}
