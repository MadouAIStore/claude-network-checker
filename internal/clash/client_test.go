package clash

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestControllerSnapshotAndRuleEvaluation(t *testing.T) {
	snap := &ControllerSnapshot{
		Proxies: map[string]ProxyEntry{
			"GLOBAL": {Name: "GLOBAL", Type: "Selector", Now: "Claude"},
			"Claude": {Name: "Claude", Type: "Selector", Now: "US-LAX-IEPL-01"},
			"Google": {Name: "Google", Type: "Selector", Now: "HK-BGP-02"},
		},
		Rules: []RuleEntry{
			{Type: "DomainSuffix", Payload: "claude.ai", Proxy: "Claude"},
			{Type: "DomainSuffix", Payload: "googleapis.com", Proxy: "Google"},
			{Type: "IPCIDR", Payload: "34.8.0.0/16,no-resolve", Proxy: "Claude"},
			{Type: "Match", Payload: "", Proxy: "DIRECT"},
		},
	}

	tests := []struct {
		name     string
		host     string
		ip       string
		wantLeaf string
		isDirect bool
	}{
		{name: "claude suffix match", host: "claude.ai", wantLeaf: "US-LAX-IEPL-01"},
		{name: "claude subdomain match", host: "api.claude.ai", wantLeaf: "US-LAX-IEPL-01"},
		{name: "google different node", host: "fcmtoken.googleapis.com", wantLeaf: "HK-BGP-02"},
		{name: "ip-cidr match", ip: "34.8.1.1", wantLeaf: "US-LAX-IEPL-01"},
		{name: "unmatched falls to DIRECT", host: "r.stripe.com", wantLeaf: "DIRECT", isDirect: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var addr netip.Addr
			if tc.ip != "" {
				addr = netip.MustParseAddr(tc.ip)
			}
			rm := snap.EvaluateRules(tc.host, addr)
			if rm == nil {
				t.Fatal("expected non-nil RouteMatch")
			}
			if rm.LeafNode != tc.wantLeaf {
				t.Fatalf("LeafNode = %q, want %q", rm.LeafNode, tc.wantLeaf)
			}
			if rm.IsDirect() != tc.isDirect {
				t.Fatalf("IsDirect() = %v, want %v", rm.IsDirect(), tc.isDirect)
			}
		})
	}
}

func TestClientAndLiveSampler(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(VersionInfo{Version: "Mihomo v1.19.0", Meta: true})
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proxies": map[string]ProxyEntry{
				"Claude": {Name: "Claude", Type: "Selector", Now: "US-Node"},
			},
		})
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"rules": []RuleEntry{{Type: "DomainSuffix", Payload: "ant.dev", Proxy: "Claude"}},
		})
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{
					"metadata": map[string]string{
						"host":          "r.stripe.com",
						"destinationIP": "198.18.0.42",
					},
					"chains":      []string{"US-Node", "Claude"},
					"rule":        "DomainSuffix",
					"rulePayload": "stripe.com",
				},
			},
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli := NewClient(srv.URL, "test-secret")
	ctx := context.Background()

	snap, err := cli.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if snap.Version.Version != "Mihomo v1.19.0" {
		t.Fatalf("unexpected version: %s", snap.Version.Version)
	}

	sampler, stop := cli.StartSampler(ctx, 20*time.Millisecond)
	time.Sleep(35 * time.Millisecond)
	stop()

	live := ResolveTargetRoute(snap, sampler, "r.stripe.com", "r.stripe.com", netip.Addr{})
	if live == nil || !live.CapturedLive || live.LeafNode != "US-Node" {
		t.Fatalf("expected live captured route to US-Node, got %+v", live)
	}

	fallback := ResolveTargetRoute(snap, sampler, "ant.dev", "ant.dev", netip.Addr{})
	if fallback == nil || fallback.CapturedLive || fallback.LeafNode != "US-Node" {
		t.Fatalf("expected static rule fallback to US-Node, got %+v", fallback)
	}
}
