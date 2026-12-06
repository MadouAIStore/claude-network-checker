// Package clash communicates with an optional Clash / FlClash / Mihomo / Sing-box
// External Controller REST API to map domains and IP CIDRs to exact proxy nodes.
package clash

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// VersionInfo describes the connected Clash-compatible kernel version.
type VersionInfo struct {
	Version string `json:"version"`
	Meta    bool   `json:"meta,omitempty"`
	Premium bool   `json:"premium,omitempty"`
}

// ProxyEntry represents one outbound node or group from GET /proxies.
type ProxyEntry struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	Now  string   `json:"now,omitempty"`
	All  []string `json:"all,omitempty"`
}

// RuleEntry represents one rule from GET /rules.
type RuleEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// RouteMatch describes which proxy rule and outbound node handled a target.
type RouteMatch struct {
	LeafNode     string   `json:"leafNode"`
	GroupChain   []string `json:"groupChain,omitempty"`
	Rule         string   `json:"rule,omitempty"`
	CapturedLive bool     `json:"capturedLive"`
}

// IsDirect reports whether the resolved outbound bypasses proxies (DIRECT).
func (rm RouteMatch) IsDirect() bool {
	upper := strings.ToUpper(strings.TrimSpace(rm.LeafNode))
	return upper == "DIRECT"
}

// IsReject reports whether the resolved outbound drops traffic (REJECT / REJECT-DROP).
func (rm RouteMatch) IsReject() bool {
	upper := strings.ToUpper(strings.TrimSpace(rm.LeafNode))
	return strings.HasPrefix(upper, "REJECT")
}

// ControllerSnapshot holds a point-in-time view of proxies and rules from the controller.
type ControllerSnapshot struct {
	Version VersionInfo
	Proxies map[string]ProxyEntry
	Rules   []RuleEntry
}

// ResolveChain expands a proxy group name down to its leaf outbound node.
// Returned chain is ordered from top-level group to leaf node, e.g. ["Claude", "US-Node-01"].
func (cs *ControllerSnapshot) ResolveChain(name string) (leaf string, chain []string) {
	if cs == nil || name == "" {
		return name, nil
	}
	visited := make(map[string]bool, 8)
	curr := name
	for curr != "" && !visited[curr] {
		visited[curr] = true
		chain = append(chain, curr)
		p, ok := cs.Proxies[curr]
		if !ok || p.Now == "" {
			break
		}
		curr = p.Now
	}
	if len(chain) > 0 {
		leaf = chain[len(chain)-1]
	} else {
		leaf = name
	}
	return leaf, chain
}

// EvaluateRules evaluates ordered Clash rules against host and/or ip when a connection
// closes too quickly to be observed in /connections.
func (cs *ControllerSnapshot) EvaluateRules(host string, ip netip.Addr) *RouteMatch {
	if cs == nil || len(cs.Rules) == 0 {
		return nil
	}
	lowerHost := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))

	for _, r := range cs.Rules {
		rType := strings.ToUpper(strings.TrimSpace(r.Type))
		payload := strings.TrimSpace(r.Payload)
		lowerPayload := strings.ToLower(strings.Trim(payload, "."))

		matched := false
		switch rType {
		case "DOMAIN":
			matched = lowerHost != "" && lowerHost == lowerPayload
		case "DOMAIN-SUFFIX", "DOMAINSUFFIX":
			if lowerHost != "" && lowerPayload != "" {
				matched = lowerHost == lowerPayload || strings.HasSuffix(lowerHost, "."+lowerPayload)
			}
		case "DOMAIN-KEYWORD", "DOMAINKEYWORD":
			matched = lowerHost != "" && lowerPayload != "" && strings.Contains(lowerHost, lowerPayload)
		case "IP-CIDR", "IPCIDR", "IP-CIDR6", "IPCIDR6":
			if ip.IsValid() {
				// Payload may contain options like ",no-resolve" in some cores
				cidrStr := payload
				if idx := strings.IndexByte(cidrStr, ','); idx != -1 {
					cidrStr = strings.TrimSpace(cidrStr[:idx])
				}
				if pfx, err := netip.ParsePrefix(cidrStr); err == nil && pfx.Contains(ip.Unmap()) {
					matched = true
				}
			}
		case "MATCH", "FINAL":
			matched = true
		}

		if matched {
			leaf, chain := cs.ResolveChain(r.Proxy)
			ruleDesc := r.Type
			if r.Payload != "" {
				ruleDesc = fmt.Sprintf("%s(%s)", r.Type, r.Payload)
			}
			return &RouteMatch{
				LeafNode:     leaf,
				GroupChain:   chain,
				Rule:         ruleDesc,
				CapturedLive: false,
			}
		}
	}
	return nil
}

// Client talks to a local Clash / FlClash / Mihomo External Controller.
type Client struct {
	baseURL string
	secret  string
	httpCli *http.Client
}

// NewClient constructs a Clash External Controller client that always dials loopback/LAN directly.
func NewClient(baseURL, secret string) *Client {
	u := strings.TrimSpace(baseURL)
	if u != "" && !strings.Contains(u, "://") {
		u = "http://" + u
	}
	u = strings.TrimRight(u, "/")

	tr := &http.Transport{
		Proxy: nil, // Never send local controller requests through OS proxy
		DialContext: (&net.Dialer{
			Timeout:   1500 * time.Millisecond,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		MaxIdleConnsPerHost: 4,
	}
	return &Client{
		baseURL: u,
		secret:  strings.TrimSpace(secret),
		httpCli: &http.Client{
			Transport: tr,
			Timeout:   2500 * time.Millisecond,
		},
	}
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	if c.baseURL == "" {
		return fmt.Errorf("未填写 Clash 控制端口地址")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("构建请求失败: %w", err)
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接控制端口 (%s): %w", c.baseURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("控制端口密钥 (Secret) 校验失败 (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("控制端口返回异常 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return fmt.Errorf("解析控制端口响应失败: %w", err)
	}
	return nil
}

// Ping verifies connectivity and authentication against GET /version.
func (c *Client) Ping(ctx context.Context) (VersionInfo, error) {
	var v VersionInfo
	if err := c.getJSON(ctx, "/version", &v); err != nil {
		return v, err
	}
	return v, nil
}

// Snapshot fetches /version, /proxies, and /rules for route resolution.
func (c *Client) Snapshot(ctx context.Context) (*ControllerSnapshot, error) {
	ver, err := c.Ping(ctx)
	if err != nil {
		return nil, err
	}

	var proxiesResp struct {
		Proxies map[string]ProxyEntry `json:"proxies"`
	}
	if err := c.getJSON(ctx, "/proxies", &proxiesResp); err != nil {
		return nil, err
	}

	var rulesResp struct {
		Rules []RuleEntry `json:"rules"`
	}
	// Some minimal controllers might omit /rules; tolerate failure gracefully.
	_ = c.getJSON(ctx, "/rules", &rulesResp)

	return &ControllerSnapshot{
		Version: ver,
		Proxies: proxiesResp.Proxies,
		Rules:   rulesResp.Rules,
	}, nil
}

type connectionsResponse struct {
	Connections []struct {
		Metadata struct {
			Host          string `json:"host"`
			SniffHost     string `json:"sniffHost"`
			DestinationIP string `json:"destinationIP"`
		} `json:"metadata"`
		Chains      []string `json:"chains"`
		Rule        string   `json:"rule"`
		RulePayload string   `json:"rulePayload"`
	} `json:"connections"`
}

// Sampler polls GET /connections at high frequency while probes execute to capture live routes.
type Sampler struct {
	mu     sync.RWMutex
	byHost map[string]RouteMatch
	byIP   map[string]RouteMatch
	done   chan struct{}
}

// StartSampler launches a background poller on /connections until stop() is called or ctx ends.
func (c *Client) StartSampler(ctx context.Context, interval time.Duration) (*Sampler, func()) {
	if interval <= 0 {
		interval = 40 * time.Millisecond
	}
	s := &Sampler{
		byHost: make(map[string]RouteMatch, 128),
		byIP:   make(map[string]RouteMatch, 64),
		done:   make(chan struct{}),
	}
	sctx, cancel := context.WithCancel(ctx)

	sampleOnce := func() {
		var resp connectionsResponse
		pctx, pcancel := context.WithTimeout(sctx, 900*time.Millisecond)
		err := c.getJSON(pctx, "/connections", &resp)
		pcancel()
		if err != nil {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, conn := range resp.Connections {
			if len(conn.Chains) == 0 {
				continue
			}
			// In Clash /connections, chains[0] is the leaf outbound node, and chains[len-1] is top group!
			leaf := conn.Chains[0]
			reversed := make([]string, len(conn.Chains))
			for i, ch := range conn.Chains {
				reversed[len(conn.Chains)-1-i] = ch
			}
			ruleDesc := conn.Rule
			if conn.RulePayload != "" {
				ruleDesc = fmt.Sprintf("%s(%s)", conn.Rule, conn.RulePayload)
			}
			rm := RouteMatch{
				LeafNode:     leaf,
				GroupChain:   reversed,
				Rule:         ruleDesc,
				CapturedLive: true,
			}
			for _, h := range []string{conn.Metadata.Host, conn.Metadata.SniffHost} {
				lh := strings.ToLower(strings.TrimSpace(h))
				if lh != "" {
					s.byHost[lh] = rm
				}
			}
			dip := strings.TrimSpace(conn.Metadata.DestinationIP)
			if dip != "" {
				s.byIP[dip] = rm
			}
		}
	}

	sampleOnce()
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-ticker.C:
				sampleOnce()
			}
		}
	}()

	stop := func() {
		// Perform one final sample before stopping to catch the last completed batch.
		sampleOnce()
		cancel()
		<-s.done
	}
	return s, stop
}

// Lookup searches live captured connections first, then falls back to static rule evaluation.
func ResolveTargetRoute(snap *ControllerSnapshot, sampler *Sampler, domain, probeHost string, ip netip.Addr) *RouteMatch {
	if sampler != nil {
		sampler.mu.RLock()
		for _, h := range []string{probeHost, domain} {
			lh := strings.ToLower(strings.TrimSpace(h))
			if lh != "" {
				if rm, ok := sampler.byHost[lh]; ok {
					sampler.mu.RUnlock()
					cp := rm
					return &cp
				}
			}
		}
		if ip.IsValid() {
			if rm, ok := sampler.byIP[ip.String()]; ok {
				sampler.mu.RUnlock()
				cp := rm
				return &cp
			}
		}
		sampler.mu.RUnlock()
	}

	if snap != nil {
		evalHost := probeHost
		if evalHost == "" {
			evalHost = domain
		}
		return snap.EvaluateRules(evalHost, ip)
	}
	return nil
}
