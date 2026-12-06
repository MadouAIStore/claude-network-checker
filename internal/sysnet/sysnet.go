// Package sysnet inspects operating system proxy settings, TUN virtual adapters,
// local IPv6 interfaces, and provides proxy-aware network dialers.
package sysnet

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// SystemProxy describes the OS-configured HTTP/HTTPS/SOCKS proxy.
type SystemProxy struct {
	Enabled    bool     `json:"enabled"`
	HTTPProxy  string   `json:"httpProxy,omitempty"`
	HTTPSProxy string   `json:"httpsProxy,omitempty"`
	SOCKSProxy string   `json:"socksProxy,omitempty"`
	PACURL     string   `json:"pacUrl,omitempty"`
	Exceptions []string `json:"exceptions,omitempty"`
	Source     string   `json:"source"`
}

// Summary returns a concise human-readable description of the proxy configuration.
func (sp SystemProxy) Summary() string {
	if !sp.Enabled {
		if sp.PACURL != "" {
			return "PAC 自动代理 (" + sp.PACURL + ")"
		}
		return "未开启系统代理"
	}
	if sp.HTTPSProxy != "" {
		return sp.HTTPSProxy
	}
	if sp.HTTPProxy != "" {
		return sp.HTTPProxy
	}
	if sp.SOCKSProxy != "" {
		return sp.SOCKSProxy
	}
	return "已启用"
}

// TUNInfo describes detected virtual TUN/TAP network interfaces (e.g. Clash/Mihomo/Surge TUN).
type TUNInfo struct {
	Active     bool     `json:"active"`
	Interfaces []string `json:"interfaces,omitempty"`
}

// IPv6InterfaceInfo describes global unicast IPv6 addresses on physical interfaces.
type IPv6InterfaceInfo struct {
	HasGlobalIPv6 bool     `json:"hasGlobalIPv6"`
	Addresses     []string `json:"addresses,omitempty"`
}

// EnvSnapshot captures the local machine's proxy, TUN, and IPv6 interface state.
type EnvSnapshot struct {
	OS                   string            `json:"os"`
	Arch                 string            `json:"arch"`
	Proxy                SystemProxy       `json:"proxy"`
	TUN                  TUNInfo           `json:"tun"`
	LocalIPv6            IPv6InterfaceInfo `json:"localIPv6"`
	DefaultRouteIface    string            `json:"defaultRouteIface,omitempty"`
	DefaultRouteIsTunnel bool              `json:"defaultRouteIsTunnel"`
}

var (
	fakeIPv4Range1 = netip.MustParsePrefix("198.18.0.0/15")
	fakeIPv4Range2 = netip.MustParsePrefix("28.0.0.0/8")
	fakeIPv6Range  = netip.MustParsePrefix("fc00::/18")
	ulaIPv6Range   = netip.MustParsePrefix("fc00::/7")
)

// IsFakeIP reports whether addr belongs to standard proxy Fake-IP blocks
// (198.18.0.0/15, 28.0.0.0/8, or fc00::/18).
func IsFakeIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return fakeIPv4Range1.Contains(addr) || fakeIPv4Range2.Contains(addr)
	}
	return fakeIPv6Range.Contains(addr)
}

// Inspect gathers the current OS network, system proxy, TUN, and IPv6 snapshot.
func Inspect(ctx context.Context) EnvSnapshot {
	snap := EnvSnapshot{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
	snap.Proxy = readOSProxy(ctx)
	if !snap.Proxy.Enabled && snap.Proxy.PACURL == "" {
		if envProxy := readEnvProxy(); envProxy.Enabled {
			snap.Proxy = envProxy
		}
	}
	snap.TUN, snap.LocalIPv6 = inspectInterfaces()
	iface := lookupDefaultRouteInterface(ctx)
	snap.DefaultRouteIface = iface
	if iface != "" && isTunnelInterfaceName(iface) {
		snap.DefaultRouteIsTunnel = true
		if !snap.TUN.Active {
			snap.TUN.Active = true
			snap.TUN.Interfaces = append(snap.TUN.Interfaces, iface)
		}
	}
	return snap
}

func readEnvProxy() SystemProxy {
	httpsP := firstNonEmpty(os.Getenv("HTTPS_PROXY"), os.Getenv("https_proxy"))
	httpP := firstNonEmpty(os.Getenv("HTTP_PROXY"), os.Getenv("http_proxy"))
	allP := firstNonEmpty(os.Getenv("ALL_PROXY"), os.Getenv("all_proxy"))
	noP := firstNonEmpty(os.Getenv("NO_PROXY"), os.Getenv("no_proxy"))

	sp := SystemProxy{Source: "环境变量"}
	if httpsP != "" {
		sp.HTTPSProxy = normalizeProxyURL(httpsP, "http")
		sp.Enabled = true
	}
	if httpP != "" {
		sp.HTTPProxy = normalizeProxyURL(httpP, "http")
		sp.Enabled = true
	}
	if allP != "" {
		norm := normalizeProxyURL(allP, "socks5")
		if strings.HasPrefix(norm, "socks") {
			sp.SOCKSProxy = norm
		} else if sp.HTTPSProxy == "" {
			sp.HTTPSProxy = norm
		}
		sp.Enabled = true
	}
	if noP != "" {
		for _, part := range strings.Split(noP, ",") {
			if p := strings.TrimSpace(part); p != "" {
				sp.Exceptions = append(sp.Exceptions, p)
			}
		}
	}
	if !sp.Enabled {
		sp.Source = "未配置"
	}
	return sp
}

func inspectInterfaces() (TUNInfo, IPv6InterfaceInfo) {
	var tun TUNInfo
	var v6 IPv6InterfaceInfo

	ifaces, err := net.Interfaces()
	if err != nil {
		return tun, v6
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}

		isTunName := isTunnelInterfaceName(iface.Name)
		var v4List []string
		hasFakeSubnet := false

		for _, a := range addrs {
			ip := extractAddr(a)
			if !ip.IsValid() {
				continue
			}
			if ip.Is4() {
				if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					v4List = append(v4List, ip.String())
					if IsFakeIP(ip) {
						hasFakeSubnet = true
					}
				}
				continue
			}
			// IPv6 check: ignore loopback, link-local (fe80::/10), ULA/Fake-IP (fc00::/7), and tunnel interfaces.
			if ip.Is6() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ulaIPv6Range.Contains(ip) {
				if !isTunName && !isIgnoredVirtualInterface(iface.Name) {
					v6.HasGlobalIPv6 = true
					v6.Addresses = append(v6.Addresses, fmt.Sprintf("%s: %s", iface.Name, ip.String()))
				}
			}
		}

		if (isTunName && len(v4List) > 0) || hasFakeSubnet {
			// On macOS, utun0/utun1/utun2 often exist for Apple iCloud/Back to My Mac with only fe80:: IPv6;
			// requiring len(v4List) > 0 ensures we only report active IPv4-carrying TUN interfaces!
			tun.Active = true
			tun.Interfaces = append(tun.Interfaces, fmt.Sprintf("%s (%s)", iface.Name, strings.Join(v4List, ", ")))
		}
	}
	return tun, v6
}

func isTunnelInterfaceName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{
		"utun", "tun", "tap", "mihomo", "clash", "flclash",
		"sing-tun", "singbox", "wintun", "meta", "surge", "wireguard", "tailscale",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isIgnoredVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{"awdl", "llw", "bridge", "anpi", "ap1", "veth", "docker", "vbox", "vmnet", "wsl"} {
		if strings.HasPrefix(lower, kw) || strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func extractAddr(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.IPNet:
		if addr, ok := netip.AddrFromSlice(v.IP); ok {
			return addr.Unmap()
		}
	case *net.IPAddr:
		if addr, ok := netip.AddrFromSlice(v.IP); ok {
			return addr.Unmap()
		}
	}
	s := a.String()
	if idx := strings.IndexByte(s, '/'); idx != -1 {
		s = s[:idx]
	}
	addr, _ := netip.ParseAddr(s)
	return addr.Unmap()
}

// ShouldBypassProxy evaluates whether host matches any OS proxy bypass exception.
func ShouldBypassProxy(host string, exceptions []string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.Trim(h, "[]")
	lowerHost := strings.ToLower(h)

	if lowerHost == "localhost" || lowerHost == "127.0.0.1" || lowerHost == "::1" {
		return true
	}
	addr, parseErr := netip.ParseAddr(lowerHost)
	isIP := parseErr == nil
	if isIP && addr.IsLoopback() {
		return true
	}

	for _, raw := range exceptions {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "" {
			continue
		}
		if pat == "<local>" {
			if !isIP && !strings.Contains(lowerHost, ".") {
				return true
			}
			continue
		}
		if pat == "*" {
			return true
		}
		// CIDR pattern, e.g. 192.168.0.0/16
		if strings.Contains(pat, "/") && isIP {
			if pfx, err := netip.ParsePrefix(pat); err == nil && pfx.Contains(addr.Unmap()) {
				return true
			}
			continue
		}
		// Wildcard IP prefix, e.g. 192.168.* or 10.*
		if isIP && strings.HasSuffix(pat, "*") {
			prefix := strings.TrimSuffix(pat, "*")
			if strings.HasPrefix(lowerHost, prefix) {
				return true
			}
			continue
		}
		// Domain suffix patterns: *.example.com or .example.com or example.com
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if lowerHost == pat[2:] || strings.HasSuffix(lowerHost, suffix) {
				return true
			}
			continue
		}
		if strings.HasPrefix(pat, ".") {
			if lowerHost == pat[1:] || strings.HasSuffix(lowerHost, pat) {
				return true
			}
			continue
		}
		if lowerHost == pat || strings.HasSuffix(lowerHost, "."+pat) {
			return true
		}
	}
	return false
}

// ProxyURLForRequest selects the proxy URL for req based on SystemProxy.
func ProxyURLForRequest(sp SystemProxy, req *http.Request) (*url.URL, error) {
	if !sp.Enabled || req == nil || req.URL == nil {
		return nil, nil
	}
	if ShouldBypassProxy(req.URL.Hostname(), sp.Exceptions) {
		return nil, nil
	}
	var raw string
	switch strings.ToLower(req.URL.Scheme) {
	case "https":
		raw = firstNonEmpty(sp.HTTPSProxy, sp.HTTPProxy, sp.SOCKSProxy)
	default:
		raw = firstNonEmpty(sp.HTTPProxy, sp.HTTPSProxy, sp.SOCKSProxy)
	}
	if raw == "" {
		return nil, nil
	}
	return url.Parse(raw)
}

// NewHTTPClient creates an HTTP client configured with sp (or direct if sp.Enabled is false).
func NewHTTPClient(sp SystemProxy, timeout time.Duration, forceNetwork string, insecureTLS bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	tr := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			return ProxyURLForRequest(sp, req)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if forceNetwork != "" {
				network = forceNetwork
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          32,
		IdleConnTimeout:       15 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureTLS, //nolint:gosec // Diagnostic probing across CDN/IP endpoints requires inspecting responses even on cert mismatch.
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout + 2*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Do not follow redirects so we inspect the exact target domain's edge headers.
			return http.ErrUseLastResponse
		},
	}
}

// DialTarget opens a TCP connection to address ("host:port"), routing through SystemProxy
// if enabled and not bypassed. It returns the connection and whether SystemProxy was used.
func DialTarget(ctx context.Context, sp SystemProxy, address string, timeout time.Duration) (net.Conn, bool, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, false, fmt.Errorf("invalid address %q: %w", address, err)
	}
	dialer := &net.Dialer{Timeout: timeout}

	if !sp.Enabled || ShouldBypassProxy(host, sp.Exceptions) {
		conn, err := dialer.DialContext(ctx, "tcp", address)
		return conn, false, err
	}

	rawProxy := firstNonEmpty(sp.HTTPSProxy, sp.HTTPProxy, sp.SOCKSProxy)
	if rawProxy == "" {
		conn, err := dialer.DialContext(ctx, "tcp", address)
		return conn, false, err
	}

	pu, err := url.Parse(rawProxy)
	if err != nil {
		conn, dialErr := dialer.DialContext(ctx, "tcp", address)
		return conn, false, dialErr
	}

	if strings.HasPrefix(strings.ToLower(pu.Scheme), "socks") {
		var auth *proxy.Auth
		if pu.User != nil {
			pwd, _ := pu.User.Password()
			auth = &proxy.Auth{User: pu.User.Username(), Password: pwd}
		}
		sd, err := proxy.SOCKS5("tcp", pu.Host, auth, dialer)
		if err != nil {
			return nil, false, fmt.Errorf("create socks5 dialer: %w", err)
		}
		if cd, ok := sd.(proxy.ContextDialer); ok {
			conn, err := cd.DialContext(ctx, "tcp", address)
			return conn, true, err
		}
		conn, err := sd.Dial("tcp", address)
		return conn, true, err
	}

	// HTTP CONNECT tunnel
	pConn, err := dialer.DialContext(ctx, "tcp", pu.Host)
	if err != nil {
		return nil, false, fmt.Errorf("dial proxy %s: %w", pu.Host, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = pConn.SetDeadline(deadline)
	} else if timeout > 0 {
		_ = pConn.SetDeadline(time.Now().Add(timeout))
	}

	var hdr strings.Builder
	fmt.Fprintf(&hdr, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n", address, address)
	if pu.User != nil {
		pwd, _ := pu.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pwd))
		fmt.Fprintf(&hdr, "Proxy-Authorization: Basic %s\r\n", token)
	}
	hdr.WriteString("\r\n")

	if _, err := io.WriteString(pConn, hdr.String()); err != nil {
		_ = pConn.Close()
		return nil, true, fmt.Errorf("write CONNECT to proxy: %w", err)
	}

	br := bufio.NewReader(pConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = pConn.Close()
		return nil, true, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = pConn.Close()
		return nil, true, fmt.Errorf("proxy CONNECT status %d (%s)", resp.StatusCode, resp.Status)
	}
	_ = pConn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: pConn, r: br}, true, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

func normalizeProxyURL(raw, defaultScheme string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = defaultScheme + "://" + s
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
