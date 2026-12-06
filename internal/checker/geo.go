package checker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"claude-network-checker/internal/sysnet"
)

// IPGeo holds public IP geolocation and ASN/ISP metadata.
type IPGeo struct {
	IP          string `json:"ip"`
	CountryCode string `json:"countryCode,omitempty"`
	CountryName string `json:"countryName,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	Org         string `json:"org,omitempty"`
	Unsupported bool   `json:"unsupported"` // True if region is blocked/high-risk for Claude (e.g. CN, HK, MO, RU)
}

// DisplayLocation returns a concise human-readable location label for UI cards and rows.
func (g IPGeo) DisplayLocation() string {
	var parts []string
	if g.CountryName != "" {
		parts = append(parts, g.CountryName)
	} else if g.CountryCode != "" {
		parts = append(parts, CountryDisplayName(g.CountryCode))
	}
	if g.City != "" && g.City != g.CountryName {
		parts = append(parts, g.City)
	} else if g.Region != "" && g.Region != g.CountryName {
		parts = append(parts, g.Region)
	}
	return strings.Join(parts, " · ")
}

var countryNames = map[string]string{
	"US": "美国", "JP": "日本", "SG": "新加坡", "GB": "英国", "DE": "德国",
	"KR": "韩国", "TW": "中国台湾", "HK": "中国香港", "MO": "中国澳门", "CN": "中国大陆",
	"CA": "加拿大", "AU": "澳大利亚", "NZ": "新西兰", "FR": "法国", "NL": "荷兰",
	"CH": "瑞士", "SE": "瑞典", "FI": "芬兰", "NO": "挪威", "DK": "丹麦",
	"IE": "爱尔兰", "IT": "意大利", "ES": "西班牙", "AT": "奥地利", "BE": "比利时",
	"PL": "波兰", "CZ": "捷克", "IN": "印度", "MY": "马来西亚", "TH": "泰国",
	"PH": "菲律宾", "ID": "印尼", "VN": "越南", "TR": "土耳其", "AE": "阿联酋",
	"IL": "以色列", "BR": "巴西", "AR": "阿根廷", "CL": "智利", "MX": "墨西哥",
	"ZA": "南非", "RU": "俄罗斯", "BY": "白俄罗斯", "IR": "伊朗", "KP": "朝鲜",
}

// unsupportedClaudeRegions lists ISO country/region codes where Claude accounts face immediate blocks or suspension.
var unsupportedClaudeRegions = map[string]bool{
	"CN": true,
	"HK": true,
	"MO": true,
	"RU": true,
	"BY": true,
	"IR": true,
	"KP": true,
	"SY": true,
	"CU": true,
}

// CountryDisplayName converts a 2-letter ISO code into Chinese name (or returns the code itself).
func CountryDisplayName(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if name, ok := countryNames[c]; ok {
		return name
	}
	return c
}

// IsUnsupportedClaudeRegion reports whether the 2-letter ISO region is unsupported by Anthropic.
func IsUnsupportedClaudeRegion(code string) bool {
	return unsupportedClaudeRegions[strings.ToUpper(strings.TrimSpace(code))]
}

// GeoResolver resolves and caches IPGeo metadata across a scan session.
type GeoResolver struct {
	mu      sync.Mutex
	cache   map[string]IPGeo
	httpCli *http.Client
}

// NewGeoResolver creates a cached IP geo lookup helper using sp.
func NewGeoResolver(sp sysnet.SystemProxy) *GeoResolver {
	return &GeoResolver{
		cache:   make(map[string]IPGeo, 16),
		httpCli: sysnet.NewHTTPClient(sp, 3500*time.Millisecond, "", false),
	}
}

// SeedHint stores a country hint (e.g. from Cloudflare /cdn-cgi/trace loc=US) if IP is not yet enriched.
func (gr *GeoResolver) SeedHint(ip, countryCode string) {
	ip = strings.TrimSpace(ip)
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if ip == "" || cc == "" {
		return
	}
	gr.mu.Lock()
	defer gr.mu.Unlock()
	if existing, ok := gr.cache[ip]; ok && existing.CountryCode != "" {
		return
	}
	gr.cache[ip] = IPGeo{
		IP:          ip,
		CountryCode: cc,
		CountryName: CountryDisplayName(cc),
		Unsupported: IsUnsupportedClaudeRegion(cc),
	}
}

// Resolve enriches ip with country, region, city, and ASN/org, using cache when available.
func (gr *GeoResolver) Resolve(ctx context.Context, ip, fallbackCountry string) IPGeo {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return IPGeo{}
	}

	gr.mu.Lock()
	cached, hasCached := gr.cache[ip]
	if hasCached && cached.Org != "" && cached.CountryCode != "" {
		gr.mu.Unlock()
		return cached
	}
	gr.mu.Unlock()

	cc := strings.ToUpper(strings.TrimSpace(fallbackCountry))
	if cc == "" && hasCached {
		cc = cached.CountryCode
	}
	base := IPGeo{
		IP:          ip,
		CountryCode: cc,
		CountryName: CountryDisplayName(cc),
		Unsupported: IsUnsupportedClaudeRegion(cc),
	}

	rctx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
	defer cancel()

	// Query ipinfo.io/<ip>/json
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, "https://ipinfo.io/"+ip+"/json", nil)
	if err == nil {
		req.Header.Set("User-Agent", "curl/8.6.0")
		req.Header.Set("Accept", "application/json")
		if resp, err := gr.httpCli.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var payload struct {
					IP      string `json:"ip"`
					City    string `json:"city"`
					Region  string `json:"region"`
					Country string `json:"country"`
					Org     string `json:"org"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&payload) == nil && payload.Country != "" {
					c := strings.ToUpper(strings.TrimSpace(payload.Country))
					base.CountryCode = c
					base.CountryName = CountryDisplayName(c)
					base.City = strings.TrimSpace(payload.City)
					base.Region = strings.TrimSpace(payload.Region)
					base.Org = strings.TrimSpace(payload.Org)
					base.Unsupported = IsUnsupportedClaudeRegion(c)
				}
			}
		}
	}

	gr.mu.Lock()
	gr.cache[ip] = base
	gr.mu.Unlock()
	return base
}

var reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// ProbeDomesticDirectIP detects the user's domestic/ISP direct IPv4 address.
// Even when TUN/Rule mode is enabled, domestic CN endpoints match GEOIP,CN,DIRECT
// in standard split-tunnel configs, revealing the real broadband IP so we can catch leaks.
func ProbeDomesticDirectIP(ctx context.Context) *IPGeo {
	// Bypass system proxy explicitly so System-Proxy-only setups always reveal true ISP IP,
	// and TUN Rule-mode setups hit CN direct rules.
	directCli := sysnet.NewHTTPClient(sysnet.SystemProxy{Enabled: false}, 3*time.Second, "tcp4", true)

	// 1. Tencent checktime JSON endpoint (fast, UTF-8, CN CDN)
	if ip := fetchQQChecktimeIP(ctx, directCli); ip != "" {
		return &IPGeo{
			IP:          ip,
			CountryCode: "CN",
			CountryName: "中国大陆 (宽带直连)",
			Unsupported: true,
		}
	}

	// 2. PConline IP JSON endpoint fallback
	if ip := fetchPConlineIP(ctx, directCli); ip != "" {
		return &IPGeo{
			IP:          ip,
			CountryCode: "CN",
			CountryName: "中国大陆 (宽带直连)",
			Unsupported: true,
		}
	}

	return nil
}

func fetchQQChecktimeIP(ctx context.Context, cli *http.Client) string {
	cctx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://vv.video.qq.com/checktime?otype=ojson", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := cli.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	var data struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &data) == nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(data.IP)); err == nil && addr.Is4() {
			return addr.String()
		}
	}
	if m := reIPv4.FindString(string(body)); m != "" {
		if addr, err := netip.ParseAddr(m); err == nil && addr.Is4() {
			return addr.String()
		}
	}
	return ""
}

func fetchPConlineIP(ctx context.Context, cli *http.Client) string {
	cctx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://whois.pconline.com.cn/ipJson.jsp?json=true", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := cli.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	if m := reIPv4.FindString(string(body)); m != "" {
		if addr, err := netip.ParseAddr(m); err == nil && addr.Is4() {
			return addr.String()
		}
	}
	return ""
}

// ParseCFTrace parses a Cloudflare `/cdn-cgi/trace` key=value response body.
func ParseCFTrace(body string) (ip, loc, colo string, ok bool) {
	for _, line := range strings.Split(body, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch k {
		case "ip":
			ip = strings.TrimSpace(v)
		case "loc":
			loc = strings.ToUpper(strings.TrimSpace(v))
		case "colo":
			colo = strings.ToUpper(strings.TrimSpace(v))
		}
	}
	if addr, err := netip.ParseAddr(ip); err == nil && addr.IsValid() {
		return addr.String(), loc, colo, true
	}
	return "", "", "", false
}

// MaskIP masks the middle octets/segments of an IP address for safe screenshot/report sharing.
func MaskIP(ip string) string {
	s := strings.TrimSpace(ip)
	if s == "" {
		return ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	if addr.Is4() {
		parts := strings.Split(addr.String(), ".")
		if len(parts) == 4 {
			return fmt.Sprintf("%s.%s.*.*", parts[0], parts[1])
		}
	}
	if addr.Is6() {
		parts := strings.Split(addr.String(), ":")
		if len(parts) >= 3 {
			return parts[0] + ":" + parts[1] + ":*:*:" + parts[len(parts)-1]
		}
	}
	return s
}
