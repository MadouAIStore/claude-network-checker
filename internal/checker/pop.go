package checker

import (
	"net/http"
	"regexp"
	"strings"
)

// EdgePoP represents an inferred CDN edge Point-of-Presence from HTTP response headers.
type EdgePoP struct {
	Provider    string `json:"provider,omitempty"`
	Code        string `json:"code,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	Label       string `json:"label,omitempty"`
}

type iataGeo struct {
	Country string
	City    string
}

var iataTable = map[string]iataGeo{
	// Mainland China (Leak detection!)
	"SHA": {"CN", "上海"}, "PVG": {"CN", "上海"}, "PEK": {"CN", "北京"}, "PKX": {"CN", "北京"},
	"CAN": {"CN", "广州"}, "SZX": {"CN", "深圳"}, "CTU": {"CN", "成都"}, "TFU": {"CN", "成都"},
	"CKG": {"CN", "重庆"}, "HGH": {"CN", "杭州"}, "NKG": {"CN", "南京"}, "WUH": {"CN", "武汉"},
	"XIY": {"CN", "西安"}, "TSN": {"CN", "天津"}, "TAO": {"CN", "青岛"}, "CGO": {"CN", "郑州"},
	"CSX": {"CN", "长沙"}, "XMN": {"CN", "厦门"}, "FOC": {"CN", "福州"}, "KMG": {"CN", "昆明"},
	"SHE": {"CN", "沈阳"}, "DLC": {"CN", "大连"}, "HRB": {"CN", "哈尔滨"}, "TNA": {"CN", "济南"},

	// Hong Kong / Macau / Taiwan
	"HKG": {"HK", "中国香港"}, "MFM": {"MO", "中国澳门"},
	"TPE": {"TW", "台北"}, "KHH": {"TW", "高雄"},

	// Asia-Pacific
	"NRT": {"JP", "东京"}, "HND": {"JP", "东京"}, "KIX": {"JP", "大阪"}, "FUK": {"JP", "福冈"}, "NGO": {"JP", "名古屋"},
	"SIN": {"SG", "新加坡"},
	"ICN": {"KR", "首尔"}, "GMP": {"KR", "首尔"},
	"KUL": {"MY", "吉隆坡"}, "BKK": {"TH", "曼谷"}, "MNL": {"PH", "马尼拉"}, "CGK": {"ID", "雅加达"},
	"SGN": {"VN", "胡志明市"}, "HAN": {"VN", "河内"},
	"BOM": {"IN", "孟买"}, "DEL": {"IN", "新德里"}, "MAA": {"IN", "钦奈"}, "BLR": {"IN", "班加罗尔"},
	"SYD": {"AU", "悉尼"}, "MEL": {"AU", "墨尔本"}, "PER": {"AU", "珀斯"}, "BNE": {"AU", "布里斯班"},
	"AKL": {"NZ", "奥克兰"},

	// North America
	"LAX": {"US", "洛杉矶"}, "SJC": {"US", "圣何塞"}, "SFO": {"US", "旧金山"}, "SEA": {"US", "西雅图"},
	"PDX": {"US", "波特兰"}, "SAN": {"US", "圣迭戈"}, "PHX": {"US", "凤凰城"}, "LAS": {"US", "拉斯维加斯"},
	"SLC": {"US", "盐湖城"}, "DEN": {"US", "丹佛"}, "DFW": {"US", "达拉斯"}, "IAH": {"US", "休斯顿"},
	"AUS": {"US", "奥斯汀"}, "ORD": {"US", "芝加哥"}, "MSP": {"US", "明尼阿波利斯"}, "STL": {"US", "圣路易斯"},
	"MCI": {"US", "堪萨斯城"}, "DTW": {"US", "底特律"}, "CMH": {"US", "哥伦布"}, "ATL": {"US", "亚特兰大"},
	"MIA": {"US", "迈阿密"}, "TPA": {"US", "坦帕"}, "MCO": {"US", "奥兰多"}, "CLT": {"US", "夏洛特"},
	"IAD": {"US", "弗吉尼亚/阿什本"}, "DCA": {"US", "华盛顿"}, "EWR": {"US", "纽瓦克/纽约"},
	"JFK": {"US", "纽约"}, "LGA": {"US", "纽约"}, "BOS": {"US", "波士顿"}, "PHL": {"US", "费城"},
	"BUF": {"US", "布法罗"}, "HNL": {"US", "檀香山"},
	"YYZ": {"CA", "多伦多"}, "YVR": {"CA", "温哥华"}, "YUL": {"CA", "蒙特利尔"}, "YYC": {"CA", "卡尔加里"},

	// Europe
	"LHR": {"GB", "伦敦"}, "MAN": {"GB", "曼彻斯特"},
	"FRA": {"DE", "法兰克福"}, "MUC": {"DE", "慕尼黑"}, "DUS": {"DE", "杜塞尔多夫"}, "BER": {"DE", "柏林"}, "HAM": {"DE", "汉堡"},
	"AMS": {"NL", "阿姆斯特丹"}, "CDG": {"FR", "巴黎"}, "MRS": {"FR", "马赛"},
	"ZRH": {"CH", "苏黎世"}, "VIE": {"AT", "维也纳"}, "BRU": {"BE", "布鲁塞尔"},
	"MAD": {"ES", "马德里"}, "BCN": {"ES", "巴塞罗那"}, "MXP": {"IT", "米兰"}, "FCO": {"IT", "罗马"},
	"DUB": {"IE", "都柏林"}, "ARN": {"SE", "斯德哥尔摩"}, "HEL": {"FI", "赫尔辛基"}, "OSL": {"NO", "奥斯陆"}, "CPH": {"DK", "哥本哈根"},
	"WAW": {"PL", "华沙"}, "PRG": {"CZ", "布拉格"},
	"DME": {"RU", "莫斯科"}, "SVO": {"RU", "莫斯科"}, "LED": {"RU", "圣彼得堡"},

	// Middle East / South America / Africa
	"DXB": {"AE", "迪拜"}, "TLV": {"IL", "特拉维夫"}, "DOH": {"QA", "多哈"},
	"GRU": {"BR", "圣保罗"}, "GIG": {"BR", "里约"}, "EZE": {"AR", "布宜诺斯艾利斯"}, "SCL": {"CL", "圣地亚哥"}, "BOG": {"CO", "波哥大"},
	"JNB": {"ZA", "约翰内斯堡"}, "CPT": {"ZA", "开普敦"},
}

var (
	reThreeUpper = regexp.MustCompile(`[A-Z]{3}`)
	bunnyPrefix  = map[string]string{
		"LA": "LAX", "NY": "JFK", "SJ": "SJC", "SE": "SEA", "CH": "ORD", "DA": "DFW", "MI": "MIA", "ASH": "IAD",
		"TY": "NRT", "OS": "KIX", "SG": "SIN", "HK": "HKG", "TW": "TPE", "KR": "ICN", "SY": "SYD",
		"UK": "LHR", "DE": "FRA", "NL": "AMS", "FR": "CDG",
	}
)

// ExtractEdgePoP inspects HTTP headers to identify CDN edge PoP code and region.
func ExtractEdgePoP(h http.Header) EdgePoP {
	if h == nil {
		return EdgePoP{}
	}

	// 1. Cloudflare CF-Ray: e.g. "8f1234567890abcd-LAX"
	if ray := strings.TrimSpace(h.Get("CF-Ray")); ray != "" {
		if idx := strings.LastIndexByte(ray, '-'); idx != -1 && len(ray)-idx-1 == 3 {
			code := strings.ToUpper(ray[idx+1:])
			return buildPoP("Cloudflare", code)
		}
	}

	// 2. AWS CloudFront: X-Amz-Cf-Pop: e.g. "LAX54-P11" or "HKG62-C1"
	if cfPop := strings.TrimSpace(h.Get("X-Amz-Cf-Pop")); len(cfPop) >= 3 {
		code := strings.ToUpper(cfPop[:3])
		if reThreeUpper.MatchString(code) {
			return buildPoP("CloudFront", code)
		}
	}

	// 3. Fastly: X-Served-By: e.g. "cache-ams-eham8680085-AMS, cache-lax-khhr7300042-LAX"
	// When Origin Shielding is active, Fastly lists [shield, edge]; the last hop is the client-facing edge PoP.
	if served := strings.TrimSpace(h.Get("X-Served-By")); served != "" {
		parts := strings.Split(served, ",")
		edge := strings.TrimSpace(parts[len(parts)-1])
		if idx := strings.LastIndexByte(edge, '-'); idx != -1 && len(edge)-idx-1 == 3 {
			code := strings.ToUpper(edge[idx+1:])
			if reThreeUpper.MatchString(code) {
				return buildPoP("Fastly", code)
			}
		}
	}

	// 4. BunnyCDN: Server: "BunnyCDN-LA1-1002"
	if srv := strings.TrimSpace(h.Get("Server")); strings.HasPrefix(srv, "BunnyCDN-") {
		parts := strings.Split(srv, "-")
		if len(parts) >= 2 {
			rawLoc := strings.TrimRight(strings.ToUpper(parts[1]), "0123456789")
			if mapped, ok := bunnyPrefix[rawLoc]; ok {
				return buildPoP("BunnyCDN", mapped)
			}
			return EdgePoP{Provider: "BunnyCDN", Code: parts[1], Label: "BunnyCDN (" + parts[1] + ")"}
		}
	}

	// 5. Vercel: X-Vercel-Id: e.g. "sfo1::abcd-1234"
	if vid := strings.TrimSpace(h.Get("X-Vercel-Id")); len(vid) >= 3 {
		code := strings.ToUpper(vid[:3])
		if reThreeUpper.MatchString(code) {
			return buildPoP("Vercel", code)
		}
	}

	return EdgePoP{}
}

func buildPoP(provider, iata string) EdgePoP {
	code := strings.ToUpper(strings.TrimSpace(iata))
	if geo, ok := iataTable[code]; ok {
		return EdgePoP{
			Provider:    provider,
			Code:        code,
			CountryCode: geo.Country,
			Label:       CountryDisplayName(geo.Country) + " · " + geo.City + " (" + code + ")",
		}
	}
	return EdgePoP{
		Provider: provider,
		Code:     code,
		Label:    provider + " (" + code + ")",
	}
}
