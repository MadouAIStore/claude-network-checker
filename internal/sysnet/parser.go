package sysnet

import (
	"fmt"
	"strings"
)

// ParseScutilProxy parses the text output of macOS `scutil --proxy`.
func ParseScutilProxy(output string) SystemProxy {
	sp := SystemProxy{Source: "macOS 系统设置"}
	kv := make(map[string]string)
	inExceptions := false

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "ExceptionsList :") && strings.HasSuffix(line, "{") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if idx := strings.Index(line, ":"); idx != -1 {
				val := strings.TrimSpace(line[idx+1:])
				if val != "" {
					sp.Exceptions = append(sp.Exceptions, val)
				}
			}
			continue
		}
		if idx := strings.Index(line, ":"); idx != -1 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			kv[k] = v
		}
	}

	if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" && kv["HTTPPort"] != "" {
		sp.HTTPProxy = fmt.Sprintf("http://%s:%s", kv["HTTPProxy"], kv["HTTPPort"])
		sp.Enabled = true
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" && kv["HTTPSPort"] != "" {
		sp.HTTPSProxy = fmt.Sprintf("http://%s:%s", kv["HTTPSProxy"], kv["HTTPSPort"])
		sp.Enabled = true
	}
	if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" && kv["SOCKSPort"] != "" {
		sp.SOCKSProxy = fmt.Sprintf("socks5://%s:%s", kv["SOCKSProxy"], kv["SOCKSPort"])
		sp.Enabled = true
	}
	if kv["ProxyAutoConfigEnable"] == "1" && kv["ProxyAutoConfigURLString"] != "" {
		sp.PACURL = kv["ProxyAutoConfigURLString"]
	}
	return sp
}

// ApplyWindowsProxyStrings parses Windows Registry ProxyServer and ProxyOverride values.
func ApplyWindowsProxyStrings(sp *SystemProxy, proxyServer, proxyOverride string) {
	ps := strings.TrimSpace(proxyServer)
	if ps == "" {
		return
	}
	if strings.Contains(ps, "=") {
		for _, part := range strings.Split(ps, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok || strings.TrimSpace(v) == "" {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "http":
				sp.HTTPProxy = normalizeProxyURL(v, "http")
				sp.Enabled = true
			case "https":
				sp.HTTPSProxy = normalizeProxyURL(v, "http")
				sp.Enabled = true
			case "socks", "socks5":
				sp.SOCKSProxy = normalizeProxyURL(v, "socks5")
				sp.Enabled = true
			}
		}
	} else {
		norm := normalizeProxyURL(ps, "http")
		sp.HTTPProxy = norm
		sp.HTTPSProxy = norm
		sp.Enabled = true
	}

	for _, item := range strings.Split(proxyOverride, ";") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			sp.Exceptions = append(sp.Exceptions, trimmed)
		}
	}
}
