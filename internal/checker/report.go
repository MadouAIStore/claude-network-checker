package checker

import (
	"fmt"
	"strings"
)

// FormatReport renders a clean, support-friendly diagnostic report in plain text / Markdown
// suitable for pasting into chats, tickets, or notes. When maskDirect is true, the user's
// home broadband IP is partially masked for privacy.
func FormatReport(rep *ScanReport, maskDirect bool) string {
	if rep == nil {
		return ""
	}
	var b strings.Builder

	b.WriteString("# Claude 网络分流与防封环境检测报告\n")
	fmt.Fprintf(&b, "- 检测时间：%s（耗时 %.1f 秒）\n", rep.FinishedAt.Format("2006-01-02 15:04:05"), float64(rep.DurationMs)/1000.0)
	fmt.Fprintf(&b, "- 运行平台：%s / %s\n", rep.Env.OS, rep.Env.Arch)
	fmt.Fprintf(&b, "- 系统代理：%s\n", rep.Env.Proxy.Summary())
	if rep.Env.TUN.Active {
		fmt.Fprintf(&b, "- TUN 虚拟网卡：已启用 (%s)\n", strings.Join(rep.Env.TUN.Interfaces, "; "))
	} else {
		b.WriteString("- TUN 虚拟网卡：未检测到\n")
	}
	if rep.ClashConnected {
		fmt.Fprintf(&b, "- Clash 内核关联：已连接 (%s)\n", rep.ClashVersion)
	}

	b.WriteString("\n## 一、核心结论\n")
	fmt.Fprintf(&b, "- 总体评估：%s\n", rep.Summary.Headline)
	if rep.PrimaryExit != nil {
		org := rep.PrimaryExit.Org
		if org != "" {
			org = " · " + org
		}
		fmt.Fprintf(&b, "- Claude 主出口 IP：%s (%s%s)\n", rep.PrimaryExit.IP, rep.PrimaryExit.DisplayLocation(), org)
	} else {
		b.WriteString("- Claude 主出口 IP：未获取到（连接失败）\n")
	}
	if rep.DirectExit != nil {
		dip := rep.DirectExit.IP
		if maskDirect {
			dip = MaskIP(dip)
		}
		fmt.Fprintf(&b, "- 本机宽带直连 IP：%s (%s)\n", dip, rep.DirectExit.CountryName)
	}
	fmt.Fprintf(&b, "- IPv6 防泄露状态：%s\n", rep.IPv6.Summary)
	fmt.Fprintf(&b, "- 规则统计（共 %d 项）：通过 %d · 出口不一致 %d · 泄露/高危 %d · 连接异常 %d\n",
		rep.Summary.Total, rep.Summary.PassCount, rep.Summary.MismatchCount, rep.Summary.LeakCount, rep.Summary.ErrorCount)

	if len(rep.Summary.UniqueExitIPs) > 0 {
		b.WriteString("\n## 二、检测到的出口 IP 汇总\n")
		for _, g := range rep.Summary.UniqueExitIPs {
			ipDisp := g.IP
			if maskDirect && rep.DirectExit != nil && g.IP == rep.DirectExit.IP {
				ipDisp = MaskIP(ipDisp) + " [宽带直连]"
			}
			org := g.Org
			if org != "" {
				org = " · " + org
			}
			fmt.Fprintf(&b, "- %s — %s%s\n", ipDisp, g.DisplayLocation(), org)
		}
	}

	// Highlight abnormal items first so support or the user sees issues immediately!
	var abnormal []TargetResult
	for _, r := range rep.Results {
		if r.Verdict != VerdictPass {
			abnormal = append(abnormal, r)
		}
	}
	if len(abnormal) > 0 {
		b.WriteString("\n## 三、异常与需修复项明细\n")
		for _, r := range abnormal {
			label := r.ExitLabel
			if maskDirect && rep.DirectExit != nil && rep.DirectExit.IP != "" {
				label = strings.ReplaceAll(label, rep.DirectExit.IP, MaskIP(rep.DirectExit.IP))
			}
			detail := r.Detail
			if maskDirect && rep.DirectExit != nil && rep.DirectExit.IP != "" {
				detail = strings.ReplaceAll(detail, rep.DirectExit.IP, MaskIP(rep.DirectExit.IP))
			}
			fmt.Fprintf(&b, "- [%s] %s (%s) → %s | %s\n",
				verdictTag(r.Verdict), r.Target.Value, r.Target.CategoryTitle, label, detail)
		}
	}

	if len(rep.Summary.AdviceItems) > 0 {
		b.WriteString("\n## 四、排查与修复建议\n")
		for i, adv := range rep.Summary.AdviceItems {
			if maskDirect && rep.DirectExit != nil && rep.DirectExit.IP != "" {
				adv = strings.ReplaceAll(adv, rep.DirectExit.IP, MaskIP(rep.DirectExit.IP))
			}
			if maskDirect && rep.IPv6.DirectIPv6 != "" {
				adv = strings.ReplaceAll(adv, rep.IPv6.DirectIPv6, MaskIP(rep.IPv6.DirectIPv6))
			}
			fmt.Fprintf(&b, "%d. %s\n", i+1, adv)
		}
	}

	b.WriteString("\n## 五、全部 63 项检测明细\n")
	for _, r := range rep.Results {
		label := r.ExitLabel
		if maskDirect && rep.DirectExit != nil && rep.DirectExit.IP != "" {
			label = strings.ReplaceAll(label, rep.DirectExit.IP, MaskIP(rep.DirectExit.IP))
		}
		nodeInfo := ""
		if r.ClashRoute != nil && r.ClashRoute.LeafNode != "" {
			nodeInfo = " [节点: " + r.ClashRoute.LeafNode + "]"
		}
		fmt.Fprintf(&b, "- [%s] %-35s | %s%s (%dms)\n",
			verdictTag(r.Verdict), r.Target.Value, label, nodeInfo, r.LatencyMs)
	}

	b.WriteString("\n---\n参考配置指南：https://madouai.store/blog/claude-network-setup\n")
	return b.String()
}

// FormatClashRules outputs ready-to-paste Clash / Mihomo / Surge rules for either abnormal items or all 63 items.
func FormatClashRules(targets []Target, groupName string) string {
	if strings.TrimSpace(groupName) == "" {
		groupName = "Claude"
	}
	var b strings.Builder
	b.WriteString("# Claude 分流规则清单（请置于 GEOIP,CN 与 MATCH 之前，并固定单一节点）\n")
	for _, t := range targets {
		if t.Kind == KindIPCIDR {
			fmt.Fprintf(&b, "  - IP-CIDR,%s,%s,no-resolve\n", t.Value, groupName)
		} else {
			fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,%s,%s\n", t.Value, groupName)
		}
	}
	return b.String()
}

func verdictTag(v Verdict) string {
	switch v {
	case VerdictPass:
		return "通过"
	case VerdictMismatch:
		return "不一致"
	case VerdictLeak:
		return "泄露/高危"
	case VerdictError:
		return "连接异常"
	default:
		return string(v)
	}
}
