//go:build windows

package sysnet

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func readOSProxy(_ context.Context) SystemProxy {
	sp := SystemProxy{Source: "Windows 系统代理"}

	k, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE,
	)
	if err != nil {
		return sp
	}
	defer k.Close()

	if pac, _, err := k.GetStringValue("AutoConfigURL"); err == nil && strings.TrimSpace(pac) != "" {
		sp.PACURL = strings.TrimSpace(pac)
	}

	proxyEnable, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || proxyEnable == 0 {
		return sp
	}

	proxyServer, _, err := k.GetStringValue("ProxyServer")
	if err != nil || strings.TrimSpace(proxyServer) == "" {
		return sp
	}

	override, _, _ := k.GetStringValue("ProxyOverride")
	ApplyWindowsProxyStrings(&sp, proxyServer, override)
	return sp
}

func lookupDefaultRouteInterface(_ context.Context) string {
	return ""
}
