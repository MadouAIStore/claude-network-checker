//go:build darwin

package sysnet

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

func readOSProxy(ctx context.Context) SystemProxy {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cctx, "scutil", "--proxy").Output()
	if err != nil {
		return SystemProxy{Source: "macOS 系统设置"}
	}
	return ParseScutilProxy(string(out))
}

func lookupDefaultRouteInterface(ctx context.Context) string {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(cctx, "route", "-n", "get", "8.8.8.8").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return ""
}
