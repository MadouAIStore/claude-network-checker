//go:build !darwin && !windows

package sysnet

import "context"

func readOSProxy(ctx context.Context) SystemProxy {
	_ = ctx
	return readEnvProxy()
}

func lookupDefaultRouteInterface(_ context.Context) string {
	return ""
}
