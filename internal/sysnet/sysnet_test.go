package sysnet

import (
	"net/netip"
	"testing"
)

func TestIsFakeIP(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{name: "clash fake-ip start", ip: "198.18.0.1", want: true},
		{name: "clash fake-ip upper half", ip: "198.19.254.12", want: true},
		{name: "outside fake-ip 198.20", ip: "198.20.0.1", want: false},
		{name: "alt fake-ip 28/8", ip: "28.0.0.5", want: true},
		{name: "normal public ipv4", ip: "75.36.80.38", want: false},
		{name: "fake ipv6", ip: "fc00::1234", want: true},
		{name: "cloudflare ipv6", ip: "2606:4700:4700::1111", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if got := IsFakeIP(addr); got != tc.want {
				t.Fatalf("IsFakeIP(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestShouldBypassProxy(t *testing.T) {
	exceptions := []string{"*.local", "192.168.*", "10.0.0.0/8", "<local>", ".internal.corp"}
	tests := []struct {
		name string
		host string
		want bool
	}{
		{name: "loopback localhost", host: "localhost", want: true},
		{name: "loopback v4", host: "127.0.0.1:8080", want: true},
		{name: "bonjour local", host: "macbook.local", want: true},
		{name: "wildcard ipv4", host: "192.168.1.20", want: true},
		{name: "cidr match", host: "10.12.34.56", want: true},
		{name: "single label host <local>", host: "intranet", want: true},
		{name: "leading dot suffix", host: "api.internal.corp", want: true},
		{name: "claude main domain", host: "claude.ai", want: false},
		{name: "anthropic cidr ip", host: "160.79.104.10", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldBypassProxy(tc.host, exceptions); got != tc.want {
				t.Fatalf("ShouldBypassProxy(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestParseScutilAndWindowsProxy(t *testing.T) {
	t.Run("macOS scutil output", func(t *testing.T) {
		raw := `<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : *.local
    2 : 192.168.0.0/16
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}`
		sp := ParseScutilProxy(raw)
		if !sp.Enabled {
			t.Fatal("expected proxy to be enabled")
		}
		if sp.HTTPSProxy != "http://127.0.0.1:7890" {
			t.Fatalf("unexpected HTTPSProxy: %s", sp.HTTPSProxy)
		}
		if sp.SOCKSProxy != "socks5://127.0.0.1:7891" {
			t.Fatalf("unexpected SOCKSProxy: %s", sp.SOCKSProxy)
		}
		if len(sp.Exceptions) != 3 {
			t.Fatalf("expected 3 exceptions, got %v", sp.Exceptions)
		}
	})

	t.Run("Windows unified proxy string", func(t *testing.T) {
		var sp SystemProxy
		ApplyWindowsProxyStrings(&sp, "127.0.0.1:7897", "localhost;127.*;192.168.*;<local>")
		if !sp.Enabled || sp.HTTPSProxy != "http://127.0.0.1:7897" {
			t.Fatalf("unexpected Windows proxy: %+v", sp)
		}
		if len(sp.Exceptions) != 4 {
			t.Fatalf("unexpected exceptions: %v", sp.Exceptions)
		}
	})

	t.Run("Windows per-scheme proxy string", func(t *testing.T) {
		var sp SystemProxy
		ApplyWindowsProxyStrings(&sp, "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891", "<local>")
		if !sp.Enabled || sp.HTTPSProxy != "http://127.0.0.1:7890" || sp.SOCKSProxy != "socks5://127.0.0.1:7891" {
			t.Fatalf("unexpected per-scheme Windows proxy: %+v", sp)
		}
	})
}
