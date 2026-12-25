package ssrfguard_test

import (
	"net"
	"testing"

	"github.com/shizukutanaka/blrcs/internal/ssrfguard"
)

func TestIsBlockedIP(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
	}{
		{"127.0.0.1", true},
		{"10.1.2.3", true},
		{"10.0.0.5", true},
		{"192.168.0.1", true},
		{"192.168.1.1", true},
		{"172.16.5.5", true},
		{"172.16.0.1", true},
		{"169.254.169.254", true},
		{"0.0.0.0", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"::1", true},
		{"fc00::1", true},
		{"::ffff:127.0.0.1", true},
		{"198.18.0.1", true},
		{"198.19.255.254", true},
		{"198.19.255.255", true},
		{"192.0.2.1", true},
		{"198.51.100.1", true},
		{"203.0.113.1", true},
		{"192.0.0.1", true},
		{"192.0.0.8", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		{"224.0.0.1", true},
		{"ff02::1", true},
		{"2001:db8::1", true},
		{"2001:2::1", true},
		{"3fff::1", true},
		{"100::1", true},
		{"100:0:0:1::1", true},
		{"5f00::1", true},
		{"2002:7f00:1::1", true},
		{"2002:0a00:1::1", true},
		{"64:ff9b::a00:1", true},
		{"64:ff9b::7f00:1", true},
		{"64:ff9b:1::a00:1", true},
		{"2606:4700::5efe:10.0.0.1", true},
		{"2606:4700::5efe:127.0.0.1", true},
		{"2606:4700::5efe:192.0.2.1", true},
		{"fc00::5efe:808:808", true},
		{"2606:4700::5efe:8.8.8.8", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"93.184.216.34", false},
		{"2606:4700:4700::1111", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
		{"2001:4860:4860::8888", false},
		{"64:ff9b::808:808", false},
		{"64:ff9b:1::808:808", false},
		{"2002:808:808::", false},
	}
	for _, c := range cases {
		t.Run(c.ip, func(t *testing.T) {
			ip := net.ParseIP(c.ip)
			if ip == nil {
				t.Fatalf("bad test IP %q", c.ip)
			}
			if got := ssrfguard.IsBlockedIP(ip); got != c.blocked {
				t.Errorf("IsBlockedIP(%s): got %v want %v", c.ip, got, c.blocked)
			}
		})
	}
}
