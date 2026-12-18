package main

import (
	"os"
	"testing"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
)

// The same credential-free fixture is compared against the Dart generator.
// Parsing exercises the actual bundled Mihomo, without activating its runtime.
func TestAIFixedResidentialRoute(t *testing.T) {
	data, err := os.ReadFile("testdata/ai_fixed_route.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	proxy := cfg.Proxies["BettBox-AI-Residential"]
	if proxy == nil || proxy.Type() != C.Socks5 || proxy.ProxyInfo().DialerProxy != "Airport" {
		t.Fatal("residential proxy must use the concrete airport node")
	}
	for _, tc := range []struct {
		process string
		network C.NetWork
		want    string
	}{
		{"Claude.exe", C.TCP, "BettBox-AI-Residential"},
		{"CLAUDE.EXE", C.UDP, "REJECT"},
		{"browser.exe", C.TCP, "DIRECT"},
	} {
		metadata := &C.Metadata{Process: tc.process, NetWork: tc.network}
		got := ""
		for _, rule := range cfg.Rules {
			if matched, adapter := rule.Match(metadata, C.RuleMatchHelper{}); matched {
				got = adapter
				break
			}
		}
		if got != tc.want {
			t.Errorf("%s/%s routed to %q, want %q", tc.process, tc.network, got, tc.want)
		}
	}
}
