package main

import (
	"encoding/json"
	"os"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func managedFixture(t *testing.T) ManagedApplyParams {
	t.Helper()
	data, err := os.ReadFile("testdata/ai_fixed_route.json")
	if err != nil {
		t.Fatal(err)
	}
	return ManagedApplyParams{Candidate: string(data), Digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Generation: 1, Programs: []string{`C:\Lab\Claude.exe`}}
}

func TestManagedDedicatedInboundPinsEveryProcessToResidential(t *testing.T) {
	plan, err := prepareManaged(managedFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		process, path string
		network       C.NetWork
		want          string
	}{
		{"Claude.exe", `C:\Lab\Claude.exe`, C.TCP, managedResidential},
		{"CLAUDE.EXE", `C:\Lab\Claude.exe`, C.UDP, "REJECT"},
		{"browser.exe", `C:\Browser\browser.exe`, C.TCP, managedResidential},
		{"child.exe", `C:\Different\child.exe`, C.TCP, managedResidential},
		{"", "", C.TCP, managedResidential},
		{"browser.exe", `C:\Browser\browser.exe`, C.UDP, "REJECT"},
		{"child.exe", `C:\Different\child.exe`, C.UDP, "REJECT"},
		{"", "", C.UDP, "REJECT"},
	} {
		metadata := &C.Metadata{Process: tc.process, ProcessPath: tc.path, NetWork: tc.network}
		got := ""
		for _, rule := range plan.config.Rules {
			if match, adapter := rule.Match(metadata, C.RuleMatchHelper{}); match {
				got = adapter
				break
			}
		}
		if got != tc.want {
			t.Fatalf("process=%q network=%v got=%q want=%q", tc.process, tc.network, got, tc.want)
		}
	}
	if plan.config.General.MixedPort != 17890 || plan.config.General.AllowLan || plan.config.General.Tun.Enable || plan.config.General.Mode.String() != "rule" {
		t.Fatal("unsafe managed inbound")
	}
	if plan.config.Controller.ExternalController != "" || plan.config.Controller.ExternalControllerPipe != "" {
		t.Fatal("managed core exposed a configuration controller")
	}
}

func TestManagedDedicatedInboundDiscardsOrdinaryRoutingConfiguration(t *testing.T) {
	p := managedFixture(t)
	var candidate map[string]any
	if err := json.Unmarshal([]byte(p.Candidate), &candidate); err != nil {
		t.Fatal(err)
	}
	candidate["rules"] = []string{"RULE-SET,ordinary-provider,DIRECT", "MATCH,DIRECT"}
	candidate["sub-rules"] = map[string][]string{"ordinary": {"MATCH,DIRECT"}}
	candidate["rule-providers"] = map[string]any{"ordinary-provider": map[string]any{"type": "http", "url": "http://192.0.2.254/unused", "behavior": "domain", "path": "unused-rule-provider"}}
	candidate["proxy-providers"] = map[string]any{"ordinary-proxies": map[string]any{"type": "http", "url": "http://192.0.2.254/unused", "path": "unused-proxy-provider"}}
	candidate["proxies"] = append(candidate["proxies"].([]any), map[string]any{"name": "Unused", "type": "socks5", "server": "192.0.2.254", "port": 1})
	data, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	p.Candidate = string(data)
	plan, err := prepareManaged(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.raw.Rule) != 2 || plan.raw.Rule[0] != "NETWORK,UDP,REJECT" || plan.raw.Rule[1] != "MATCH,"+managedResidential {
		t.Fatalf("dedicated inbound has unexpected routing rules %v", plan.raw.Rule)
	}
	if len(plan.raw.SubRules) != 0 || len(plan.raw.ProxyGroup) != 0 || len(plan.raw.ProxyProvider) != 0 || len(plan.raw.RuleProvider) != 0 || len(plan.raw.Proxy) != 2 {
		t.Fatal("ordinary routing or updateable providers remained in the dedicated core")
	}
	if plan.params.Candidate != p.Candidate {
		t.Fatal("the ordinary candidate configuration was modified")
	}
}

func TestManagedPreparationRejectsMutableResidentialChain(t *testing.T) {
	p := managedFixture(t)
	var candidate map[string]any
	if err := json.Unmarshal([]byte(p.Candidate), &candidate); err != nil {
		t.Fatal(err)
	}
	proxies := candidate["proxies"].([]any)
	proxies[1].(map[string]any)["dialer-proxy"] = "Default"
	data, _ := json.Marshal(candidate)
	p.Candidate = string(data)
	if _, err := prepareManaged(p); err == nil {
		t.Fatal("mutable group was accepted as the front hop")
	}
}

func TestManagedCoreRejectsEveryLegacyMutation(t *testing.T) {
	for _, method := range []Method{setupConfigMethod, updateConfigMethod, changeProxyMethod, setStateMethod, startListenerMethod, updateExternalProviderMethod, crashMethod} {
		if managedMethodAllowed(method) {
			t.Fatalf("legacy mutation %s allowed", method)
		}
	}
	for _, method := range []Method{initClashMethod, "managedApply", "managedState", "managedProbe", "managedCommit", shutdownMethod} {
		if !managedMethodAllowed(method) {
			t.Fatalf("required managed method %s denied", method)
		}
	}
}

func TestManagedRulesSupportExactWindowsPathsWithUnicodeAndPunctuation(t *testing.T) {
	p := managedFixture(t)
	p.Programs = []string{`C:\Program Files (x86)\研发,AI)\Claude(Preview.exe`}
	plan, err := prepareManaged(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		metadata := &C.Metadata{Process: "Claude(Preview.exe", ProcessPath: p.Programs[0], NetWork: network}
		want := managedResidential
		if network == C.UDP {
			want = "REJECT"
		}
		got := ""
		for _, rule := range plan.config.Rules {
			if match, adapter := rule.Match(metadata, C.RuleMatchHelper{}); match {
				got = adapter
				break
			}
		}
		if got != want {
			t.Fatalf("network=%v got=%q want=%q", network, got, want)
		}
	}
	for _, path := range []string{`C:\Lab\..\Claude.exe`, `C:\Lab\.\Claude.exe`, `C:\Lab\Claude.exe:payload.exe`, `C:/Lab/Claude.exe`, `\\server\share\Claude.exe`} {
		p.Programs = []string{path}
		if _, err := prepareManaged(p); err == nil {
			t.Fatalf("unsafe path accepted %q", path)
		}
	}
}
