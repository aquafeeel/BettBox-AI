package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/tunnel"
)

const managedResidential = "BettBox-AI-Residential"
const managedBaseRules = "BettBoxAI-Unprotected"

var managedMode bool
var managedPlan *preparedManaged
var managedCommitted bool

type ManagedApplyParams struct {
	Candidate  string   `json:"candidate"`
	Digest     string   `json:"digest"`
	Generation uint64   `json:"generation"`
	Programs   []string `json:"programs"`
}

type preparedManaged struct {
	config      *config.Config
	raw         *config.RawConfig
	params      ManagedApplyParams
	fingerprint string
}

type ManagedState struct {
	Digest      string `json:"digest"`
	Generation  uint64 `json:"generation"`
	Fingerprint string `json:"fingerprint"`
	Committed   bool   `json:"committed"`
	LabBuild    bool   `json:"lab_build"`
	Listening   bool   `json:"listening"`
}

func managedMethodAllowed(method Method) bool {
	switch method {
	case initClashMethod, getIsInitMethod, shutdownMethod, "managedApply", "managedState", "managedProbe", "managedCommit":
		return true
	default:
		return false
	}
}

func validManagedPath(value string) bool {
	if len(value) < 8 || len(value) > 32759 || !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) || value[1:3] != `:\` || !strings.HasSuffix(strings.ToLower(value), ".exe") || strings.ContainsAny(value[2:], ":/\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(value[3:], `\`) {
		if part == "" || part == "." || part == ".." || strings.TrimRight(part, ". ") != part {
			return false
		}
	}
	return true
}

func managedProcessRule(kind, value string) string {
	// Logic-rule syntax uses parentheses and commas as delimiters. Hex escapes
	// preserve exact matching for normal Windows paths such as Program Files (x86).
	pattern := regexp.QuoteMeta(value)
	pattern = strings.NewReplacer(`\(`, `\x28`, `\)`, `\x29`, ",", `\x2c`).Replace(pattern)
	return kind + "-REGEX,^" + pattern + "$"
}

func prepareManaged(params ManagedApplyParams) (*preparedManaged, error) {
	invalid := errors.New("invalid managed configuration")
	if len(params.Candidate) == 0 || len(params.Candidate) > 240*1024 || len(params.Digest) != 64 || params.Generation == 0 || len(params.Programs) == 0 || len(params.Programs) > 128 {
		return nil, invalid
	}
	if _, err := hex.DecodeString(params.Digest); err != nil {
		return nil, invalid
	}
	for _, path := range params.Programs {
		if !validManagedPath(path) {
			return nil, invalid
		}
	}
	raw, err := config.UnmarshalRawConfig([]byte(params.Candidate))
	if err != nil {
		return nil, invalid
	}
	if len(raw.Listeners) != 0 || len(raw.Tunnels) != 0 {
		return nil, invalid
	}
	// The residential adapter and its concrete front hop cannot be selected,
	// updated by a provider or rebound through a proxy group.
	var residential map[string]any
	byName := map[string]map[string]any{}
	for _, proxy := range raw.Proxy {
		name, ok := proxy["name"].(string)
		if !ok || byName[name] != nil {
			return nil, invalid
		}
		byName[name] = proxy
		if name == managedResidential {
			residential = proxy
		}
	}
	if residential == nil || residential["type"] != "socks5" || residential["udp"] != false {
		return nil, invalid
	}
	frontName, ok := residential["dialer-proxy"].(string)
	if !ok || frontName == managedResidential || byName[frontName] == nil || byName[frontName]["dialer-proxy"] != nil {
		return nil, invalid
	}
	switch byName[frontName]["type"] {
	case "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "wireguard", "socks5", "http", "mieru", "anytls", "ssh", "snell":
	default:
		return nil, invalid
	}
	for _, group := range raw.ProxyGroup {
		if group["name"] == managedResidential || group["name"] == frontName {
			return nil, invalid
		}
	}
	if raw.SubRules == nil {
		raw.SubRules = map[string][]string{}
	}
	preloadBundledRuleSets(raw)
	if _, exists := raw.SubRules[managedBaseRules]; exists {
		return nil, invalid
	}
	raw.SubRules[managedBaseRules] = raw.Rule
	rules := []string{}
	seen := map[string]bool{}
	for _, path := range params.Programs {
		path = strings.ToLower(path)
		name := path[strings.LastIndex(path, `\`)+1:]
		for _, match := range []string{managedProcessRule("PROCESS-PATH", path), managedProcessRule("PROCESS-NAME", name)} {
			if seen[match] {
				continue
			}
			seen[match] = true
			rules = append(rules, "AND,(("+match+"),(NETWORK,UDP)),REJECT", match+","+managedResidential)
		}
	}
	// Missing process attribution must never fall through to a base DIRECT rule.
	raw.Rule = append(rules, "SUB-RULE,(OR,((PROCESS-NAME-REGEX,.+),(PROCESS-PATH-REGEX,.+))),"+managedBaseRules, "MATCH,REJECT")
	raw.Mode = tunnel.Rule
	raw.FindProcessMode = process.FindProcessAlways
	raw.Port, raw.SocksPort, raw.RedirPort, raw.TProxyPort = 0, 0, 0, 0
	raw.MixedPort = 17890
	raw.AllowLan, raw.IPv6, raw.Tun.Enable, raw.TuicServer.Enable = false, false, false, false
	raw.BindAddress = "127.0.0.1"
	raw.ShadowSocksConfig, raw.VmessConfig = "", ""
	raw.ExternalController, raw.ExternalControllerTLS, raw.ExternalControllerUnix, raw.ExternalControllerPipe = "", "", "", ""
	raw.ExternalUI, raw.ExternalUIURL, raw.ExternalDohServer = "", "", ""
	raw.DNS.Listen = ""
	raw.NTP.Enable, raw.NTP.WriteToSystem, raw.GeoAutoUpdate = false, false, false
	raw.Profile.StoreSelected = false
	cfg, err := config.ParseRawConfig(raw)
	if err != nil {
		return nil, invalid
	}
	plan := &preparedManaged{config: cfg, raw: raw, params: params}
	plan.fingerprint, err = managedFingerprint(cfg.General, cfg.Rules, cfg.SubRules, cfg.Proxies)
	return plan, err
}

func managedFingerprint(general *config.General, rules []C.Rule, subRules map[string][]C.Rule, proxies map[string]C.Proxy) (string, error) {
	type ruleState struct{ Type, Payload, Adapter string }
	projectRules := func(rules []C.Rule) []ruleState {
		result := make([]ruleState, len(rules))
		for i, rule := range rules {
			result[i] = ruleState{rule.RuleType().String(), rule.Payload(), rule.Adapter()}
		}
		return result
	}
	sub := map[string][]ruleState{}
	for name, rules := range subRules {
		sub[name] = projectRules(rules)
	}
	type proxyState struct {
		Type, Address, Dialer string
		UDP                   bool
	}
	ps := map[string]proxyState{}
	for name, proxy := range proxies {
		ps[name] = proxyState{proxy.Type().String(), proxy.Addr(), proxy.ProxyInfo().DialerProxy, proxy.SupportUDP()}
	}
	data, err := json.Marshal(struct {
		General *config.General
		Rules   []ruleState
		Sub     map[string][]ruleState
		Proxies map[string]proxyState
	}{general, projectRules(rules), sub, ps})
	if err != nil {
		return "", errors.New("managed readback failed")
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func managedReadback() (ManagedState, error) {
	if managedPlan == nil || currentConfig == nil {
		return ManagedState{}, errors.New("no managed configuration")
	}
	fingerprint, err := managedFingerprint(currentConfig.General, tunnel.Rules(), currentConfig.SubRules, tunnel.Proxies())
	if err != nil || fingerprint != managedPlan.fingerprint || tunnel.Mode() != tunnel.Rule || tunnel.FindProcessMode() != process.FindProcessAlways || listener.AllowLan() || listener.BindAddress() != "127.0.0.1" {
		return ManagedState{}, errors.New("managed runtime differs")
	}
	ports := listener.GetPorts()
	listening := isRunning && ports.MixedPort == 17890 && ports.Port == 0 && ports.SocksPort == 0 && ports.RedirPort == 0 && ports.TProxyPort == 0
	if !listening {
		return ManagedState{}, errors.New("managed listener unavailable")
	}
	return ManagedState{Digest: managedPlan.params.Digest, Generation: managedPlan.params.Generation, Fingerprint: fingerprint, Committed: managedCommitted, LabBuild: managedLabBuild, Listening: true}, nil
}

func handleManagedAction(action *Action) (any, error) {
	runLock.Lock()
	defer runLock.Unlock()
	switch action.Method {
	case "managedApply":
		// One immutable configuration per owned process. Reconfiguration requires
		// a new process while the OS policy holds every protected executable.
		if !isInit || managedPlan != nil {
			return nil, errors.New("managed core already configured")
		}
		var params ManagedApplyParams
		if data, ok := action.Data.(string); !ok {
			return nil, errors.New("invalid request")
		} else if err := json.Unmarshal([]byte(data), &params); err != nil {
			return nil, errors.New("invalid request")
		}
		plan, err := prepareManaged(params)
		if err != nil {
			return nil, err
		}
		managedPlan, currentConfig, currentRawConfig = plan, plan.config, plan.raw
		hub.ApplyConfig(currentConfig)
		isRunning = true
		updateListeners()
		return managedReadback()
	case "managedState":
		return managedReadback()
	case "managedCommit":
		if _, err := managedReadback(); err != nil {
			return nil, err
		}
		managedCommitted = true
		return managedReadback()
	case "managedProbe":
		if _, err := managedReadback(); err != nil {
			return nil, err
		}
		return managedProbe()
	}
	return nil, errors.New("unsupported managed action")
}

func managedProbe() (any, error) {
	proxy := tunnel.Proxies()[managedResidential]
	if proxy == nil {
		return nil, errors.New("residential adapter missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portString, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portString, 10, 16)
		if err != nil {
			return nil, err
		}
		metadata := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: uint16(port)}
		if ip, err := netip.ParseAddr(host); err == nil {
			metadata.DstIP = ip
			metadata.Host = ""
		}
		return proxy.DialContext(ctx, metadata)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u, _ := url.Parse(managedProbeURL)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid probe")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("residential probe unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || response.StatusCode != 200 || len(data) > 4096 {
		return nil, errors.New("invalid probe response")
	}
	var ip string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "ip=") {
			if ip != "" {
				return nil, errors.New("ambiguous probe")
			}
			ip = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		}
	}
	address, err := netip.ParseAddr(ip)
	if err != nil || !address.Is4() {
		return nil, errors.New("invalid observed IPv4")
	}
	return map[string]any{"ip": address.String(), "lab_build": managedLabBuild}, nil
}
