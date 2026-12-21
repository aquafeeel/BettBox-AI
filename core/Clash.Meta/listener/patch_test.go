package listener

import (
	"net"
	"strconv"
	"testing"

	LC "github.com/metacubex/mihomo/listener/config"
)

func TestStopListenerClosesTunnels(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	tunnels := []LC.Tunnel{{
		Network: []string{"tcp", "udp"},
		Address: addr,
		Target:  "127.0.0.1:9",
		Proxy:   "DIRECT",
	}}
	PatchTunnel(tunnels, nil)
	if len(tunnelTCPListeners) != 1 || len(tunnelUDPListeners) != 1 {
		t.Fatalf("tunnels not started: tcp=%d udp=%d", len(tunnelTCPListeners), len(tunnelUDPListeners))
	}
	LastTunConf = LC.Tun{Enable: true, Device: "test"}

	StopListener()

	if len(tunnelTCPListeners) != 0 || len(tunnelUDPListeners) != 0 {
		t.Fatalf("tunnels left open: tcp=%d udp=%d", len(tunnelTCPListeners), len(tunnelUDPListeners))
	}
	if LastTunConf.Enable {
		t.Fatal("LastTunConf not reset")
	}
	rebind, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("port still in use: %s", err)
	}
	_ = rebind.Close()

	PatchTunnel(tunnels, nil)
	if len(tunnelTCPListeners) != 1 || len(tunnelUDPListeners) != 1 {
		t.Fatal("tunnels not restarted")
	}
	StopListener()
}

func TestMixedPortIsUnavailableWhenUdpBindFails(t *testing.T) {
	StopListener()
	t.Cleanup(StopListener)
	blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close() })
	_, portText, err := net.SplitHostPort(blocker.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	SetAllowLan(false)
	SetBindAddress("127.0.0.1")
	ReCreateMixed(port, nil)
	if got := GetPorts().MixedPort; got != 0 {
		t.Fatalf("failed mixed listener reported port %d", got)
	}
	if mixedListener != nil || mixedUDPLister != nil {
		t.Fatal("a failed mixed bind retained a listener")
	}
	_ = blocker.Close()
	ReCreateMixed(port, nil)
	if got := GetPorts().MixedPort; got != port {
		t.Fatalf("retry reported mixed port %d, want %d", got, port)
	}
	ReCreateMixed(port, nil)
	if got := GetPorts().MixedPort; got != port {
		t.Fatalf("same-address recreation lost the listener, got %d", got)
	}
}

func TestMixedPortRecoversWhenOnlyOneProtocolRemains(t *testing.T) {
	StopListener()
	t.Cleanup(StopListener)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portText, _ := net.SplitHostPort(probe.Addr().String())
	port, _ := strconv.Atoi(portText)
	_ = probe.Close()
	SetAllowLan(false)
	SetBindAddress("127.0.0.1")
	ReCreateMixed(port, nil)
	if mixedListener == nil || mixedUDPLister == nil {
		t.Fatal("mixed listener did not start")
	}
	_ = mixedUDPLister.Close()
	mixedUDPLister = nil
	if GetPorts().MixedPort != 0 {
		t.Fatal("a partial mixed listener was advertised")
	}
	ReCreateMixed(port, nil)
	if GetPorts().MixedPort != port {
		t.Fatal("the missing UDP listener was not recreated")
	}
	_ = mixedListener.Close()
	mixedListener = nil
	ReCreateMixed(port, nil)
	if GetPorts().MixedPort != port {
		t.Fatal("the missing TCP listener was not recreated")
	}
}
