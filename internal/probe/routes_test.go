package probe

import (
	"abiroute/internal/config"
	"abiroute/internal/obf"
	"context"
	"errors"
	"slices"
	"testing"
)

func TestRouteQualityPrefersGameAndStability(t *testing.T) {
	nodes := []config.NodeInfo{
		{Endpoint: "loss", GamePingMs: 12, LossPct: 33}, {Endpoint: "edge only", TunnelPingMs: 2},
		{Endpoint: "slow game", TunnelPingMs: 5, GamePingMs: 85}, {Endpoint: "jitter", GamePingMs: 38, JitterMs: 20},
		{Endpoint: "stable", TunnelPingMs: 20, GamePingMs: 45, JitterMs: 1},
	}
	rankNodes(nodes)
	if nodes[0].Endpoint != "stable" || nodes[4].Endpoint != "loss" {
		t.Fatal(nodes)
	}
	if s := summarize([]float64{10, 14}, 3, "ICMP"); s.MedianMs != 12 || s.JitterMs != 2 || s.LossPct != 33 {
		t.Fatal(s)
	}
	if summarize(nil, 3, "ICMP") != nil {
		t.Fatal("missing readings should not produce metrics")
	}
}

func TestRouteChoiceRespectsPinAndCancellation(t *testing.T) {
	st := config.DefaultSettings()
	st.Warp = &config.WarpAccount{PrivateKey: "fake", Endpoint: "162.159.192.1:2408"}
	st.Nodes = []config.NodeInfo{{Endpoint: st.Warp.Endpoint}, {Endpoint: "162.159.192.2:500"}}
	if got := candidates(st, "auto", st.Warp.Endpoint); slices.Contains(got, st.Warp.Endpoint) || len(got) != 3 {
		t.Fatal(got)
	}
	if got := candidates(st, st.Warp.Endpoint, ""); len(got) != 1 || got[0] != st.Warp.Endpoint {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckRoutes(ctx, st, obf.Profile{}, "", RouteCheck{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
