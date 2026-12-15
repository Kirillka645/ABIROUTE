package engine

import (
	"abiroute/internal/config"
	"abiroute/internal/games"
	"abiroute/internal/netwin"
	"abiroute/internal/radar"
	"abiroute/internal/tunnel"
	"context"
	"errors"
	"testing"
)

func TestTelemetryChoosesActiveRoutedGameAndDropsStaleReadings(t *testing.T) {
	st := config.DefaultSettings()
	g := games.BuiltinGames[0]
	st.BlockedIPs = []string{"43.174.251.2"}
	st.SeenServers[g.ID] = []config.SeenServer{{IP: "43.174.251.3", LastSeen: 99000}}
	rad := radar.Snapshot{GameRunning: true, Hits: []radar.EndpointHit{
		{IP: "43.174.251.2", LastSeen: 100000, Proto: "UDP"}, {IP: "1.1.1.1", LastSeen: 100000, Proto: "UDP"},
		{IP: "43.174.251.5", LastSeen: 100000, Proto: "TCP"}, {IP: "43.174.251.6", LastSeen: 99999, Proto: "UDP"},
	}}
	for _, tt := range []struct {
		now        int64
		ip, source string
	}{{100000, "43.174.251.6", "live"}, {100050, "43.174.251.3", "recent"}, {200000, g.VerifyTargets[0], "preset"}} {
		if ip, src := pickTarget(st, g, g.PresetRanges, rad, tt.now); ip != tt.ip || src != tt.source {
			t.Fatalf("got %s (%s)", ip, src)
		}
	}
	if ip, _ := pickTarget(st, g, nil, rad, 100000); ip != "" {
		t.Fatal("target outside the tunnel", ip)
	}
	e := new(Engine)
	e.recordMetrics(RouteMetrics{TargetServerIP: "a", BoostedPingMs: 32})
	e.recordMetrics(RouteMetrics{TargetServerIP: "a"})
	if len(e.history) != 2 || e.metrics.BoostedPingMs != 0 {
		t.Fatal("missing reply must create a gap")
	}
	e.recordMetrics(RouteMetrics{TargetServerIP: "b", DirectPingMs: 19})
	if len(e.history) != 1 || e.history[0].DirectMs != 19 {
		t.Fatal("new server inherited history")
	}
}

func TestFailoverRequiresIndependentEvidence(t *testing.T) {
	m := RouteMetrics{DirectPingMs: 31}
	for _, stats := range []tunnel.Stats{{Connected: true, LastHandshakeSec: 900}, {RxBytes: 12}} {
		if unhealthy("awg_quic", stats, 0, m, 1000) {
			t.Fatal("working tunnel rejected", stats)
		}
	}
	if unhealthy("awg_quic", tunnel.Stats{}, 0, RouteMetrics{}, 1000) {
		t.Fatal("filtered ICMP is not a failed node")
	}
	if !unhealthy("awg_quic", tunnel.Stats{}, 0, m, 1000) {
		t.Fatal("missing handshake and failed path")
	}
}

func TestTargetSelectionIsScopedToGame(t *testing.T) {
	t.Setenv("ABIROUTE_DATA_DIR", t.TempDir())
	e := New(config.LoadStore(), nil)
	defer e.Shutdown()
	choice := e.GetState().PingChoices[1]
	if _, err := e.SetPingTarget("1.1.1.1"); err == nil {
		t.Fatal("accepted unrelated IP")
	}
	if _, err := e.SetPingTarget(choice); err != nil {
		t.Fatal(err)
	}
	other := e.SelectGame("cs2")
	if other.Settings.PingTargets[other.ActiveGame.ID] != "" {
		t.Fatal("game target was reused")
	}
	st := e.SelectGame("abi")
	if target, source := e.gameTarget(st.Settings, st.ActiveGame, st.EffectiveRoutes); target != choice || source != "manual" {
		t.Fatal(target, source)
	}
	st = e.SaveManualRoutes("", choice)
	if target, _ := e.gameTarget(st.Settings, st.ActiveGame, st.EffectiveRoutes); target == choice {
		t.Fatal("excluded target was probed")
	}
}

type fakeTunnel struct {
	routes []string
	closed bool
}

func (t *fakeTunnel) UpdateRoutes(routes []string) error { t.routes = routes; return nil }
func (t *fakeTunnel) AppliedRoutes() []string            { return t.routes }
func (t *fakeTunnel) Stats() tunnel.Stats                { return tunnel.Stats{} }
func (t *fakeTunnel) Close() error                       { t.closed = true; return nil }

func TestCancelAndDeferredRouteIsolation(t *testing.T) {
	t.Setenv("ABIROUTE_DATA_DIR", t.TempDir())
	e := New(config.LoadStore(), nil)
	defer e.Shutdown()
	ctx, done, err := e.beginOp("connecting", "connecting")
	if err != nil {
		t.Fatal(err)
	}
	e.CancelOperation()
	late := &fakeTunnel{}
	err = e.activateTunnel(ctx, late, "custom", config.NodeInfo{}, games.BuiltinGames[0], "")
	done()
	if !errors.Is(err, context.Canceled) || !late.closed || e.IsBoosted() || e.GetState().Busy {
		t.Fatal("cancelled connection activated")
	}
	tun := &fakeTunnel{}
	e.tun = tun
	e.deferred = []string{"10.0.0.0/24"}
	e.SaveManualRoutes("10.0.0.0/23", "")
	if netwin.InPrefixes("10.0.0.1", tun.routes) || !netwin.InPrefixes("10.0.1.1", tun.routes) {
		t.Fatal("deferred subnet leaked into route update")
	}
	e.flushDeferredRoutes()
	if !netwin.InPrefixes("10.0.0.1", tun.routes) {
		t.Fatal("pending route not applied")
	}
	e.StopBoost()
	if !tun.closed || e.GetState().StartedAt != 0 {
		t.Fatal("stop did not close session")
	}
}
