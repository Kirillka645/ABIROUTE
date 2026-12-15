package engine

import (
	"abiroute/internal/config"
	"abiroute/internal/games"
	"abiroute/internal/netwin"
	"abiroute/internal/probe"
	"abiroute/internal/radar"
	"abiroute/internal/tunnel"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

func (e *Engine) currentGeneration(gen uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	select {
	case <-e.stopBg:
		return false
	default:
		return gen == e.generation
	}
}

func (e *Engine) gameTarget(st config.Settings, g games.GameProfile, routes []string) (string, string) {
	return pickTarget(st, g, routes, e.radar.Snapshot(), time.Now().Unix())
}

func targetChoices(st config.Settings, g games.GameProfile, routes []string) []string {
	choices := []string{}
	add := func(ip string) {
		if ip != "1.1.1.1" && !slices.Contains(choices, ip) && !slices.Contains(st.BlockedIPs, ip) && netwin.InPrefixes(ip, routes) {
			choices = append(choices, ip)
		}
	}
	for _, s := range st.SeenServers[g.ID] {
		add(s.IP)
	}
	for _, ip := range g.VerifyTargets {
		add(ip)
	}
	return choices
}

// Choose only known game targets. Changing a measurement address does not
// change matchmaking or tear down the running connection.
func (e *Engine) SetPingTarget(ip string) (DashboardState, error) {
	e.routeMu.Lock()
	defer e.routeMu.Unlock()
	st := e.store.Get()
	g := games.FindGame(st.ActiveGameID, st.CustomGames)
	e.mu.Lock()
	busy, tun := e.busy, e.tun
	e.mu.Unlock()
	if busy {
		return e.GetState(), fmt.Errorf("дождитесь завершения проверки")
	}
	if ip != "" && !slices.Contains(targetChoices(st, g, e.desiredRoutesForGame(st, g)), ip) {
		return e.GetState(), fmt.Errorf("этот сервер недоступен для проверки")
	}
	if err := e.store.Update(func(s *config.Settings) {
		if ip == "" {
			delete(s.PingTargets, g.ID)
		} else {
			s.PingTargets[g.ID] = ip
		}
	}); err != nil {
		return e.GetState(), err
	}
	e.mu.Lock()
	e.metrics, e.history = RouteMetrics{}, nil
	e.healthFails = 0
	e.metricEpoch++
	if tun == nil {
		e.statusText = "Адрес для проверки обновлён"
	}
	e.mu.Unlock()
	state := e.GetState()
	e.emit("engine:state", state)
	if tun != nil {
		go e.measureTelemetryOnce()
	}
	return state, nil
}

func pickTarget(st config.Settings, g games.GameProfile, routes []string, rad radar.Snapshot, now int64) (string, string) {
	allowed := func(ip string) bool { return !slices.Contains(st.BlockedIPs, ip) && netwin.InPrefixes(ip, routes) }
	if ip := st.PingTargets[g.ID]; ip != "" && slices.Contains(targetChoices(st, g, routes), ip) {
		return ip, "manual"
	}
	var best radar.EndpointHit
	if rad.GameRunning {
		for _, hit := range rad.Hits {
			if hit.LastSeen < now-20 || !allowed(hit.IP) {
				continue
			}
			if best.IP == "" || (hit.Proto == "UDP" && best.Proto != "UDP") || (hit.Proto == best.Proto && (hit.LastSeen > best.LastSeen || (hit.LastSeen == best.LastSeen && hit.Packets > best.Packets))) {
				best = hit
			}
		}
		if best.IP != "" {
			return best.IP, "live"
		}
	}
	var last config.SeenServer
	for _, srv := range st.SeenServers[g.ID] {
		if srv.LastSeen >= now-86400 && srv.LastSeen > last.LastSeen && allowed(srv.IP) {
			last = srv
		}
	}
	if last.IP != "" {
		return last.IP, "recent"
	}
	for _, target := range g.VerifyTargets {
		if target != "1.1.1.1" && allowed(target) {
			return target, "preset"
		}
	}
	return "", ""
}

// Both measurements use ICMP and the same target. A missing physical adapter
// must not turn the direct reading into another copy of the tunnel reading.
func measurePaths(ip, bindIP string, viaTunnel bool, count int) RouteMetrics {
	m := RouteMetrics{TargetServerIP: ip}
	if ip == "" {
		return m
	}
	var direct, via *probe.PingStats
	var wg sync.WaitGroup
	if bindIP != "" {
		wg.Go(func() { direct = probe.MeasureDirect(ip, 0, bindIP, count) })
	}
	if viaTunnel {
		via = probe.MeasureDirect(ip, 0, "", count)
	}
	wg.Wait()
	stats := direct
	if direct != nil {
		m.DirectPingMs = direct.MedianMs
	}
	if viaTunnel {
		stats = via
		if via != nil {
			m.BoostedPingMs = via.MedianMs
		}
	}
	if stats != nil {
		m.JitterMs, m.LossPct, m.Replies = stats.JitterMs, stats.LossPct, stats.Replies
	}
	m.MeasuredAt = time.Now().Unix()
	return m
}

func (e *Engine) TestGamePing() error {
	ctx, done, err := e.beginOp("testing", "Измеряем прямой пинг…")
	if err != nil {
		return err
	}
	go func() {
		defer done()
		st := e.store.Get()
		g := games.FindGame(st.ActiveGameID, st.CustomGames)
		target, source := e.gameTarget(st, g, e.desiredRoutesForGame(st, g))
		if target == "" {
			e.failOperation(ctx, fmt.Errorf("нет адреса для проверки. Запустите игру, чтобы радар нашёл сервер"))
			return
		}
		phys, err := netwin.DefaultPhysicalInterface()
		if err != nil || phys == nil {
			e.failOperation(ctx, fmt.Errorf("нет активного сетевого адаптера"))
			return
		}
		m := measurePaths(target, phys.IP, false, 3)
		m.TargetSource = source
		e.mu.Lock()
		if ctx.Err() != nil {
			e.mu.Unlock()
			return
		}
		e.recordMetrics(m)
		msg := fmt.Sprintf("Напрямую до %s · %d мс", target, m.DirectPingMs)
		if m.DirectPingMs == 0 {
			msg = "Сервер не ответил на ICMP. Возможна фильтрация запросов"
		}
		e.statusText = msg
		e.mu.Unlock()
		e.log("info", msg)
	}()
	return nil
}

// Caller holds mu. Zero values represent gaps, never interpolated pings.
func (e *Engine) recordMetrics(m RouteMetrics) {
	if e.metrics.TargetServerIP != m.TargetServerIP {
		e.history = nil
	}
	e.metrics = m
	if m.TargetServerIP == "" {
		return
	}
	e.history = append(e.history, PingSample{Timestamp: m.MeasuredAt, BoostedMs: m.BoostedPingMs, DirectMs: m.DirectPingMs})
	if len(e.history) > 60 {
		e.history = e.history[len(e.history)-60:]
	}
}

func (e *Engine) measureTelemetryOnce() {
	e.mu.Lock()
	tun, gen, proto, node := e.tun, e.generation, e.activeProto, e.activeNode
	epoch := e.metricEpoch
	if tun == nil || e.measuring == tun {
		e.mu.Unlock()
		return
	}
	e.measuring = tun
	gatewayMs := e.metrics.RouterPingMs
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		if e.measuring == tun {
			e.measuring = nil
		}
		e.mu.Unlock()
	}()
	st := e.store.Get()
	g := games.FindGame(st.ActiveGameID, st.CustomGames)
	target, source := e.gameTarget(st, g, tun.AppliedRoutes())
	phys, _ := netwin.DefaultPhysicalInterface()
	bindIP := ""
	var wg sync.WaitGroup
	if phys != nil {
		bindIP = phys.IP
		if gatewayMs == 0 && phys.Gateway != "" {
			wg.Go(func() {
				if s := probe.MeasureDirect(phys.Gateway, 0, bindIP, 1); s != nil {
					gatewayMs = s.MedianMs
				}
			})
		}
	}
	// User-space proxy stacks may synthesize local ICMP replies.
	m := measurePaths(target, bindIP, proto != "proxy", 3)
	if proto == "proxy" {
		m.Replies, m.LossPct, m.JitterMs = 0, 0, 0
	}
	wg.Wait()
	m.TargetSource, m.Hop1NodeMs, m.RouterPingMs = source, node.TunnelPingMs, gatewayMs
	stats := tun.Stats()
	e.mu.Lock()
	if e.tun != tun || e.generation != gen || e.metricEpoch != epoch {
		e.mu.Unlock()
		return
	}
	e.recordMetrics(m)
	// A game may ignore echo requests even on a healthy connection. Only
	// retry after independent evidence of an inactive transport.
	if unhealthy(proto, stats, e.lastRx, m, time.Now().Unix()) {
		e.healthFails++
	} else {
		e.healthFails = 0
	}
	e.lastRx = stats.RxBytes
	retry := e.healthFails >= 3 && st.AutoFailover && st.Protocol == "auto" && st.SelectedEndpoint == "auto" && strings.HasPrefix(proto, "awg")
	if retry {
		e.healthFails = 0
	}
	e.mu.Unlock()
	if retry && !e.radar.Snapshot().GameRunning {
		e.log("warn", "Узел перестал отвечать. Проверяем резервные маршруты…")
		if err := e.connect(g.ID, tun); err != nil {
			e.log("warn", err.Error())
		}
	}
	e.pushState()
}

func unhealthy(proto string, stats tunnel.Stats, lastRx uint64, m RouteMetrics, now int64) bool {
	return strings.HasPrefix(proto, "awg") && stats.RxBytes == lastRx && m.BoostedPingMs == 0 && m.DirectPingMs > 0 &&
		(!stats.Connected || now-stats.LastHandshakeSec > 180)
}
