package engine

import (
	"abiroute/internal/config"
	"abiroute/internal/games"
	"abiroute/internal/netwin"
	"abiroute/internal/obf"
	"abiroute/internal/probe"
	"abiroute/internal/proxy"
	"abiroute/internal/tunnel"
	"abiroute/internal/warp"
	"context"
	"fmt"
	"strings"
	"time"
)

type DiagStep struct {
	Step   int    `json:"step"`
	Title  string `json:"title"`
	Status string `json:"status"` // "ok" | "warn" | "fail"
	Detail string `json:"detail"`
}

type DiagReport struct {
	OverallOK      bool       `json:"overallOk"`
	Summary        string     `json:"summary"`
	Recommendation string     `json:"recommendation"`
	Steps          []DiagStep `json:"steps"`
}

// RunDiagnostics runs the 5-step GearUP-style network & DPI self-check.
func (e *Engine) RunDiagnostics() DiagReport {
	// Serialize with connection attempts. On an active tunnel inspect the
	// existing transport instead of opening a competing session with its key.
	op, done, err := e.beginOp("", "")
	if err != nil {
		return DiagReport{Recommendation: err.Error()}
	}
	defer done()
	e.mu.Lock()
	tun, title := e.tun, e.activeTitle
	e.mu.Unlock()
	st := e.store.Get()
	game := games.FindGame(st.ActiveGameID, st.CustomGames)
	steps := make([]DiagStep, 0, 5)
	ctx, cancel := context.WithTimeout(op, 18*time.Second)
	defer cancel()

	// Step 1: Local Router & NIC
	phys, err := netwin.DefaultPhysicalInterface()
	bindIP := ""
	if err != nil || phys == nil {
		steps = append(steps, DiagStep{
			Step:   1,
			Title:  "Локальная сеть и роутер",
			Status: "fail",
			Detail: "Не обнаружено активное подключение к интернету",
		})
		return DiagReport{
			OverallOK:      false,
			Summary:        "Нет подключения к локальной сети или интернету.",
			Recommendation: "Проверьте кабель Ethernet или подключение Wi-Fi к роутеру.",
			Steps:          steps,
		}
	}
	bindIP = phys.IP
	gwDetail := fmt.Sprintf("%s (%s)", phys.AdapterName, phys.IP)
	gwStatus := "ok"
	if phys.Gateway != "" {
		if gwPing := probe.MeasureDirect(phys.Gateway, 0, bindIP, 3); gwPing != nil {
			gwDetail = fmt.Sprintf("Шлюз %s · %d мс · потери %d%%", phys.Gateway, gwPing.MedianMs, gwPing.LossPct)
			if gwPing.MedianMs > 15 || gwPing.LossPct > 0 {
				gwStatus = "warn"
			}
		} else {
			gwStatus, gwDetail = "warn", "Шлюз не ответил на ICMP"
		}
	}
	steps = append(steps, DiagStep{
		Step:   1,
		Title:  "Локальная сеть и роутер",
		Status: gwStatus,
		Detail: gwDetail,
	})

	// Step 2: WARP Profile & DPI Obfuscation
	useWarp := st.Protocol == "auto" || strings.HasPrefix(st.Protocol, "awg_")
	if tun == nil && useWarp && st.Warp == nil {
		acct, err := warp.RegisterWireGuard(ctx)
		if err != nil {
			steps = append(steps, DiagStep{
				Step:   2,
				Title:  "Профиль и доступ к API",
				Status: "fail",
				Detail: err.Error(),
			})
			return DiagReport{
				OverallOK:      false,
				Summary:        "Регистрация WARP не удалась.",
				Recommendation: "Проверьте соединение или импортируйте профиль на вкладке «Узлы и прокси».",
				Steps:          steps,
			}
		}
		_ = e.store.Update(func(s *config.Settings) { s.Warp = acct })
		st = e.store.Get()
	}
	if title == "" {
		title = protocolLabel(st.Protocol, st)
	}
	steps = append(steps, DiagStep{2, "Профиль", "ok", title})

	// Step 3: Cloudflare Edge Node Reachability (AWG QUIC vs MASQUE :443)
	nodeOK := false
	nodeDetail := "Узел не ответил. Проверьте настройки подключения"
	switch {
	case tun != nil:
		nodeOK = tun.Stats().Connected
		if nodeOK {
			nodeDetail = "Туннель запущен. Проверка без переподключения"
		}
	case useWarp:
		mode := st.Protocol
		if mode == "auto" {
			mode = "awg_quic"
		}
		nodes, err := probe.CheckRoutes(ctx, st, obf.BuildProfile(mode, st.MimicSNI), bindIP, probe.RouteCheck{Pinned: st.SelectedEndpoint})
		if err == nil && len(nodes) > 0 {
			nodeOK = true
			nodeDetail = fmt.Sprintf("%s · до 1.1.1.1 через узел %d мс", nodes[0].City, nodes[0].TunnelPingMs)
		}
	case st.Protocol == "proxy":
		nodeDetail = "Выберите свой прокси"
		for _, p := range st.Proxies {
			if p.ID != st.ActiveProxyID {
				continue
			}
			nodeDetail = "Нет ответа на TCP"
			if p.Scheme == "hysteria2" {
				nodeDetail = "Проверка UDP доступна при подключении"
				break
			}
			if ms := proxy.MeasureNodeTCPPing(p.Server, p.Port, bindIP); ms > 0 {
				nodeOK = true
				nodeDetail = fmt.Sprintf("Соединение TCP · %d мс", ms)
			}
			break
		}
	case st.Protocol == "custom":
		nodeDetail = "Для проверки своего сервера запустите ускорение"
	case st.Masque == nil:
		nodeDetail = "Профиль MASQUE будет создан при подключении"
	}
	if tun == nil && !nodeOK && st.Masque != nil && (strings.HasPrefix(st.Protocol, "masque_") || (st.Protocol == "auto" && st.SelectedEndpoint == "auto")) {
		if ms, err := tunnel.ProbeMASQUE(ctx, st.Masque, st.Protocol == "masque_h2", bindIP); err == nil {
			nodeOK = true
			nodeDetail = fmt.Sprintf("Подключение MASQUE · %d мс", ms)
		}
	}
	nodeStatus := "warn"
	if nodeOK {
		nodeStatus = "ok"
	}
	steps = append(steps, DiagStep{3, "Узел маршрута", nodeStatus, nodeDetail})

	// Step 4: Wintun & Admin Readiness
	if netwin.IsAdmin() {
		if err := tunnel.EnsureWintunDLL(); err != nil {
			steps = append(steps, DiagStep{4, "Драйвер Wintun", "fail", err.Error()})
		} else {
			steps = append(steps, DiagStep{
				Step:   4,
				Title:  "Драйвер Wintun и права",
				Status: "ok",
				Detail: "Права администратора есть · WHQL wintun.dll готов",
			})
		}
	} else {
		steps = append(steps, DiagStep{
			Step:   4,
			Title:  "Драйвер Wintun и права",
			Status: "fail",
			Detail: "Нет прав администратора для создания сетевого адаптера",
		})
	}

	// Step 5: Game Server Reachability
	target, _ := e.gameTarget(st, game, e.desiredRoutesForGame(st, game))
	if target == "" || ctx.Err() != nil {
		steps = append(steps, DiagStep{5, "Игровой адрес", "warn", "Нет измерений до игровой цели"})
	} else if gp := probe.MeasureDirect(target, 0, bindIP, 2); gp != nil {
		steps = append(steps, DiagStep{
			Step:   5,
			Title:  "Серверы " + game.ShortCode,
			Status: "ok",
			Detail: fmt.Sprintf("%s отвечает (%d мс напрямую)", target, gp.MedianMs),
		})
	} else {
		steps = append(steps, DiagStep{
			Step:   5,
			Title:  "Серверы " + game.ShortCode,
			Status: "warn",
			Detail: fmt.Sprintf("Нет ответа ICMP от %s. Сервер может фильтровать запросы", target),
		})
	}

	overall := true
	for _, step := range steps {
		if step.Status != "ok" {
			overall = false
		}
	}
	rec := "Все проверки пройдены."
	if op.Err() != nil {
		rec = "Проверка отменена"
		overall = false
	} else if !netwin.IsAdmin() {
		rec = "Перезапустите ABI Route от имени администратора."
	} else if !overall {
		rec = "Проверьте отмеченные этапы ниже."
	}

	e.log("info", "Самодиагностика завершена: "+rec)
	return DiagReport{
		OverallOK:      overall,
		Summary:        fmt.Sprintf("Проверено 5 этапов для %s", game.Name),
		Recommendation: rec,
		Steps:          steps,
	}
}
