package probe

import (
	"abiroute/internal/config"
	"abiroute/internal/obf"
	"abiroute/internal/warp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"time"
)

type PingStats struct {
	MedianMs int
	JitterMs int
	LossPct  int
	Method   string
	Replies  int
}

func summarize(vals []float64, sent int, method string) *PingStats {
	n := len(vals)
	if n == 0 {
		return nil
	}
	var mean, variance float64
	for _, v := range vals {
		mean += v / float64(n)
	}
	for _, v := range vals {
		variance += (v - mean) * (v - mean)
	}
	slices.Sort(vals)
	median := (vals[(n-1)/2] + vals[n/2]) / 2
	return &PingStats{
		MedianMs: max(1, int(math.Round(median))), JitterMs: int(math.Round(math.Sqrt(variance / float64(n)))),
		LossPct: int(math.Round(100 * float64(sent-n) / float64(sent))), Method: method, Replies: n,
	}
}

// Use the registered endpoint, known working nodes and a small set of WARP
// defaults. A pinned route is validated on its own, never silently replaced.
func candidates(st config.Settings, pinned, avoid string) []string {
	if pinned != "" && pinned != "auto" {
		return []string{pinned}
	}
	var out []string
	add := func(raw string) {
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4() {
			raw += ":2408"
		}
		ep, err := netip.ParseAddrPort(raw)
		if err == nil && ep.Addr().Is4() && ep.Port() != 0 && raw != avoid && !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	for _, n := range st.Nodes[:min(4, len(st.Nodes))] {
		add(n.Endpoint)
	}
	if st.Warp != nil {
		add(st.Warp.Endpoint)
	}
	for _, ep := range []string{"162.159.192.1:2408", "162.159.192.2:500", "162.159.192.5:1701", "162.159.192.7:4500"} {
		add(ep)
	}
	return out
}

type RouteCheck struct {
	TargetIP string
	Pinned   string
	Avoid    string
	Full     bool
	Progress func(done, total int)
}

func rankNodes(nodes []config.NodeInfo) {
	// Game RTT only compares paths checked against the same target in this run.
	// Keep a loss penalty even if the game server answers quickly.
	for i := range nodes {
		n := &nodes[i]
		rtt := n.GamePingMs
		if rtt == 0 {
			rtt = n.TunnelPingMs
		}
		n.Score = rtt + (3*n.JitterMs+1)/2 + 5*n.LossPct
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if (a.LossPct == 0) != (b.LossPct == 0) {
			return a.LossPct == 0
		}
		if (a.GamePingMs > 0) != (b.GamePingMs > 0) {
			return a.GamePingMs > 0
		}
		if a.Score == b.Score {
			return a.Endpoint < b.Endpoint
		}
		return a.Score < b.Score
	})
}

func checkNode(ctx context.Context, acct *config.WarpAccount, profile obf.Profile, bindIP, ep, target string) config.NodeInfo {
	var node config.NodeInfo
	s, err := NewProbeSession(acct.PrivateKey, acct.PeerPublicKey, "", acct.IPv4, ep, profile, bindIP)
	if err != nil {
		return node
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, s.Close)
	defer stop()
	hs, err := s.Handshake(1200 * time.Millisecond)
	if err != nil {
		return node
	}
	var rtts []float64
	const count = 3
	for seq := uint16(1); seq <= count; seq++ {
		if ctx.Err() != nil {
			return node
		}
		if ms, err := s.PingICMP("1.1.1.1", seq, 650*time.Millisecond); err == nil {
			rtts = append(rtts, ms)
		}
	}
	stats := summarize(rtts, count, "ICMP")
	if stats == nil {
		return node
	}
	if target != "" && ctx.Err() == nil {
		if ms, err := s.PingICMP(target, count+1, 550*time.Millisecond); err == nil {
			node.GamePingMs = max(1, int(math.Round(ms)))
			node.TargetIP = target
		}
	}
	node.ColoCode, node.City, node.Country = warp.LookupColo(s.QueryColo(400 * time.Millisecond))
	node.Endpoint, node.HandshakeMs = ep, max(1, int(math.Round(hs)))
	node.TunnelPingMs, node.JitterMs, node.LossPct = stats.MedianMs, stats.JitterMs, stats.LossPct
	node.CheckedAt = time.Now().Unix()
	return node
}

func CheckRoutes(ctx context.Context, st config.Settings, prof obf.Profile, bindIP string, opts RouteCheck) ([]config.NodeInfo, error) {
	if st.Warp == nil || st.Warp.PrivateKey == "" {
		return nil, fmt.Errorf("профиль WARP не создан")
	}
	endpoints := candidates(st, opts.Pinned, opts.Avoid)
	var nodes []config.NodeInfo
	// Drain each batch before activating Wintun. Running further handshakes
	// with the same key could move the peer away from the actual game tunnel.
	completed := 0
	for batch := range slices.Chunk(endpoints, 4) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		results := make(chan config.NodeInfo, len(batch))
		for _, ep := range batch {
			go func() { results <- checkNode(ctx, st.Warp, prof, bindIP, ep, opts.TargetIP) }()
		}
		for range batch {
			n := <-results
			if n.Endpoint != "" {
				nodes = append(nodes, n)
			}
			completed++
			if opts.Progress != nil && ctx.Err() == nil {
				opts.Progress(completed, len(endpoints))
			}
		}
		if !opts.Full && slices.ContainsFunc(nodes, func(n config.NodeInfo) bool { return n.LossPct == 0 }) {
			break
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	rankNodes(nodes)
	return nodes, nil
}
