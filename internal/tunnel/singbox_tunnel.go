package tunnel

import (
	"abiroute/internal/config"
	"abiroute/internal/netwin"
	"abiroute/internal/proxy"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SingBoxConfig struct {
	RawURI   string
	MTU      int
	Routes   []string
	PhysNIC  *netwin.PhysicalNIC
	OnStatus func(msg string)
}

type SingBoxTunnel struct {
	mu         sync.Mutex
	cancel     context.CancelFunc
	ifaceName  string
	endpointIP string
	physNIC    *netwin.PhysicalNIC
	applied    []string
	confPath   string
	rxTotal    atomic.Uint64
	txTotal    atomic.Uint64
	startedTS  int64
	exited     <-chan error
}

func pickFreeLocalPort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func pidFilePath() string {
	return filepath.Join(config.DataDir(), "singbox.pid")
}

// CleanupStaleSingBox kills any orphaned sing-box child process from an earlier crash.
func CleanupStaleSingBox() {
	raw, err := os.ReadFile(pidFilePath())
	if err != nil {
		return
	}
	_ = os.Remove(pidFilePath())
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func StartSingBox(ctx context.Context, cfg SingBoxConfig) (*SingBoxTunnel, error) {
	if err := EnsureWintunDLL(); err != nil {
		return nil, err
	}
	parsed, err := proxy.ParseURI(cfg.RawURI, "")
	if err != nil {
		return nil, err
	}

	sbExe, err := proxy.EnsureSingBoxBinary(ctx, cfg.OnStatus)
	if err != nil {
		return nil, err
	}
	// Ensure wintun.dll is also present right beside sing-box.exe
	exeSelf, _ := os.Executable()
	if srcWintun := filepath.Join(filepath.Dir(exeSelf), "wintun.dll"); srcWintun != "" {
		if raw, err := os.ReadFile(srcWintun); err == nil {
			_ = os.WriteFile(filepath.Join(filepath.Dir(sbExe), "wintun.dll"), raw, 0o644)
		}
	}

	ips, err := net.LookupIP(parsed.Node.Server)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("не удалось разрешить адрес сервера %s: %w", parsed.Node.Server, err)
	}
	var epIPv4 string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			epIPv4 = v4.String()
			break
		}
	}
	if epIPv4 == "" {
		epIPv4 = parsed.Node.Server
	}

	bindIP := ""
	if cfg.PhysNIC != nil {
		bindIP = cfg.PhysNIC.IP
	}
	clashPort := pickFreeLocalPort()

	confBytes, err := proxy.BuildSingBoxConfig(parsed, InterfaceName, cfg.MTU, bindIP, clashPort)
	if err != nil {
		return nil, err
	}

	confPath := filepath.Join(config.DataDir(), "singbox_run.json")
	if err := os.WriteFile(confPath, confBytes, 0o600); err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(runCtx, sbExe, "run", "-c", confPath)
	hideCmdWindow(cmd)
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		cancel()
		_ = os.Remove(confPath)
		return nil, fmt.Errorf("не удалось запустить sing-box: %w", err)
	}
	_ = os.WriteFile(pidFilePath(), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)

	// Wait for Wintun readiness instead of sleeping through fast startups.
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait(); close(exited) }()
	ready := false
	defer func() {
		if !ready {
			cancel()
			<-exited
			_ = os.Remove(pidFilePath())
			_ = os.Remove(confPath)
		}
	}()
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(7 * time.Second)
	defer deadline.Stop()
wait:
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case waitErr := <-exited:
			msg := strings.TrimSpace(stderrBuf.String())
			if msg == "" && waitErr != nil {
				msg = waitErr.Error()
			}
			return nil, fmt.Errorf("ядро sing-box завершилось с ошибкой: %s", msg)
		case <-deadline.C:
			return nil, fmt.Errorf("адаптер sing-box не появился за 7 секунд")
		case <-ticker.C:
			if nic, err := net.InterfaceByName(InterfaceName); err == nil && nic.Flags&net.FlagUp != 0 {
				if addresses, _ := nic.Addrs(); len(addresses) > 0 {
					break wait
				}
			}
		}
	}

	cleanRoutes := netwin.NormalizePrefixes(cfg.Routes, epIPv4)
	if err := netwin.SyncRoutes(InterfaceName, epIPv4, cfg.PhysNIC, cleanRoutes, nil); err != nil {
		return nil, err
	}

	t := &SingBoxTunnel{
		cancel:     cancel,
		ifaceName:  InterfaceName,
		endpointIP: epIPv4,
		physNIC:    cfg.PhysNIC,
		applied:    cleanRoutes,
		confPath:   confPath,
		startedTS:  time.Now().Unix(),
		exited:     exited,
	}

	if clashPort > 0 {
		go t.streamTraffic(runCtx, clashPort)
	}
	ready = true
	return t, nil
}

func hideCmdWindow(cmd *exec.Cmd) {
	setSysProcHide(cmd)
}

func (t *SingBoxTunnel) streamTraffic(ctx context.Context, port int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/traffic", port), nil)
	if err != nil {
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		var sample struct {
			Up   uint64 `json:"up"`
			Down uint64 `json:"down"`
		}
		if json.Unmarshal(sc.Bytes(), &sample) == nil {
			t.txTotal.Add(sample.Up)
			t.rxTotal.Add(sample.Down)
		}
	}
}

func (t *SingBoxTunnel) UpdateRoutes(desiredPrefixes []string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.Stats().Connected {
		return net.ErrClosed
	}
	clean := netwin.NormalizePrefixes(desiredPrefixes, t.endpointIP)
	if err := netwin.SyncRoutes(t.ifaceName, t.endpointIP, t.physNIC, clean, t.applied); err != nil {
		return err
	}
	t.applied = clean
	return nil
}

func (t *SingBoxTunnel) AppliedRoutes() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := make([]string, len(t.applied))
	copy(cp, t.applied)
	return cp
}

func (t *SingBoxTunnel) Stats() Stats {
	connected := true
	select {
	case <-t.exited:
		connected = false
	default:
	}
	return Stats{
		RxBytes:          t.rxTotal.Load(),
		TxBytes:          t.txTotal.Load(),
		LastHandshakeSec: t.startedTS,
		Connected:        connected,
	}
}

func (t *SingBoxTunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	netwin.CleanupRoutes(t.ifaceName, t.endpointIP, t.applied)
	t.applied = nil
	t.cancel()
	<-t.exited
	_ = os.Remove(pidFilePath())
	_ = os.Remove(t.confPath)
	return nil
}
