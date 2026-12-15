//go:build windows && integration

package tunnel

import (
	"abiroute/internal/netwin"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Opt-in smoke test with a disposable adapter and a TEST-NET host route.
func TestWindowsRouteLifecycle(t *testing.T) {
	if !netwin.IsAdmin() {
		t.Skip("administrator permissions required")
	}
	name := fmt.Sprintf("ABIRoute-Test-%d", os.Getpid())
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("test interface already exists")
	}
	if err := EnsureWintunDLL(); err != nil {
		t.Fatal(err)
	}
	dev, err := tun.CreateTUN(name, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if err := netwin.ConfigureTunInterface(name, "192.0.2.253", 1280); err != nil {
		t.Fatal(err)
	}
	nic, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(nic.Index))
	if err != nil {
		t.Fatal(err)
	}
	const target = "192.0.2.254/32"
	routes := []string{target}
	start := time.Now()
	if err := netwin.SyncRoutes(name, "", nil, routes, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("install %s in %s", target, time.Since(start))
	defer netwin.CleanupRoutes(name, "", routes)
	p := netip.MustParsePrefix(target)
	if _, err := luid.Route(p, netip.IPv4Unspecified()); err != nil {
		t.Fatal(err)
	}
	if err := netwin.SyncRoutes(name, "", nil, nil, routes); err != nil {
		t.Fatal(err)
	}
	if _, err := luid.Route(p, netip.IPv4Unspecified()); err == nil {
		t.Fatal("route not removed")
	}
}
