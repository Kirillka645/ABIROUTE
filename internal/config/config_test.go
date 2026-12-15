package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotIsIndependent(t *testing.T) {
	s := &Store{data: DefaultSettings()}
	s.data.Warp = &WarpAccount{IPv4: "172.16.0.2"}
	s.data.CustomTunnel = &CustomTunnelConfig{S: map[string]int{"S1": 1}}
	s.data.CustomGames = []CustomGame{{Processes: []string{"game.exe"}}}
	s.data.SeenServers["abi"] = []SeenServer{{IP: "1.2.3.4"}}
	copy := s.Get()
	copy.Warp.IPv4 = ""
	copy.CustomTunnel.S["S1"]++
	copy.CustomGames[0].Processes[0] = "other.exe"
	copy.SeenServers["abi"][0].IP = ""
	if s.data.Warp.IPv4 == "" || s.data.CustomTunnel.S["S1"] != 1 || s.data.CustomGames[0].Processes[0] != "game.exe" || s.data.SeenServers["abi"][0].IP == "" {
		t.Fatal("a snapshot modified stored data")
	}
}

func BenchmarkSettingsSnapshot(b *testing.B) {
	s := &Store{data: DefaultSettings()}
	for i := range 100 {
		s.data.Proxies = append(s.data.Proxies, ProxyNode{ID: fmt.Sprint(i), RawURI: strings.Repeat("x", 200)})
	}
	s.data.SeenServers["abi"] = make([]SeenServer, 35)
	s.data.Nodes = make([]NodeInfo, 14)
	for b.Loop() {
		s.Get()
	}
}

func TestLegacyPythonMigration(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ABIROUTE_DATA_DIR", tmp)

	legacy := `{
  "warp": {
    "private_key": "priv123",
    "public_key": "pub123",
    "peer_public_key": "peer123",
    "v4": "172.16.0.2",
    "id": "dev-1",
    "token": "tok-1",
    "created": "10.11.2026 12:00"
  },
  "ranges": ["43.174.251.0/24"],
  "prefix": 20,
  "mtu": 1280
}`
	if err := os.WriteFile(filepath.Join(tmp, "settings.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	store := LoadStore()
	st := store.Get()
	if st.Warp == nil || st.Warp.PrivateKey != "priv123" || st.Warp.Source != "migrated" {
		t.Fatalf("expected legacy WARP account to migrate, got %+v", st.Warp)
	}
	if st.SubnetPrefix != 20 || len(st.LearnedRanges["abi"]) != 1 {
		t.Fatalf("expected prefix=20 and learned ranges migrated, got prefix=%d ranges=%v", st.SubnetPrefix, st.LearnedRanges)
	}
}
