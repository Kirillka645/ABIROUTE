package engine

import (
	"abiroute/internal/config"
	"abiroute/internal/games"
	"abiroute/internal/netwin"
	"testing"
)

func TestExcludedSubnetsAndHosts(t *testing.T) {
	st := config.DefaultSettings()
	st.ExcludedRanges["test"] = []string{"10.1.0.0/26", "10.1.0.133", "10.1.1.0/24"}
	g := games.GameProfile{ID: "test", PresetRanges: []string{"10.1.0.0/23", "10.2.0.0/24"}, IgnoreRanges: []string{"10.2.0.32/27"}}
	routes := new(Engine).desiredRoutesForGame(st, g)
	for _, ip := range []string{"10.1.0.0", "10.1.0.63", "10.1.0.133", "10.1.1.5", "10.2.0.39"} {
		if netwin.InPrefixes(ip, routes) {
			t.Errorf("excluded %s still routed", ip)
		}
	}
	for _, ip := range []string{"10.1.0.64", "10.1.0.132", "10.1.0.134", "10.2.0.31", "10.2.0.64"} {
		if !netwin.InPrefixes(ip, routes) {
			t.Errorf("neighbour %s lost", ip)
		}
	}
}

func TestEngineSelectGameAndCustomGame(t *testing.T) {
	t.Setenv("ABIROUTE_DATA_DIR", t.TempDir())
	store := config.LoadStore()
	eng := New(store, nil)
	defer eng.Shutdown()

	st := eng.GetState()
	if st.ActiveGame.ID != "abi" {
		t.Fatalf("expected default active game abi, got %s", st.ActiveGame.ID)
	}
	if len(st.Catalog) < 6 {
		t.Fatalf("expected >=6 builtin games in catalog, got %d", len(st.Catalog))
	}

	st2, err := eng.AddCustomGame("Deadlock", "project8.exe", "155.133.248.0/24")
	if err != nil {
		t.Fatalf("AddCustomGame failed: %v", err)
	}
	if st2.ActiveGame.Name != "Deadlock" || len(st2.ActiveGame.Processes) != 1 || st2.ActiveGame.Processes[0] != "project8.exe" {
		t.Fatalf("unexpected custom game state: %+v", st2.ActiveGame)
	}
}
