package netwin

import (
	"errors"
	"net/netip"
	"testing"
)

type fakeRoutes map[string]bool

func (r fakeRoutes) AddRoute(p netip.Prefix, _ netip.Addr, _ uint32) error {
	if r[p.String()] {
		return errors.New("already present")
	}
	r[p.String()] = true
	return nil
}

func (r fakeRoutes) DeleteRoute(p netip.Prefix, _ netip.Addr) error {
	delete(r, p.String())
	return nil
}

func TestRouteChangeRollsBackOnConflict(t *testing.T) {
	previous := []string{"10.0.0.0/24", "10.1.0.0/24"}
	r := fakeRoutes{previous[0]: true, previous[1]: true, "10.3.0.0/24": true}
	desired := []string{previous[0], "10.2.0.0/24", "10.3.0.0/24"}
	if syncOnLink(r, desired, previous) == nil || len(r) != 3 || !r[previous[1]] || !r[desired[2]] || r[desired[1]] {
		t.Fatal("rollback lost routes", r)
	}
	if err := syncOnLink(r, desired[:2], previous); err != nil || !r[desired[1]] || r[previous[1]] || !r[desired[2]] {
		t.Fatal("bad route delta", err, r)
	}
}
