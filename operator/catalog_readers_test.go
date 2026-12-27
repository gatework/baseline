package operator

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
)

func TestCatalogMemberIndex(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf", Name: "before", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c", Labels: map[string]string{"view": "lab"}}
	first, _ := device.New([]device.Device{d})
	key := deviceKey(d)
	d.Name = "after"
	renamed, _ := device.New([]device.Device{d})
	d.Labels["view"] = "other"
	other, _ := device.New([]device.Device{d})
	var readers catalogReaders
	check := func(inv *device.Inventory, name string) {
		got, err := readers.member(t.Context(), inv, key)
		if name == "" {
			if !errors.Is(err, op.ErrDenied) {
				t.Errorf("accepted replaced view: %v", err)
			}
			return
		}
		if err != nil || got.Name != name || got.Labels["view"] != "lab" {
			t.Errorf("stale member: %q %v", got.Name, err)
			return
		}
		got.Labels["view"] = "mutated"
	}
	check(first, "before")
	check(first, "before")
	check(renamed, "after")
	check(other, "")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { check(first, "before"); check(other, ""); check(renamed, "after") })
	}
	wg.Wait()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readers.member(ctx, first, key); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
