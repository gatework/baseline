package mgmt_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/netops/parse"
)

func TestSourceSet_FirstMatch(t *testing.T) {
	t.Parallel()
	// Compare all 16 action combinations with direct first-match lookup.
	clauses := []string{"192.0.2.1", "192.0.2.0 0.0.0.3", "192.0.2.4 0.0.0.1", "192.0.2.0 0.0.0.7"}
	for actions := range 16 {
		acl := new(parse.Node)
		for i, clause := range clauses {
			action := "deny"
			if actions&(1<<i) != 0 {
				action = "permit"
			}
			acl.Children = append(acl.Children, &parse.Node{Text: action + " " + clause})
		}
		got, bad := mgmt.SourceSet(acl, false)
		if bad != nil || got == nil {
			t.Fatalf("unknown ACL for %04b", actions)
		}
		for i, first := range []int{1, 0, 1, 1, 2, 2, 3, 3, -1} {
			addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
			want := first >= 0 && actions&(1<<first) != 0
			if got.Contains(addr) != want {
				t.Fatalf("actions %04b, %s: want %v", actions, addr, want)
			}
		}
	}
	bad := &parse.Node{Text: "permit unsupported"}
	if set, node := mgmt.SourceSet(&parse.Node{Children: []*parse.Node{{Text: "permit any"}, bad}}, false); set != nil || node != bad {
		t.Fatal("ambiguous input must retain its offending line")
	}
}
