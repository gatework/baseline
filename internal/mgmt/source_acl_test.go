package mgmt_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/netops/v2/parse"
)

func TestSourceSet_FirstMatch(t *testing.T) {
	t.Parallel()
	// Compare all 16 action combinations with direct first-match lookup.
	clauses := []string{"192.0.2.1", "192.0.2.0 0.0.0.3", "192.0.2.4 0.0.0.1", "192.0.2.0 0.0.0.7"}
	for actions := range 16 {
		var lines []string
		for i, clause := range clauses {
			action := "deny"
			if actions&(1<<i) != 0 {
				action = "permit"
			}
			lines = append(lines, action+" "+clause)
		}
		acl, err := parse.Tree(t.Context(), parse.Lines(strings.Join(lines, "\n")), parse.TreeOptions{})
		if err != nil {
			t.Fatal(err)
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
	acl, err := parse.Tree(t.Context(), parse.Lines("permit any\npermit unsupported"), parse.TreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if set, node := mgmt.SourceSet(acl, false); set != nil || node == nil || node.Line() != acl.ChildAt(1).Line() {
		t.Fatal("ambiguous input must retain its offending line")
	}
}
