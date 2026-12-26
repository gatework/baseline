package check_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/netops/set/ipset"

	"github.com/gatework/baseline"
)

func TestSharedACLKeepsCommunityDeclarationFirst(t *testing.T) {
	t.Parallel()
	p := posture()
	anySource, err := ipset.New(netip.MustParsePrefix("0.0.0.0/0"))
	if err != nil {
		t.Fatal(err)
	}
	p.ACLs["2001"] = baseline.ACL{Name: "2001", Line: 3, Rules: 1, Sources: &anySource}
	p.SNMP.Communities = []baseline.Community{{ACL: "2001", Line: 12}, {ACL: "2001", Line: 16}}
	seen := make(map[int]bool)
	for _, f := range run(t, p, full(t), "").Findings {
		if f.Rule != "snmp.community_acl" {
			continue
		}
		if len(f.Evidence) != 2 || f.Evidence[1].Line != 3 {
			t.Fatalf("missing ACL evidence: %+v", f.Evidence)
		}
		seen[f.Evidence[0].Line] = true
	}
	if !seen[12] || !seen[16] {
		t.Fatalf("declarations merged by shared ACL: %v", seen)
	}
}
