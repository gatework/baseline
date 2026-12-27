package check_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set/ipset"

	"github.com/gatework/baseline"
)

func TestEndpointFindingsCiteInheritedSource(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Logging.SourceLine = 27
	p.Time.SourceLine = 39
	const rules = `rules:
  logging.hosts: {params: {endpoints: ["192.0.2.1 source=Vlan20"]}}
  ntp.servers: {params: {endpoints: ["192.0.2.2 source=Vlan20"]}}`
	seen := map[int]bool{}
	for _, f := range run(t, p, full(t), rules).Findings {
		line := 0
		switch f.Rule {
		case "logging.hosts":
			line = p.Logging.SourceLine
		case "ntp.servers":
			line = p.Time.SourceLine
		default:
			continue
		}
		seen[line] = slices.ContainsFunc(f.Evidence, func(ref evidence.SourceRef) bool { return ref.Line == line })
	}
	if !seen[27] || !seen[39] {
		t.Fatalf("inherited source evidence was lost: %+v", seen)
	}
}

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
