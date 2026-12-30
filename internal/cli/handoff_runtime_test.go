package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/issues"
)

func TestShiftRuntimePhysicalPorts(t *testing.T) {
	t.Parallel()
	const name = "GigabitEthernet1/0/2"
	p := baseline.Interface{Name: name, Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Control: baseline.ControlAuto}
	m := &baseline.Posture{Interfaces: []baseline.Interface{p}}
	m.NAC.Wired = baseline.WiredSwitch
	var ports reviewPorts
	if ports.lookup(m, "Gi1/0/2", "nac.ports") != name || ports.lookup(m, name, "iface.edge") != name {
		t.Fatal("unambiguous physical port missing")
	}
	m.Interfaces[0].Member = true
	if ports.lookup(m, name, "nac.ports") != "" || ports.lookup(m, name, "iface.vlan1") != name {
		t.Fatal("aggregate member used for standalone access check")
	}
	m.Interfaces[0].Kind = baseline.InterfaceAggregate
	if ports.lookup(m, name, "iface.edge") != "" {
		t.Fatal("logical port accepted")
	}
	ports = nil
	m.Interfaces = []baseline.Interface{p, {Name: "Gi1/0/2", Kind: baseline.InterfacePhysical}}
	if ports.lookup(m, name, "iface.edge") != "" || ports.lookup(m, "Gi1/0/2", "nac.ports") != "" {
		t.Fatal("ambiguous port accepted")
	}
}

func TestShiftRuntimePrivatePreview(t *testing.T) {
	t.Parallel()
	r := shiftRow{Review: &runtimeFollowup{RuntimeReview: issues.RuntimeFor("iface.edge"), Status: "ready", command: "netops port-check --port GigabitEthernet1/0/2 --environment private-lab"}}
	b, err := json.Marshal(r)
	if err != nil || bytes.Contains(b, []byte("GigabitEthernet")) || bytes.Contains(b, []byte("private-lab")) {
		t.Fatalf("private command leaked: %q %v", b, err)
	}
}

func TestShiftNoComparable(t *testing.T) {
	t.Parallel()
	for _, coverage := range []issues.ShiftCoverage{{}, {Total: 1, Disabled: 1}, {Total: 1, NotApplicable: 1}, {Total: 1, Unverified: 1}} {
		s := shiftResult{Scope: shiftScope{Coverage: coverage}}
		s.finish(nil, false)
		if s.status() != "partial" || len(s.all) != 1 || s.all[0].Reason != "no_comparable_checks" {
			t.Fatalf("empty handoff accepted: %+v", s)
		}
	}
}

func TestShiftSameDeviceReclassified(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	at := time.Now().UTC().Add(-3 * time.Minute)
	saveShiftPair(t, f, "before", at, "version 10.4\nhostname leaf\nclock timezone CST 8 0\n", verifyBad)
	after := saveShiftPair(t, f, "after", at.Add(time.Minute), "version 10.4\nhostname leaf\nclock timezone CST 8 0\n", verifyGood)
	raw := []byte("devices:\n  - {id: a, name: leaf, platform: cisco_nxos, mgmt: 192.0.2.1}\n  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2, site: elsewhere}\n")
	if err := os.WriteFile(f.profile.Inventory, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"issues", "handoff", "--before", "before", "--after", "after"}
	for _, extra := range [][]string{nil, {"--snapshot", after.ID}} {
		code, output := f.command(t, append(args, extra...)...)
		var doc struct{ Result shiftResult }
		if code != ExitIncomplete || json.Unmarshal(output, &doc) != nil || doc.Result.Scope.Coverage.ScopeChanged != 1 || doc.Result.Scope.Coverage.Comparable != 1 || doc.Result.Counts.Resolved != 0 || doc.Result.Counts.Changed != 1 || doc.Result.Counts.Pending != 1 || bytes.Contains(output, []byte("elsewhere")) {
			t.Fatalf("scope drift: %d %.2000s", code, output)
		}
	}
}
