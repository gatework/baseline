package issues

import (
	"slices"
	"strconv"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

type findingGroup struct {
	part  report.Deviation
	f     *assess.Finding
	refs  []evidence.SourceRef
	open  bool
	count int
}

// groupedFindings applies the same one-row-per-key rule as RecheckContext.
// A waived declaration cannot hide another open one. Keep only evidence
// supporting the selected status and leave the source report untouched.
func groupedFindings(results []*report.Result) []findingGroup {
	if len(results) == 0 {
		return nil
	}
	var groups []findingGroup
	var index map[report.Deviation]int
	for i := range results {
		r := results[i]
		parts := r.Deviations()
		if groups == nil {
			size := max(len(parts), len(results))
			groups = make([]findingGroup, 0, size)
			if size > 1 {
				index = make(map[report.Deviation]int, size)
			}
		}
		for j, part := range parts {
			g := findingGroup{part: part, f: &r.Finding, open: r.Open(), count: 1}
			g.refs = memberRefs(&r.Finding, part, j, len(parts))
			if k, exists := index[part]; exists {
				prev := &groups[k]
				switch {
				case g.open && !prev.open:
					*prev = g
				case g.open == prev.open:
					prev.count++
					prev.refs = append(prev.refs, g.refs...)
				}
				continue
			}
			if index != nil {
				index[part] = len(groups)
			}
			groups = append(groups, g)
		}
	}
	return groups
}

// Some older aggregate reports lack a source for individual members. Use
// position only for one-to-one references. Otherwise rely on recorded scope.
func memberRefs(f *assess.Finding, part report.Deviation, i, n int) []evidence.SourceRef {
	refs := f.Evidence
	if n > 1 && (part.Port != "" || part.Binding != "") {
		if len(refs) != n {
			return nil
		}
		return refs[i : i+1 : i+1]
	}
	return slices.Clip(refs)
}

func (g findingGroup) detail(row Risk, d report.Device, c report.Check, complete bool) Diagnosis {
	fact := memberMeasurement(*g.f, g.part.Endpoint)
	if fact != nil && g.part.ObjectKey == "snmp:communities" {
		fact.Observed = strconv.Itoa(g.count)
	}
	if g.f.Rule == "nac.ports" && d.PortAccess != nil {
		for _, port := range d.PortAccess.Ports {
			if port.Name != g.part.Port || port.State != baseline.PortFail {
				continue
			}
			switch port.Reason {
			case "global_disabled", "aggregate_unsupported", "aggregate_unconfigured", "force_authorized", "force_unauthorized", "mac_only", "dot1x_missing":
				fact = newFact("port_authentication", "dot1x_enabled", port.Reason)
			}
			g.refs = append(g.refs, port.Evidence...)
		}
	}
	lines := []int{}
	if row.Line > 0 {
		lines = append(lines, row.Line)
	}
	for _, ref := range g.refs {
		if ref.Line > 0 {
			lines = append(lines, ref.Line)
		}
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	policy, err := remediate.PolicyFingerprint(d, []report.Check{c})
	if err != nil {
		policy = ""
		complete = false
	}
	return Diagnosis{
		Requirement: c.Requirement(d), Fact: fact, Risk: row, Policy: string(policy), Observed: d.Source.CapturedAt,
		EvidenceComplete: complete, Lines: lines[:min(16, len(lines))], AdditionalLines: max(0, len(lines)-16),
		ObjectKind: ObjectKind(g.part.ObjectKey),
	}
}

// ObjectKind returns a reviewed category for a subject, never the raw key.
func ObjectKind(subject string) string {
	if subject == "device" {
		return "device"
	}
	var subj assess.Subject
	if subj.UnmarshalText([]byte(subject)) != nil {
		return "other"
	}
	// Function, deviation, port and VRF may qualify an object. Prefer the
	// most specific reviewed business entity, not an arbitrary suffix.
	parts := subj.Parts()
	for i, part := range slices.Backward(parts) {
		switch part.Kind {
		case "snmp":
			if part.Key == "communities" {
				return "snmp-community"
			}
			return "snmp"
		case "feature", "snmp-trap", "snmp-community", "slot", "account", "interface", "binding", "line",
			"aaa", "aaa-group", "peer", "server", "service", "ntp", "nac", "snmp-user", "clock", "logging",
			"device", "block", "endpoint":
			return part.Kind
		case "vrf", "port":
			if i == 0 {
				return part.Kind
			}
		}
	}
	return "other"
}
