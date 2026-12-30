package report

import (
	"slices"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline"
)

// Object records an explicit assessment of one member of a rule's scope.
// Subject is the canonical device-relative key. Line is evidence, never identity.
type Object struct {
	Subject string `json:"subject"`
	Status  Status `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Line    int    `json:"line,omitempty"`
}

// ObjectKey returns the same escaped path used by the assessment store.
func ObjectKey(kind, name string) string {
	key, _ := assess.NewSubject(kind, name).MarshalText()
	return string(key)
}

// ObjectsFor returns explicit members, including the port observations carried
// separately for NAC reporting. An empty, known scope is distinct from an
// assessment that did not report individual objects.
func (d Device) ObjectsFor(id assess.RuleID) ([]Object, bool) {
	if objects, ok := d.Objects[id]; ok {
		return objects, true
	}
	if id != "nac.ports" || d.PortAccess == nil {
		return nil, false
	}
	waived := make(map[string]bool)
	for _, r := range d.Results {
		if r.Finding.Rule != id {
			continue
		}
		for _, field := range r.Finding.Fields {
			if field.Key == "interface" {
				if _, seen := waived[field.Value]; !seen || r.Open() {
					waived[field.Value] = !r.Open()
				}
			}
		}
	}
	ports := d.PortAccess
	complete := ports.Status == baseline.PortsEvaluated && d.PortEvidenceComplete()
	out := make([]Object, 0, len(ports.Ports))
	for _, port := range ports.Ports {
		o := Object{Subject: ObjectKey("interface", port.Name), Status: StatusIncomplete, Reason: port.Reason}
		if len(port.Evidence) != 0 {
			o.Line = port.Evidence[0].Line
		}
		switch port.State {
		case baseline.PortPass:
			if complete {
				o.Status = StatusPass
			}
		case baseline.PortFail:
			o.Status = StatusFail
			if waived[port.Name] {
				o.Status = StatusWaived
			}
		case baseline.PortInterconnect, baseline.PortExcluded:
			o.Status = StatusNotApplicable
		}
		out = append(out, o)
	}
	return out, true
}

func (d Device) outsideScope(id assess.RuleID) bool {
	objects, ok := d.Objects[id]
	return ok && !slices.ContainsFunc(objects, func(o Object) bool { return o.Status != StatusNotApplicable })
}

// PortEvidenceComplete checks the shared prerequisites for per-port decisions.
// The public report retains the deployment separately from the in-memory model.
func (d Device) PortEvidenceComplete() bool {
	p := d.PortAccess
	return p != nil && d.Error == "" && !d.Source.Incomplete() && p.Status != baseline.PortsUnknown && p.Reason != "partial_config" && !p.Deployment.Partial && (d.WiredDeployment == nil || !d.WiredDeployment.Partial)
}
