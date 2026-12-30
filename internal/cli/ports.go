package cli

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// selectPort narrows the saved device decision. The device outcome still
// describes rule execution while status and complete refer to this interface.
func (x *explanation) selectPort(name string) error {
	assessment, results := x.PortAccess, x.Results
	x.Interface, x.PortAccess, x.Actual, x.Issues = name, nil, nil, nil
	x.Objects = nil // The selected Port below is the only object in scope.
	x.Results = []report.Result{}
	x.Outcome.Findings = 0
	if assessment == nil {
		// Old reports have only a device verdict. A disabled or skipped
		// rule can still explain why an interface was never inspected.
		if x.Outcome.State == assess.RuleRan {
			x.Status, x.Reason, x.Complete = report.StatusIncomplete, "port_detail_unavailable", false
		}
		return nil
	}
	for i := range assessment.Ports {
		p := &assessment.Ports[i]
		if profiles.Interfaces().Equal(p.Name, name) {
			if x.Port != nil {
				return fmt.Errorf(errDuplicateInterface, x.Device.Label(), name)
			}
			x.Port = p
		}
	}
	if x.Port == nil {
		switch {
		case assessment.Status != baseline.PortsEvaluated && assessment.Reason != "no_required_ports":
			return nil
		case !x.Complete:
			x.Status, x.Reason = report.StatusIncomplete, "interface_unobserved"
			return nil
		default:
			return usageError(errUnknownInterface, x.Device.Label(), name)
		}
	}
	p := x.Port
	x.Interface, x.Reason = p.Name, p.Reason
	// A sibling port can be unknown while this one is fully observed.
	// Device-wide evidence gaps still apply after narrowing the scope.
	x.Complete = x.portEvidenceComplete
	x.Params = map[string]any{}
	switch p.State {
	case baseline.PortPass:
		if x.Complete && assessment.Status == baseline.PortsEvaluated {
			x.Status = report.StatusPass
		} else {
			x.Status, x.Complete = report.StatusIncomplete, false
			x.Reason = cmp.Or(x.Source.Reason, "partial_config")
		}
	case baseline.PortFail:
		x.Status = report.StatusFail
		x.Results = portFindings(results, *p)
		x.Outcome.Findings = len(x.Results)
		if len(x.Results) > 0 && !slices.ContainsFunc(x.Results, report.Result.Open) {
			x.Status = report.StatusWaived
		}
	case baseline.PortExcluded, baseline.PortInterconnect:
		x.Status = report.StatusNotApplicable
		if p.State == baseline.PortExcluded {
			x.Params[p.Reason] = []string{p.Match}
		}
	default:
		x.Status, x.Complete = report.StatusIncomplete, false
	}
	return nil
}

// portFindings preserves the waiver on the grouped finding and projects its
// evidence to the named port. Each finding has one interface field per member.
func portFindings(results []report.Result, p baseline.PortDecision) []report.Result {
	projected := []report.Result{}
	for _, res := range results {
		if !slices.ContainsFunc(res.Finding.Fields, func(f evidence.Field) bool {
			return f.Key == "interface" && profiles.Interfaces().Equal(f.Value, p.Name)
		}) {
			continue
		}
		res.Finding.Fields = []evidence.Field{{Key: "interface", Value: p.Name}}
		res.Finding.Evidence = p.Evidence
		res.Finding.Expected, res.Finding.Actual = "dot1x_enabled", p.Reason
		res.Finding.Detail = portReason(p.Reason)
		projected = append(projected, res)
	}
	return projected
}

func portReason(s string) string { return cmp.Or(portReasons[s], s) }

func renderWiredDeployment(out io.Writer, d baseline.WiredDeployment) {
	if d.Configuration == "" && (d.Reason == "not_switch" || d.Reason == "platform_unknown") {
		return
	}
	if d.Expectation != "" {
		fmt.Fprintf(out, textWiredPolicy, term.SingleLine(d.Expectation), term.SingleLine(cmp.Or(d.PolicyLayer, textBuiltinPolicy)))
	}
	if d.GlobalEnabled != nil || d.GlobalLine > 0 {
		value := textWiredUnknown
		if d.GlobalEnabled != nil {
			value = textWiredOff
			if *d.GlobalEnabled {
				value = textWiredOn
			}
		}
		source := textPlatformDefault
		if d.GlobalLine > 0 {
			source = fmt.Sprintf(textConfigLine, d.GlobalLine)
		}
		fmt.Fprintf(out, textWiredGlobal, value, source)
	}
	if d.Configuration != "" && (d.GlobalEnabled != nil || d.GlobalLine > 0) {
		fmt.Fprintf(out, textWiredObserved, d.VisiblePorts, len(d.Interfaces), d.LocalReadyPorts)
		if d.Partial {
			fmt.Fprint(out, textWiredPartial)
		}
	}
	if len(d.Interfaces) > 0 {
		first := d.Interfaces[0]
		fmt.Fprintf(out, textWiredTrigger, term.SingleLine(first.Name), first.Line)
	}
}

func renderPort(out io.Writer, p baseline.PortDecision) {
	fmt.Fprintf(out, textControl, textPortReason, term.SingleLine(p.State))
	fmt.Fprintf(out, textControl, textPortMode, term.SingleLine(string(p.Mode)))
	fmt.Fprintf(out, textControl, textAuth, fmt.Sprintf(textPortAuth, p.Dot1x, p.MACAuth, p.Shutdown))
	if p.Control != "" {
		fmt.Fprintf(out, textControl, textPortControl, term.SingleLine(string(p.Control)))
	}
	if p.Aggregate != "" {
		fmt.Fprintf(out, textControl, textPortGroup, term.SingleLine(p.Aggregate))
	}
	if p.Enforcement != "" {
		fmt.Fprintf(out, textControl, textPortEnforcement, term.SingleLine(string(p.Enforcement)))
	}
	if p.Layer != "" || p.Match != "" {
		fmt.Fprintf(out, textControl, textPortPolicy, term.SingleLine(strings.TrimSpace(p.Layer+" "+p.Match)))
	}
	if p.DefaultVLAN {
		fmt.Fprintf(out, textControl, textDefaultVLAN, textPlatformDefault)
	}
	if p.Link.Kind != "" {
		link := strings.TrimSpace(portReason(p.Link.Kind) + " " + p.Link.Peer + " " + p.Link.RemotePort)
		fmt.Fprintf(out, textControl, textPortPeer, term.SingleLine(link))
	}
	for _, ref := range p.Evidence {
		renderRef(out, ref)
	}
	if ref := p.Link.PeerEvidence; ref != nil && !slices.Contains(p.Evidence, *ref) {
		renderRef(out, *ref)
	}
}

// portCounts counts physical interfaces, including excluded and indeterminate
// decisions, independently of the number of device-level findings.
type portCounts struct {
	states map[string]int
	total  int
	both   int
}

func (c *portCounts) add(ports []baseline.PortDecision) {
	if c.states == nil {
		c.states = map[string]int{}
	}
	for _, p := range ports {
		c.states[p.State]++
		c.total++
		if p.Dot1x && p.MACAuth {
			c.both++
		}
	}
}

func (c *portCounts) render(out io.Writer) {
	fmt.Fprintf(out, textPortCounts, c.total, c.states[baseline.PortPass], c.states[baseline.PortFail],
		c.states[baseline.PortInterconnect], c.states[baseline.PortExcluded], c.states[baseline.PortUncertain])
	fmt.Fprintf(out, textPortBoth, c.both)
}

func renderPortTotals(out io.Writer, ports []baseline.PortDecision) {
	var c portCounts
	c.add(ports)
	c.render(out)
}

func renderPortSummary(out io.Writer, devices []report.Device) {
	var counts portCounts
	for _, d := range devices {
		if d.PortAccess != nil {
			counts.add(d.PortAccess.Ports)
		}
	}
	if counts.total > 0 {
		counts.render(out)
	}
}
