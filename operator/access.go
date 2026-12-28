package operator

import (
	"context"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/operator/replay"
)

// AccessBinding records the domain setting for an active configuration path.
// Domain names are deliberately omitted. Method is "dot1x" or "mac".
type AccessBinding struct {
	Method           string `json:"method"`
	DomainConfigured bool   `json:"domain_configured"`
	Inherited        bool   `json:"inherited,omitempty"`
	Line             int    `json:"line"`
}

// AccessObservation separates global configuration from local port switches.
// A nil GlobalMACAuth means there is no modeled standalone global switch.
// Bindings contains only the paths resolved by the extractor for this port.
// Neither settings nor bindings attest to a live session or authorization.
type AccessObservation struct {
	ObjectKey         string               `json:"object_key"`
	Line              int                  `json:"line"`
	Shutdown          bool                 `json:"shutdown"`
	ShutdownLine      int                  `json:"shutdown_line,omitempty"`
	GlobalDot1X       bool                 `json:"global_dot1x"`
	GlobalLine        int                  `json:"global_line,omitempty"`
	GlobalMACAuth     *bool                `json:"global_mac_auth,omitempty"`
	GlobalMACAuthLine int                  `json:"global_mac_auth_line,omitempty"`
	PortSecurity      bool                 `json:"port_security"`
	Dot1X             bool                 `json:"dot1x"`
	Dot1XLine         int                  `json:"dot1x_line,omitempty"`
	MACAuth           bool                 `json:"mac_auth"`
	MACAuthLine       int                  `json:"mac_auth_line,omitempty"`
	Control           baseline.PortControl `json:"control"`
	ControlLine       int                  `json:"control_line,omitempty"`
	Bindings          []AccessBinding      `json:"bindings"`
	ObservationID     string               `json:"observation_id"`
	ObservedAt        time.Time            `json:"observed_at"`
}

// InspectAccess reads one unambiguous, standalone physical access or hybrid
// port from an authorized pinned member. A disabled port still has observable
// configuration but cannot contribute an active domain binding.
func InspectAccess(ctx context.Context, req replay.Request, port string) (AccessObservation, string, error) {
	cfg, gap, err := inspectPort(ctx, req, port, baseline.FacetInterface, baseline.FacetNAC, baseline.FacetWiredPorts)
	if err != nil || gap != "" {
		return AccessObservation{}, gap, err
	}
	i, n := cfg.port, cfg.posture.NAC
	if n.Wired != baseline.WiredSwitch || i.Kind != baseline.InterfacePhysical || i.Member || i.Link.Kind != "" ||
		(i.Mode != baseline.PortAccess && i.Mode != baseline.PortHybrid) {
		return AccessObservation{}, "unsupported_access_port", nil
	}
	if n.Dot1xUnknown || i.Control == baseline.ControlUnknown || i.Control == "" {
		return AccessObservation{}, "unknown_access_control", nil
	}
	a := AccessObservation{
		ObjectKey: interfaceObject(&req, i.Name), Line: i.Line,
		Shutdown: i.Shutdown, ShutdownLine: i.ShutdownLine,
		GlobalDot1X: n.Dot1x, GlobalLine: n.Dot1xLine, PortSecurity: n.PortSecurity,
		Dot1X: i.Dot1x, Dot1XLine: i.Dot1xLine,
		MACAuth: i.MACAuth, MACAuthLine: i.MACAuthLine,
		Control: i.Control, ControlLine: i.ControlLine,
		Bindings: []AccessBinding{}, ObservationID: cfg.id, ObservedAt: cfg.at,
	}
	if cfg.dialect == "comware" {
		a.GlobalMACAuth, a.GlobalMACAuthLine = new(n.MACAuth), n.MACAuthLine
	}
	if !i.Shutdown {
		a.Bindings = accessBindings(i, n)
	}
	if err := ctx.Err(); err != nil {
		return AccessObservation{}, "", err
	}
	return a, "", nil
}

// Comware may retain one global domain for many inheriting ports alongside
// explicit per-port overrides. Match the declaration name after alias lookup.
func accessBindings(i *baseline.Interface, n baseline.NAC) []AccessBinding {
	bindings := make([]AccessBinding, 0, 2)
	for _, method := range []string{"dot1x", "mac"} {
		if method == "dot1x" && (!n.Dot1x || !i.Dot1x || i.Control != baseline.ControlAuto) ||
			method == "mac" && (!n.MACAuth || !i.MACAuth) {
			continue
		}
		var selected *baseline.NACDomain
		for j := range n.Bindings {
			b := &n.Bindings[j]
			if b.Method != method {
				continue
			}
			if b.Binding == i.Name {
				selected = b
				break
			}
			if b.Binding == "global" {
				selected = b
			}
		}
		if selected != nil {
			bindings = append(bindings, AccessBinding{Method: method, DomainConfigured: selected.Domain != "", Inherited: selected.Binding == "global", Line: selected.Line})
		}
	}
	return bindings
}
