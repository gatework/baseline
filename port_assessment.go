package baseline

import (
	"slices"

	"github.com/gatework/netops/v2/evidence"
)

// PortAssessment records the wired 802.1X decision for every visible layer-2 port.
type PortAssessment struct { //nolint:recvcheck // Keep Incomplete available on values; MarkPartial modifies the assessment.
	// Deployment is observed before per-port policy. The device report stores it
	// separately so the global rule can explain its scope when port checks are disabled.
	Deployment WiredDeployment `json:"-"`
	Status     string          `json:"status"`
	Reason     string          `json:"reason,omitempty"`
	Ports      []PortDecision  `json:"ports,omitempty"`
}

// WiredConfiguration describes the two independent observations in a backup.
type WiredConfiguration string

// Configuration states distinguish observed declarations from indeterminate or inapplicable devices.
const (
	WiredOff            WiredConfiguration = "off"
	WiredGlobalOnly     WiredConfiguration = "global_only"
	WiredInterfacesOnly WiredConfiguration = "interfaces_only"
	WiredConfigured     WiredConfiguration = "configured"
	WiredIndeterminate  WiredConfiguration = "unknown"
	WiredNotApplicable  WiredConfiguration = "not_applicable"
)

// WiredDeployment records configuration evidence before policy and topology exclusions.
// Interfaces are local authenticator declarations on physical interfaces or bundles.
// LocalReadyPorts counts administratively enabled physical ports with a known local
// enforcement point, independently of the global switch and runtime sessions.
type WiredDeployment struct {
	Expectation     string               `json:"expectation,omitempty"`  // effective device deployment policy
	PolicyLayer     string               `json:"policy_layer,omitempty"` // empty for the built-in expectation
	Configuration   WiredConfiguration   `json:"configuration,omitempty"`
	Status          string               `json:"status"`
	Reason          string               `json:"reason,omitempty"`
	GlobalEnabled   *bool                `json:"global_enabled"` // nil when the platform or its effective state is unknown
	GlobalLine      int                  `json:"global_line,omitempty"`
	Interfaces      []WiredAuthenticator `json:"interfaces,omitempty"`
	VisiblePorts    int                  `json:"visible_ports"`
	LocalReadyPorts int                  `json:"local_ready_ports"`
	Partial         bool                 `json:"partial,omitempty"`        // counts are known minima
	InventoryLine   int                  `json:"inventory_line,omitempty"` // first visible layer-2 physical port
}

// MarkPartial preserves proven configuration while keeping missing declarations
// and uncertain enforcement out of negative device conclusions.
func (a *PortAssessment) MarkPartial() {
	d := &a.Deployment
	d.Partial = true
	if len(d.Interfaces) == 0 {
		d.Configuration = WiredIndeterminate
	}
	if len(d.Interfaces) == 0 || (d.LocalReadyPorts == 0 && d.GlobalEnabled != nil && *d.GlobalEnabled) {
		d.Status, d.Reason = PortsUnknown, "partial_config"
	}
	if a.Status == PortsNotApplicable {
		a.Status = PortsUnknown
	}
	a.Reason = "partial_config"
}

// WiredAuthenticator identifies an interface and the statement establishing its role.
type WiredAuthenticator struct {
	Name         string      `json:"name"`
	Line         int         `json:"line"`
	Control      PortControl `json:"control,omitempty"`
	ControlLine  int         `json:"control_line,omitempty"`
	Shutdown     bool        `json:"shutdown,omitempty"`
	ShutdownLine int         `json:"shutdown_line,omitempty"`
}

// Device-level applicability.
const (
	PortsEvaluated     = "evaluated"
	PortsNotApplicable = "not_applicable"
	PortsUnknown       = "unknown"
)

// PortDecision describes one physical port once, including any inherited policy or evidence.
type PortDecision struct {
	DefaultVLAN bool `json:"default_vlan,omitempty"` // matched VLAN came from the platform default
	// Enforcement is group, member, unsupported or unknown for aggregate members.
	Enforcement AggregateAuth        `json:"enforcement,omitempty"`
	Name        string               `json:"name"`
	State       string               `json:"state"`
	Reason      string               `json:"reason,omitempty"`
	Mode        PortMode             `json:"mode,omitempty"`
	Shutdown    bool                 `json:"shutdown,omitempty"`
	Dot1x       bool                 `json:"dot1x,omitempty"`
	MACAuth     bool                 `json:"mac_auth,omitempty"`
	Control     PortControl          `json:"control,omitempty"`
	Aggregate   string               `json:"aggregate,omitempty"`
	Layer       string               `json:"layer,omitempty"`
	Match       string               `json:"match,omitempty"`
	Link        PortLink             `json:"link,omitzero"`
	Evidence    []evidence.SourceRef `json:"evidence,omitempty"`
}

// Per-port verdicts distinguish administrative exclusions from configuration evidence.
const (
	PortPass         = "pass"
	PortFail         = "fail"
	PortInterconnect = "interconnect"
	PortExcluded     = "excluded"
	PortUncertain    = "unknown"
)

// Incomplete reports whether a device or port could not be assessed.
func (a PortAssessment) Incomplete() bool {
	return a.Status == PortsUnknown || a.Reason == "partial_config" || slices.ContainsFunc(a.Ports, func(p PortDecision) bool { return p.State == PortUncertain })
}
