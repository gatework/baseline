package baseline

import (
	"slices"

	"github.com/gatework/netops/evidence"
)

// PortAssessment records the wired 802.1X decision for every visible layer-2 port.
type PortAssessment struct {
	// Deployment is observed before per-port policy. The device report stores it
	// separately so the global rule can explain its scope when port checks are disabled.
	Deployment WiredDeployment `json:"-"`
	Status     string          `json:"status"`
	Reason     string          `json:"reason,omitempty"`
	Ports      []PortDecision  `json:"ports,omitempty"`
}

// WiredDeployment records whether the backup establishes a wired 802.1X deployment.
// Interfaces lists locally configured layer-2 authenticators in configuration order.
type WiredDeployment struct {
	Status        string               `json:"status"`
	Reason        string               `json:"reason,omitempty"`
	GlobalEnabled bool                 `json:"global_enabled"`
	GlobalLine    int                  `json:"global_line,omitempty"`
	Interfaces    []WiredAuthenticator `json:"interfaces,omitempty"`
}

// WiredAuthenticator identifies an interface and the statement establishing its role.
type WiredAuthenticator struct {
	Name string `json:"name"`
	Line int    `json:"line"`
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
