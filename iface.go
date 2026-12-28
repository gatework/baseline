package baseline

import (
	"time"

	"github.com/gatework/netops/v2/evidence"
)

// PortMode is the layer-2 role of an interface.
type PortMode string

// Port modes.
const (
	PortUnknown PortMode = ""
	PortAccess  PortMode = "access"
	PortTrunk   PortMode = "trunk"
	PortHybrid  PortMode = "hybrid"
	PortRouted  PortMode = "routed"
)

// InterfaceKind classifies interfaces for checks that apply to some kinds
// only.
type InterfaceKind string

// Interface kinds.
const (
	InterfacePhysical  InterfaceKind = "physical"
	InterfaceAggregate InterfaceKind = "aggregate"
	InterfaceVLAN      InterfaceKind = "vlan"
	InterfaceLoopback  InterfaceKind = "loopback"
	InterfaceMgmt      InterfaceKind = "mgmt"
	InterfaceOther     InterfaceKind = "other"
)

// Interface is the configuration of one interface.
type Interface struct {
	Name         string        `json:"name"`
	Kind         InterfaceKind `json:"kind"`
	Mode         PortMode      `json:"mode,omitempty"`
	Shutdown     bool          `json:"shutdown,omitempty"`
	ShutdownLine int           `json:"shutdown_line,omitempty"`
	Description  string        `json:"description,omitempty"`
	// AccessVLAN is the configured or default access VLAN, 0 when unknown.
	AccessVLAN     int  `json:"access_vlan,omitempty"`
	AccessVLANLine int  `json:"access_vlan_line,omitempty"` // zero for the platform default
	Edge           bool `json:"edge,omitempty"`             // STP edge / portfast
	Dot1x          bool `json:"dot1x,omitempty"`
	MACAuth        bool `json:"mac_auth,omitempty"`
	// Domain is the authentication domain forced on the port, if any.
	Domain string `json:"domain,omitempty"`
	// Dot1xDomain is the explicit port domain for 802.1X, independent of MAC authentication.
	Dot1xDomain string `json:"dot1x_domain,omitempty"`
	LoopDetect  bool   `json:"loop_detect,omitempty"`
	// Member reports membership of an aggregate.
	Member          bool          `json:"member,omitempty"`
	Aggregation     AggregateAuth `json:"aggregation,omitempty"`
	Aggregate       string        `json:"aggregate,omitempty"`
	MemberLine      int           `json:"member_line,omitempty"`
	DescriptionLine int           `json:"description_line,omitempty"`
	Dot1xLine       int           `json:"dot1x_line,omitempty"`
	MACAuthLine     int           `json:"mac_auth_line,omitempty"`
	Control         PortControl   `json:"control,omitempty"`
	ControlLine     int           `json:"control_line,omitempty"`
	Link            PortLink      `json:"link,omitzero"`
	Line            int           `json:"line,omitempty"`
}

// EndHost reports a port that faces end hosts: a physical access
// or hybrid port that is up and not part of an aggregate.
func (i Interface) EndHost() bool {
	return i.Link.Kind == "" && i.Kind == InterfacePhysical && (i.Mode == PortAccess || i.Mode == PortHybrid) && !i.Shutdown && !i.Member
}

// NAC is the network access control (802.1X and MAC authentication)
// configuration.
type NAC struct {
	// PortSecurity indicates that port modes control authenticators instead of standalone 802.1X.
	PortSecurity bool          `json:"port_security,omitempty"`
	Wired        WiredRole     `json:"wired,omitempty"`
	Aggregation  AggregateAuth `json:"aggregation,omitempty"`
	Dot1xLine    int           `json:"dot1x_line,omitempty"`
	Dot1x        bool          `json:"dot1x"`                   // enabled globally
	Dot1xUnknown bool          `json:"dot1x_unknown,omitempty"` // effective global state depends on an unresolved port mode
	MACAuth      bool          `json:"mac_auth"`                // enabled globally
	MACAuthLine  int           `json:"mac_auth_line,omitempty"`
	// Bindings are the active authentication domains resolved by the
	// extractor. Disabled ports and unbound WLAN templates are excluded.
	Bindings []NACDomain `json:"bindings,omitempty"`
	// Method is the global wired 802.1X authentication method (eap, chap, pap).
	Method string `json:"method,omitempty"`
	Line   int    `json:"line,omitempty"`
}

// NACDomain identifies where an effective access authentication domain is used.
// Binding identifies the global setting, interface or WLAN service template.
// An empty Domain means the active authenticator lacks a pinned domain.
type NACDomain struct {
	Domain      string `json:"domain,omitempty"`
	Method      string `json:"method,omitempty"`
	Binding     string `json:"binding,omitempty"`
	Line        int    `json:"line,omitempty"`         // effective domain declaration
	EnableLine  int    `json:"enable_line,omitempty"`  // WLAN template enablement
	BindingLine int    `json:"binding_line,omitempty"` // one radio binding the template
}

// DomainBindings returns the active wired and WLAN authentication paths.
// A globally active authenticator with no assigned domain is observable.
func (n NAC) DomainBindings() []NACDomain {
	if len(n.Bindings) == 0 && (n.Dot1x || n.MACAuth) {
		return []NACDomain{{Binding: "global", Line: n.Line}}
	}
	return n.Bindings
}

// WiredRole identifies whether wired authenticator policy applies to the device.
type WiredRole string

// Wired roles are independent of WLAN authentication on the same platform.
const (
	WiredSwitch  WiredRole = "switch"
	WiredOther   WiredRole = "not_applicable"
	WiredUnknown WiredRole = "unknown"
)

// AggregateAuth identifies where the platform enforces wired authentication on a bundle.
type AggregateAuth string

// An unrecognized model or release leaves the enforcement point unknown.
const (
	AuthOnGroup      AggregateAuth = "group"
	AuthOnMember     AggregateAuth = "member"
	AuthNotSupported AggregateAuth = "unsupported"
	AuthUnknown      AggregateAuth = "unknown"
)

// PortControl is the effective administrative authorization mode.
type PortControl string

// Unknown control syntax is retained for an incomplete port verdict.
const (
	ControlAuto    PortControl = "auto"
	ControlBypass  PortControl = "force_authorized"
	ControlBlocked PortControl = "force_unauthorized"
	ControlUnknown PortControl = "unknown"
)

// PortLink records configuration evidence for a switch interconnect or a one-sided hint.
type PortLink struct {
	PeerBatchID    string              `json:"peer_collection_id,omitempty"`
	Kind           string              `json:"kind,omitempty"`
	Peer           string              `json:"peer,omitempty"`
	RemotePort     string              `json:"remote_port,omitempty"`
	Line           int                 `json:"line,omitempty"`
	PeerEvidence   *evidence.SourceRef `json:"peer_evidence,omitempty"`
	PeerCapturedAt time.Time           `json:"peer_captured_at,omitzero"`
}

// Interconnect evidence kinds.
const (
	LinkIRF        = "irf"
	LinkVPC        = "vpc_peer"
	LinkReciprocal = "reciprocal"
	LinkHint       = "hint"
)

// Confirmed reports sufficient configuration evidence to exempt an interconnect.
func (l PortLink) Confirmed() bool {
	return l.Kind == LinkIRF || l.Kind == LinkVPC || l.Kind == LinkReciprocal
}
