package baseline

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
	Name        string        `json:"name"`
	Kind        InterfaceKind `json:"kind"`
	Mode        PortMode      `json:"mode,omitempty"`
	Shutdown    bool          `json:"shutdown,omitempty"`
	Description string        `json:"description,omitempty"`
	// AccessVLAN is the access VLAN of an access port, 0 when unset.
	AccessVLAN int  `json:"access_vlan,omitempty"`
	Edge       bool `json:"edge,omitempty"` // STP edge / portfast
	Dot1x      bool `json:"dot1x,omitempty"`
	MACAuth    bool `json:"mac_auth,omitempty"`
	// Domain is the authentication domain forced on the port, if any.
	Domain     string `json:"domain,omitempty"`
	LoopDetect bool   `json:"loop_detect,omitempty"`
	// Member reports membership of an aggregate.
	Member bool `json:"member,omitempty"`
	Line   int  `json:"line,omitempty"`
}

// EndHost reports a port that faces end hosts: a physical access
// or hybrid port that is up and not part of an aggregate.
func (i Interface) EndHost() bool {
	return i.Kind == InterfacePhysical && (i.Mode == PortAccess || i.Mode == PortHybrid) && !i.Shutdown && !i.Member
}

// NAC is the network access control (802.1X and MAC authentication)
// configuration.
type NAC struct {
	Dot1x   bool `json:"dot1x"`    // enabled globally
	MACAuth bool `json:"mac_auth"` // enabled globally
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
