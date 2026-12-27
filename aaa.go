package baseline

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// MethodKind is the kind of one AAA method.
type MethodKind int

// Method kinds.
const (
	MethodUnset MethodKind = iota
	MethodGroup            // a remote server group
	MethodLocal            // the local user database
	MethodNone             // no AAA: always succeeds
)

var methodNames = [...]string{"", "group", "local", "none"}

// String returns the lowercase name.
func (k MethodKind) String() string {
	if k < 0 || int(k) >= len(methodNames) {
		return fmt.Sprintf("MethodKind(%d)", int(k))
	}
	return methodNames[k]
}

// MarshalText encodes the kind by name.
func (k MethodKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Method is one step of a method list.
type Method struct {
	Kind     MethodKind `json:"kind"`
	Protocol string     `json:"protocol,omitempty"` // "tacacs" or "radius" for MethodGroup
	Group    string     `json:"group,omitempty"`    // server group name for MethodGroup
}

// String returns "tacacs:3A", "local" or "none".
func (m Method) String() string {
	if m.Kind == MethodGroup {
		return m.Protocol + ":" + m.Group
	}
	return m.Kind.String()
}

// MethodList is an ordered fallback chain of methods; empty means not
// configured.
type MethodList []Method

// Remote reports whether the first method is a server group.
func (l MethodList) Remote() bool { return len(l) > 0 && l[0].Kind == MethodGroup }

// Has reports whether any method is of kind k.
func (l MethodList) Has(k MethodKind) bool {
	return slices.ContainsFunc(l, func(m Method) bool { return m.Kind == k })
}

// String joins the methods with " > ".
func (l MethodList) String() string {
	parts := make([]string, len(l))
	for i, m := range l {
		parts[i] = m.String()
	}
	return strings.Join(parts, " > ")
}

// MethodSet is the AAA configuration applied to one set of logins: an H3C
// ISP domain, or a Cisco method list name ("default" or a named list).
type MethodSet struct {
	Name string `json:"name"`
	// Login authenticates management logins.
	Login MethodList `json:"login,omitempty"`
	// Authorization authorizes the login session (exec, user role).
	Authorization MethodList `json:"authorization,omitempty"`
	// Commands authorizes each command.
	Commands MethodList `json:"commands,omitempty"`
	// Accounting accounts the login session.
	Accounting MethodList `json:"accounting,omitempty"`
	// CommandAccounting accounts each command.
	CommandAccounting MethodList `json:"command_accounting,omitempty"`
	Line              int        `json:"line,omitempty"`
}

// AAA is the authentication, authorization and accounting configuration.
type AAA struct {
	Groups []ServerGroup `json:"groups,omitempty"`
	Sets   []MethodSet   `json:"sets,omitempty"`
	// Default names the method set that management logins use when a line
	// names none: the H3C default domain, the Cisco "default" list.
	Default string `json:"default,omitempty"`
}

// Group returns the group only if its name is unique across protocols.
func (a AAA) Group(name string) (ServerGroup, bool) {
	return a.GroupFor("", name)
}

// GroupFor resolves a unique server group. An empty protocol is an
// unqualified reference and must still select exactly one group.
func (a AAA) GroupFor(protocol, name string) (ServerGroup, bool) {
	var match ServerGroup
	for _, g := range a.Groups {
		if g.Name != name || name == "" || protocol != "" && g.Protocol != protocol {
			continue
		}
		if match.Name != "" {
			return ServerGroup{}, false
		}
		match = g
	}
	return match, match.Name != ""
}

// Set returns the method set named name.
func (a AAA) Set(name string) (MethodSet, bool) {
	i := slices.IndexFunc(a.Sets, func(s MethodSet) bool { return s.Name == name })
	if i < 0 {
		return MethodSet{}, false
	}
	return a.Sets[i], true
}

// Management returns the method set that management logins use: the set
// named by the line when given, else the default.
func (a AAA) Management(line string) (MethodSet, bool) {
	if line != "" {
		return a.Set(line)
	}
	return a.Set(a.Default)
}

// Servers returns the servers of the groups that list references, in
// method order and then server order, for one function. An unresolved path
// returns nil instead of a partial list.
func (a AAA) Servers(list MethodList, function string) []Server {
	servers, _ := a.servers(list, function)
	return servers
}

// ServerHosts preserves group order, with rank applied within each group.
// ok is false if a remote method lacks a unique group or usable endpoints.
func (a AAA) ServerHosts(list MethodList, function string) (hosts []string, ok bool) {
	servers, ok := a.servers(list, function)
	if !ok {
		return nil, false
	}
	return distinctHosts(servers), true
}

func (a AAA) servers(list MethodList, function string) ([]Server, bool) {
	var out []Server
	for _, m := range list {
		if m.Kind != MethodGroup {
			continue
		}
		g, ok := a.GroupFor(m.Protocol, m.Group)
		if !ok {
			return nil, false
		}
		servers := g.For(function)
		if len(servers) == 0 || slices.ContainsFunc(servers, func(s Server) bool {
			return strings.TrimSpace(s.Host) == "" || s.Port < 0 || s.Port > 65535
		}) {
			return nil, false
		}
		out = append(out, servers...)
	}
	return out, true
}

// ManagementPath is a distinct AAA method set selected by a management entry.
// Found is false when a line references an undefined method set.
type ManagementPath struct {
	Name  string
	Set   MethodSet
	Found bool
}

// ManagementPaths resolves the usable VTYs' method sets in configuration order.
// A device without a usable VTY uses its management default.
func (p *Posture) ManagementPaths() []ManagementPath {
	return p.managementPaths(func(l Line) string { return l.MethodSet })
}

// CommandAuthorizationPaths resolves the active command authorization lists.
func (p *Posture) CommandAuthorizationPaths() []ManagementPath {
	return p.managementPaths(func(l Line) string { return cmp.Or(l.CommandAuthorizationSet, l.MethodSet) })
}

// CommandAccountingPaths resolves the active command accounting lists.
func (p *Posture) CommandAccountingPaths() []ManagementPath {
	return p.managementPaths(func(l Line) string { return cmp.Or(l.CommandAccountingSet, l.MethodSet) })
}

func (p *Posture) managementPaths(binding func(Line) string) []ManagementPath {
	var names []string
	for _, l := range p.Lines {
		name := cmp.Or(binding(l), p.AAA.Default)
		if l.Kind == LineVTY && l.Usable() && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		names = []string{p.AAA.Default}
	}
	paths := make([]ManagementPath, 0, len(names))
	for _, name := range names {
		set, found := p.AAA.Set(name)
		paths = append(paths, ManagementPath{Name: name, Set: set, Found: found})
	}
	return paths
}
