package mgmt

import (
	"net/netip"

	"github.com/gatework/netops/v2/set/ipset"

	"github.com/gatework/baseline"
)

// SourceList collects positive source grants for one administrative protocol.
// Separate grants can jointly permit the entire address space.
type SourceList struct {
	grants                                    []ipset.Range
	firstLine, lastLine, unknownLine, anyLine int
}

// With appends a grant. The zero range denotes an undecodable source.
func (g SourceList) With(grant ipset.Range, line int) SourceList {
	if !grant.IsValid() {
		g.unknownLine = line
		return g
	}
	if grant.From().IsUnspecified() && !grant.To().Next().IsValid() {
		g.anyLine = line
		return g
	}
	if len(g.grants) == 0 {
		g.firstLine = line
	}
	g.lastLine = line
	g.grants = append(g.grants, grant)
	return g
}

// Apply records the effective access of the listener. A full union in either
// family proves unrestricted access even in the presence of unknown grants.
func (g SourceList) Apply(s *baseline.Service, name string) (baseline.ACL, bool) {
	if g.anyLine > 0 {
		s.Access, s.AccessLine = baseline.AccessUnrestricted, g.anyLine
		return baseline.ACL{}, false
	}
	var b ipset.Builder
	for _, grant := range g.grants {
		b.AddRange(grant.From(), grant.To())
	}
	set, err := b.Build()
	switch {
	case err != nil:
		s.Access, s.AccessLine = baseline.AccessUnknown, g.firstLine
	case set.ContainsPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0)),
		set.ContainsPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0)):
		s.Access, s.AccessLine = baseline.AccessUnrestricted, g.lastLine
	case g.unknownLine > 0:
		s.Access, s.AccessLine = baseline.AccessUnknown, g.unknownLine
	case len(g.grants) > 0:
		s.ACL, s.Access, s.AccessLine = name, baseline.AccessRestricted, g.firstLine
		return baseline.ACL{Name: name, Line: g.firstLine, Rules: len(g.grants), Sources: &set}, true
	}
	return baseline.ACL{}, false
}

// Bind keeps the common ACL name for listeners sharing the same grants.
// Different source policies on the same appliance need distinct evidence.
func (g SourceList) Bind(s *baseline.Service, acls map[string]baseline.ACL, name, protocol string) {
	acl, restricted := g.Apply(s, name)
	if !restricted {
		return
	}
	if old, exists := acls[name]; exists && (old.Line != acl.Line || old.Rules != acl.Rules ||
		old.Sources == nil || !old.Sources.Equal(*acl.Sources)) {
		acl.Name += "-" + protocol
		s.ACL = acl.Name
	}
	acls[acl.Name] = acl
}

// AddressAccess decodes one address or CIDR. Invalid grants are retained
// as zero ranges so that With cannot treat them as absent.
func AddressAccess(source string) ipset.Range {
	if addr, err := netip.ParseAddr(source); err == nil {
		r, _ := ipset.NewRange(addr, addr)
		return r
	}
	prefix, _ := netip.ParsePrefix(source)
	r, _ := ipset.RangeOfPrefix(prefix)
	return r
}
