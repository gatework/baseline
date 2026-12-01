package mgmt

import (
	"net/netip"

	"github.com/gatework/baseline"
)

// SourceList collects positive source grants for an appliance's management
// protocol. A grant to any source always wins. An undecoded grant prevents
// inferring a restriction from the other entries.
type SourceList struct {
	rules                                int
	restrictedLine, anyLine, unknownLine int
}

// With returns the list including a source grant and its original configuration line.
func (g SourceList) With(mode baseline.AccessMode, line int) SourceList {
	g.rules++
	switch mode {
	case baseline.AccessRestricted:
		if g.restrictedLine == 0 {
			g.restrictedLine = line
		}
	case baseline.AccessUnrestricted:
		g.anyLine = line
	case baseline.AccessUnknown, baseline.AccessVTY, baseline.AccessUnavailable:
		g.unknownLine = line
	}
	return g
}

// Apply records what is known about the service and returns a synthetic ACL
// only when the observed source list actually restricts access.
func (g SourceList) Apply(s *baseline.Service, name string) (baseline.ACL, bool) {
	switch {
	case g.anyLine > 0:
		s.Access, s.AccessLine = baseline.AccessUnrestricted, g.anyLine
	case g.unknownLine > 0:
		s.Access, s.AccessLine = baseline.AccessUnknown, g.unknownLine
	case g.restrictedLine > 0:
		s.ACL, s.Access, s.AccessLine = name, baseline.AccessRestricted, g.restrictedLine
		return baseline.ACL{Name: name, Line: g.restrictedLine, Rules: g.rules}, true
	}
	return baseline.ACL{}, false
}

// AddressAccess classifies a grant to one address or CIDR.
func AddressAccess(source string) baseline.AccessMode {
	if _, err := netip.ParseAddr(source); err == nil {
		return baseline.AccessRestricted
	}
	p, err := netip.ParsePrefix(source)
	switch {
	case err != nil:
		return baseline.AccessUnknown
	case p.Bits() == 0:
		return baseline.AccessUnrestricted
	default:
		return baseline.AccessRestricted
	}
}
