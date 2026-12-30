package baseline

import (
	"fmt"
	"slices"
	"strings"
)

// Rank is the role of a server within an ordered set. Vendors that name
// roles explicitly (H3C hwtacacs primary/secondary, PAN-OS
// primary-ntp-server) yield RankPrimary and RankSecondary; vendors that
// rely on configuration order yield RankOrdered and the position in the
// slice is the order.
type Rank int

// Ranks.
const (
	RankUnset Rank = iota
	RankPrimary
	RankSecondary
	RankOrdered
)

var rankNames = [...]string{"", "primary", "secondary", "ordered"}

// String returns the lowercase name.
func (r Rank) String() string {
	if r < 0 || int(r) >= len(rankNames) {
		return fmt.Sprintf("Rank(%d)", int(r))
	}
	return rankNames[r]
}

// Valid reports whether r is a set rank.
func (r Rank) Valid() bool { return r >= RankPrimary && r <= RankOrdered }

// MarshalText encodes the rank by name.
func (r Rank) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// Server is one remote server the device uses: AAA, syslog, NTP or SNMP
// trap receiver. Shared keys are never recorded, only whether one is set.
type Server struct {
	Host     string `json:"host"`                // address or name as configured
	PortLine int    `json:"port_line,omitempty"` // separate declaration of the explicit port
	Port     int    `json:"port,omitempty"`      // 0 is the protocol default
	VRF      string `json:"vrf,omitempty"`       // VPN instance or VRF
	Source   string `json:"source,omitempty"`    // source interface or address
	// SourceLine identifies the statement granting Source, including an inherited source.
	SourceLine int  `json:"source_line,omitempty"`
	Rank       Rank `json:"rank"`
	// Function limits an AAA server to "authentication", "authorization"
	// or "accounting"; empty means every function.
	Function string `json:"function,omitempty"`
	Keyed    bool   `json:"keyed,omitempty"`
	// NTPPeer distinguishes a symmetric peer from a client/server association.
	NTPPeer bool `json:"ntp_peer,omitempty"`
	// NTPAuth is set on devices that configure authentication per NTP slot.
	// Other devices use the global Time.Auth setting.
	NTPAuth     State `json:"ntp_auth,omitempty"`
	NTPAuthLine int   `json:"ntp_auth_line,omitempty"`
	Line        int   `json:"line,omitempty"` // configuration line, for evidence
}

// Serves reports whether an AAA endpoint handles function. An unqualified
// endpoint is shared across all functions in its group.
func (s Server) Serves(function string) bool {
	return s.Function == "" || s.Function == function
}

// Ordered returns the servers in effective order: explicit primaries
// first, then secondaries, then the rest in configured order. The sort is
// stable, so servers of one rank keep their configured order.
func Ordered(servers []Server) []Server {
	out := slices.Clone(servers)
	weight := func(r Rank) int {
		switch r {
		case RankPrimary:
			return 0
		case RankSecondary:
			return 1
		case RankOrdered, RankUnset:
			return 2
		}
		return 3
	}
	slices.SortStableFunc(out, func(a, b Server) int { return weight(a.Rank) - weight(b.Rank) })
	return out
}

// Hosts returns the hosts of servers in effective order, without
// duplicates. Hostname case and surrounding whitespace do not distinguish
// servers; Server.Host retains the original spelling.
func Hosts(servers []Server) []string {
	return distinctHosts(Ordered(servers))
}

// distinctHosts preserves the caller's effective order, including method-group boundaries.
func distinctHosts(servers []Server) []string {
	out := make([]string, 0, len(servers))
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		host := strings.ToLower(strings.TrimSpace(s.Host))
		if host != "" && !seen[host] {
			out = append(out, host)
			seen[host] = true
		}
	}
	return out
}

// ServerGroup is a named set of AAA servers of one protocol: an H3C
// hwtacacs or radius scheme, a Cisco aaa group server.
type ServerGroup struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"` // "tacacs" or "radius"
	Servers  []Server `json:"servers"`
	Line     int      `json:"line,omitempty"`
}

// For returns the servers that serve function, in effective order.
func (g ServerGroup) For(function string) []Server {
	var out []Server
	for _, s := range g.Servers {
		if s.Serves(function) {
			out = append(out, s)
		}
	}
	return Ordered(out)
}
