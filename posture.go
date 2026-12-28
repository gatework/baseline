package baseline

import (
	"slices"
	"time"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"
)

// Posture is the management-plane model of one device's configuration.
// An extractor builds it once and checks only read it; it is not safe to
// mutate concurrently with checks.
type Posture struct {
	Device   device.Device `json:"device"`
	Hostname string        `json:"hostname,omitempty"`
	Version  string        `json:"version,omitempty"`

	AAA        AAA            `json:"aaa"`
	Logging    Logging        `json:"logging"`
	Time       Time           `json:"time"`
	SNMP       SNMP           `json:"snmp"`
	Lines      []Line         `json:"lines,omitempty"`
	Services   Services       `json:"services"`
	Accounts   []Account      `json:"accounts,omitempty"`
	NAC        NAC            `json:"nac"`
	Interfaces []Interface    `json:"interfaces,omitempty"`
	ACLs       map[string]ACL `json:"acls,omitempty"`

	// Config is the parsed configuration the posture was extracted from,
	// for vendor text rules and evidence. It is shared read-only.
	Config *config.Document `json:"-"`
	// PortAccess is the resolved assessment shared by the rule and its report.
	PortAccess *PortAssessment `json:"-"`
}

// LinesOf returns the lines of kind k in configured order.
func (p *Posture) LinesOf(k LineKind) []Line {
	var out []Line
	for _, l := range p.Lines {
		if l.Kind == k {
			out = append(out, l)
		}
	}
	return out
}

// HasACL reports whether name is a defined access list.
func (p *Posture) HasACL(name string) bool {
	_, ok := p.ACLs[name]
	return ok
}

// Logging is the remote syslog configuration.
type Logging struct {
	State      State    `json:"state"`
	Hosts      []Server `json:"hosts,omitempty"`
	Source     string   `json:"source,omitempty"`
	SourceLine int      `json:"source_line,omitempty"`
}

// Time is the clock configuration.
type Time struct {
	NTPState     State    `json:"ntp_state"`
	NTPStateLine int      `json:"ntp_state_line,omitempty"` // zero when inferred from associations or a platform default
	NTP          []Server `json:"ntp,omitempty"`
	Source       string   `json:"source,omitempty"`
	SourceLine   int      `json:"source_line,omitempty"`
	Auth         bool     `json:"auth,omitempty"`
	Timezone     Timezone `json:"timezone"`
}

// Sources returns each NTP peer with its effective source. A peer override
// takes precedence over the global interface. With no peers, the sole
// entry represents the global setting. Line identifies the peer statement,
// or the global source statement when there is no peer.
func (t Time) Sources() []Server {
	if len(t.NTP) == 0 {
		return []Server{{Source: t.Source, Line: t.SourceLine, SourceLine: t.SourceLine}}
	}
	out := Ordered(t.NTP)
	for i := range out {
		if out[i].Source == "" {
			out[i].Source, out[i].SourceLine = t.Source, t.SourceLine
		} else {
			out[i].SourceLine = out[i].Line
		}
	}
	return out
}

// Timezone is the configured time zone. Vendors spell zone names freely
// ("BeiJing", "BJ+8"), so checks compare Offset.
type Timezone struct {
	Name   string        `json:"name,omitempty"`
	Offset time.Duration `json:"offset"`
	Set    bool          `json:"set"`
	Line   int           `json:"line,omitempty"`
}

// SNMP is the agent configuration.
type SNMP struct {
	// VersionLines identify declarations establishing support for each observed version.
	VersionLines map[string][]int `json:"version_lines,omitempty"`
	State        State            `json:"state"`
	Versions     []string         `json:"versions,omitempty"` // "v1", "v2c", "v3"
	Communities  []Community      `json:"communities,omitempty"`
	Users        []SNMPUser       `json:"users,omitempty"`
	TrapHosts    []Server         `json:"trap_hosts,omitempty"`
	Location     string           `json:"location,omitempty"`
	Contact      string           `json:"contact,omitempty"`
}

// Community is an SNMPv1/v2c community. Its name is a credential.
type Community struct {
	ACLLine int           `json:"acl_line,omitempty"`
	Name    secret.Secret `json:"name"`
	Write   bool          `json:"write,omitempty"`
	ACL     string        `json:"acl,omitempty"`
	Line    int           `json:"line,omitempty"`
}

// SNMPUser is an SNMPv3 user.
type SNMPUser struct {
	Name    string `json:"name"`
	Auth    bool   `json:"auth"`
	Privacy bool   `json:"privacy"`
	Line    int    `json:"line,omitempty"`
}

// RecordVersion adds a supported SNMP version and the line establishing it.
// A zero line denotes a platform default. Unknown protocol names are rejected.
func (s *SNMP) RecordVersion(version string, line int) bool {
	switch version {
	case "v1", "v2c", "v3":
	default:
		return false
	}
	if !slices.Contains(s.Versions, version) {
		s.Versions = append(s.Versions, version)
		slices.Sort(s.Versions)
	}
	if line <= 0 {
		return true
	}
	if s.VersionLines == nil {
		s.VersionLines = make(map[string][]int)
	}
	if !slices.Contains(s.VersionLines[version], line) {
		s.VersionLines[version] = append(s.VersionLines[version], line)
	}
	return true
}

// SNMPVersion records one active agent protocol and its basis in the backup.
type SNMPVersion struct {
	Version       string `json:"version"`
	Lines         []int  `json:"lines,omitempty"`
	VendorDefault bool   `json:"vendor_default,omitempty"`
}

// ActiveVersions returns evidence for an enabled agent, independently of policy.
func (s *SNMP) ActiveVersions() []SNMPVersion {
	if !s.State.Enabled() {
		return nil
	}
	facts := make([]SNMPVersion, 0, len(s.Versions))
	for _, v := range s.Versions {
		lines := s.VersionLines[v]
		facts = append(facts, SNMPVersion{Version: v, Lines: slices.Clone(lines), VendorDefault: len(lines) == 0})
	}
	return facts
}
