package survey

import (
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/tz"
)

// Key identifies the rule parameter measured by a distribution.
type Key struct {
	Check string
	Param string
	// Local settings differ by site and vendor and are only surveyed.
	Local bool
	facet evidence.Dimension
	// read returns one policy value per effective access path. Empty values
	// retain paths where the device has no such setting.
	read func(*baseline.Posture) []string
}

// Keys returns the surveyed settings in report order.
func Keys() []Key {
	return []Key{
		{Check: "ntp.servers", Param: "servers", facet: baseline.FacetNTP, read: func(p *baseline.Posture) []string {
			return serverList(p.Time.NTP)
		}},
		{Check: "logging.hosts", Param: "servers", facet: baseline.FacetLogging, read: func(p *baseline.Posture) []string {
			return serverList(p.Logging.Hosts)
		}},
		{Check: "aaa.servers", Param: "servers", facet: baseline.FacetAAA, read: aaaServers},
		{Check: "snmp.trap_hosts", Param: "servers", facet: baseline.FacetSNMPTrapHosts, read: func(p *baseline.Posture) []string {
			return serverList(p.SNMP.TrapHosts)
		}},
		{Check: "clock.timezone", Param: "offset", facet: baseline.FacetClock, read: func(p *baseline.Posture) []string {
			if !p.Time.Timezone.Set {
				return nil
			}
			return []string{tz.Format(p.Time.Timezone.Offset)}
		}},
		{Check: "nac.domain", Param: "domain", facet: baseline.FacetNAC, read: nacDomains},
		{Check: "logging.source", Param: "interface", Local: true, facet: baseline.FacetLoggingSource, read: func(p *baseline.Posture) []string {
			return []string{p.Logging.Source}
		}},
		{Check: "ntp.source", Param: "interface", Local: true, facet: baseline.FacetNTPSource, read: ntpSources},
	}
}

func (k Key) status(s Sample) evidence.Status {
	status := s.Coverage.Status(k.facet)
	var required evidence.Dimension
	switch k.facet {
	case baseline.FacetAAA:
		required = baseline.FacetManagementPaths
	case baseline.FacetSNMPTrapHosts:
		required = baseline.FacetSNMP
	case baseline.FacetNTPSource:
		required = baseline.FacetNTP
	}
	if required != "" {
		other := s.Coverage.Status(required)
		if other == evidence.StatusUnsupported || status == evidence.StatusUnsupported {
			return evidence.StatusUnsupported
		}
		status = evidence.Worse(status, other)
	}
	if s.Posture == nil && status.Complete() {
		return evidence.StatusFailed
	}
	return status
}

// applies is evaluated only with complete evidence. A disabled agent can
// retain an unused list of receivers, which must not influence policy.
func (k Key) applies(p *baseline.Posture) bool {
	return k.facet != baseline.FacetSNMPTrapHosts || p.SNMP.State.Enabled()
}

func aaaServers(p *baseline.Posture) []string {
	var values []string
	for _, path := range p.ManagementPaths() {
		hosts, _ := p.AAA.ServerHosts(path.Set.Login, "authentication")
		values = append(values, join(hosts))
	}
	return values
}

func nacDomains(p *baseline.Posture) []string {
	var values []string
	for _, binding := range p.NAC.DomainBindings() {
		values = append(values, strings.ToLower(binding.Domain))
	}
	return values
}

func ntpSources(p *baseline.Posture) []string {
	var values []string
	for _, server := range p.Time.Sources() {
		values = append(values, server.Source)
	}
	return values
}

func serverList(servers []baseline.Server) []string { return []string{join(baseline.Hosts(servers))} }

const sep = " > "

func join(v []string) string { return strings.Join(v, sep) }

// Split returns the servers of an ordered value.
func Split(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, sep)
}

// values returns the distinct effective values; a mixed empty and configured
// path is retained, while an entirely unconfigured setting has no values.
func (k Key) values(p *baseline.Posture) []string {
	v := k.read(p)
	slices.Sort(v)
	v = slices.Compact(v)
	if len(v) == 0 || len(v) == 1 && v[0] == "" {
		return []string{}
	}
	return v
}

// Observed returns effective values for the same settings used for consensus.
// A key is present only for applicable settings with complete evidence.
// An empty list denotes absence.
// Different values on the same device are preserved for offline explanations.
func Observed(p *baseline.Posture, c evidence.Coverage) map[assess.RuleID][]string {
	s := Sample{Posture: p, Coverage: c}
	values := make(map[assess.RuleID][]string)
	for _, k := range Keys() {
		if !k.status(s).Complete() || !k.applies(p) {
			continue
		}
		values[assess.RuleID(k.Check)] = k.values(p)
	}
	return values
}
