package baseline

import (
	"fmt"
	"net/netip"
	"regexp"
)

// Endpoint describes a monitoring association. Empty VRF and source select
// the default instance and the absence of an explicit or inherited source.
type Endpoint struct {
	Host, VRF, Source string
	Port              int
}

var endpointName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$`)

// EndpointOf resolves protocol defaults and an inherited source.
func EndpointOf(s Server, ntp bool, source string) Endpoint {
	e := Endpoint{Host: s.Host, VRF: s.VRF, Port: s.Port, Source: s.Source}
	if e.Source == "" {
		e.Source = source
	}
	if e.Port == 0 {
		if ntp {
			e.Port = 123
		} else {
			e.Port = 514
		}
	}
	return e
}

// String yields the stable identity used in findings and probe requests.
func (e Endpoint) String() string {
	s := fmt.Sprintf("%s port=%d", e.Host, e.Port)
	if e.VRF != "" {
		s += " vrf=" + e.VRF
	}
	if e.Source != "" {
		s += " source=" + e.Source
	}
	return s
}

// ValidEndpointAttribute reports if a VRF, source or port token can be
// represented without ambiguity in a monitoring endpoint policy.
func ValidEndpointAttribute(v string) bool { return endpointName.MatchString(v) }

// PolicyCompatible reports whether an observation can be represented as
// a configured endpoint. Legacy host-only policies may also name DNS hosts.
func (e Endpoint) PolicyCompatible(ntp bool) bool {
	host, err := netip.ParseAddr(e.Host)
	if err != nil || !host.Is4() || e.Port < 1 || e.Port > 65535 {
		return false
	}
	if ntp && e.Port != 123 {
		return false
	}
	return (e.VRF == "" || ValidEndpointAttribute(e.VRF)) &&
		(e.Source == "" || ValidEndpointAttribute(e.Source))
}
