package check

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

// Endpoint identity includes the absence of a source. Host-only policies
// can still run when the extractor cannot determine the source.
type endpointRule struct {
	objectRule

	source evidence.Dimension
}

func (r endpointRule) AdditionalEvidence(policy assess.RulePolicy) []evidence.Dimension {
	if listLen(policy.Params["endpoints"]) == 0 {
		return nil
	}
	return []evidence.Dimension{r.source}
}

// Endpoint describes a monitoring association. Empty VRF and source select
// the default instance and the absence of an explicit or inherited source.
type Endpoint struct {
	Host, VRF, Source string
	Port              int
}

var endpointName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$`)

// ParseEndpoints validates and normalizes endpoint expectations in policy order.
func ParseEndpoints(items []string, ntp bool) ([]Endpoint, error) {
	var out []Endpoint
	for _, item := range items {
		fields := strings.Fields(item)
		if len(fields) == 0 {
			return nil, fmt.Errorf(errEndpointAddress, ErrParam)
		}
		a, err := netip.ParseAddr(fields[0])
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf(errEndpointIPv4, ErrParam)
		}
		e := Endpoint{Host: a.String(), Port: 514}
		if ntp {
			e.Port = 123
		}
		seen := map[string]bool{}
		for _, f := range fields[1:] {
			k, v, ok := strings.Cut(f, "=")
			if !ok || seen[k] || !endpointName.MatchString(v) {
				return nil, fmt.Errorf(errEndpointAttribute, ErrParam)
			}
			seen[k] = true
			switch k {
			case "vrf":
				e.VRF = v
			case "source":
				e.Source = v
			case "port":
				p, err := strconv.Atoi(v)
				if err != nil || p < 1 || p > 65535 || ntp && p != 123 {
					return nil, fmt.Errorf(errEndpointPort, ErrParam)
				}
				e.Port = p
			default:
				return nil, fmt.Errorf(errEndpointUnknown, ErrParam)
			}
		}
		if slices.Contains(out, e) {
			return nil, fmt.Errorf(errEndpointDuplicate, ErrParam)
		}
		out = append(out, e)
	}
	return out, nil
}

// EndpointOf resolves protocol defaults and an inherited source.
func EndpointOf(s baseline.Server, ntp bool, source string) Endpoint {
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

func listLen(v any) int {
	switch a := v.(type) {
	case []string:
		return len(a)
	case []any:
		return len(a)
	}
	return 0
}

// EndpointItems accepts both YAML overrides and normalized assessment lists.
func EndpointItems(v any, ntp bool) ([]Endpoint, error) {
	switch a := v.(type) {
	case nil:
		return nil, nil
	case []string:
		return ParseEndpoints(a, ntp)
	case []any:
		var items []string
		for _, item := range a {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf(errEndpointList, ErrParam)
			}
			items = append(items, s)
		}
		return ParseEndpoints(items, ntp)
	default:
		return nil, fmt.Errorf(errEndpointList, ErrParam)
	}
}
