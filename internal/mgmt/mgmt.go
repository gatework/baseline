package mgmt

import (
	"iter"
	"regexp"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/baseline"
)

// Facets are the facets an appliance extractor supports: the management
// plane without login lines, 802.1X and switch interfaces.
func Facets() []evidence.Dimension {
	return []evidence.Dimension{
		baseline.FacetAAA, baseline.FacetLogging, baseline.FacetNTP, baseline.FacetClock, baseline.FacetSNMP,
		baseline.FacetService, baseline.FacetTelnet, baseline.FacetSSHAccess, baseline.FacetManagementPaths, baseline.FacetAccount, baseline.FacetACL,
	}
}

// Listeners yields the administrative protocol listeners in a stable order
// for appliance extractors that build source grants per protocol.
func Listeners(s *baseline.Services) iter.Seq2[string, *baseline.Service] {
	return func(yield func(string, *baseline.Service) bool) {
		for _, l := range []struct {
			proto   string
			service *baseline.Service
		}{{"ssh", &s.SSH}, {"telnet", &s.Telnet}, {"http", &s.HTTP}, {"https", &s.HTTPS}, {"netconf", &s.NETCONF}} {
			if !yield(l.proto, l.service) {
				return
			}
		}
	}
}

// Sensitive returns patterns whose first group is a secret, for the given
// keywords followed by a value ("secret X", "rcomm X").
func Sensitive(keywords ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(keywords))
	for _, k := range keywords {
		out = append(out, regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(k)+`\s+(?:\d\s+)?("[^"]*"|\S+)`))
	}
	return out
}
