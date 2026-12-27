package mgmt

import (
	"iter"
	"regexp"
	"slices"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

var ciscoSensitive = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:password|secret|passphrase)\s+(?:\d\s+)?(["'].*)`),
	// Authentication and privacy credentials may coexist on one line.
	regexp.MustCompile(`(?i)\bsnmp-server\s+user\s+\S+\s+(.+)`),
	regexp.MustCompile(`(?i)\bserver-private\s+\S+.*?\s+key\s+(.+)`),
	regexp.MustCompile(`(?i)\bntp\s+authentication-key\s+\S+\s+(.+)`),
	regexp.MustCompile(`(?i)\b(?:tacacs-server|radius-server)\b.*?\bkey\s+(.+)`),
	regexp.MustCompile(`(?i)\bsnmp-server\s+community\s+(["'].*)`),
	regexp.MustCompile(`(?i)\bsnmp-server\s+host\s+\S+\s+(.+)`),
}

// CiscoDialect masks quoted communities before the base dialect's token
// masks. Notification commands can omit the version, so only the receiver
// address is safe to display across IOS and NX-OS variants.
func CiscoDialect() config.Dialect {
	d := profiles.Cisco()
	d.Sensitive = slices.Concat(ciscoSensitive, d.Sensitive)
	return d
}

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
