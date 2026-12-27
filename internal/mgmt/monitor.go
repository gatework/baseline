package mgmt

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

var receiverLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?$`)

// Accept IP literals and host names without resolving them. In particular,
// a malformed dotted address must not fall back to being a host name.
func receiverAddress(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || strings.Trim(host, ".0123456789") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !receiverLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// TrapHost decodes the receiver and optional UDP attributes, never the
// credentials on the same line. A trailing keyword is not a receiver.
func TrapHost(host string, options token.Words, vrfKey string, line int) (baseline.Server, bool) {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "", "trap", "traps", "informs", "version", "community", "params", "udp-port", "vrf", "use-vrf", "vpn-instance", "vrouter":
		return baseline.Server{}, false
	}
	if !receiverAddress(host) {
		return baseline.Server{}, false
	}
	h := baseline.Server{Host: host, Rank: baseline.RankOrdered, Line: line}
	if options.Has("udp-port") {
		h.Port = options.Int("udp-port")
		if h.Port < 1 || h.Port > 65535 {
			return baseline.Server{}, false
		}
	}
	if vrfKey != "" && options.Has(vrfKey) {
		h.VRF, _ = options.After(vrfKey)
		if strings.TrimSpace(h.VRF) == "" {
			return baseline.Server{}, false
		}
	}
	return h, true
}

// LoggingSource preserves the source statement for later explanations.
func LoggingSource(l *baseline.Logging, tally *baseline.Tally, name string, line int) {
	if strings.TrimSpace(name) == "" {
		tally.Unrecognized(baseline.FacetLoggingSource, line, "source")
		return
	}
	l.Source, l.SourceLine = name, line
}
