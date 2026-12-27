package panos

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/netops/v2/parse"
)

type receiverID struct{ profile, name string }

type syslogReceiver struct {
	server    baseline.Server
	firstLine int
	transport string
}

// PAN-OS emits independent attribute assignments for each named receiver.
func (x *extraction) syslog(n *parse.Node, w token.Words) {
	id := receiverID{profile: w.At(3), name: w.At(5)}
	if id.profile == "" || id.name == "" || len(w) < 7 {
		x.tally.Unrecognized(baseline.FacetLogging, n.Line().Number, "syslog server")
		return
	}
	if x.receivers == nil {
		x.receivers = make(map[receiverID]*syslogReceiver)
	}
	r := x.receivers[id]
	if r == nil {
		r = &syslogReceiver{firstLine: n.Line().Number}
		r.server.Rank = baseline.RankOrdered
		x.receivers[id] = r
		x.receiverOrder = append(x.receiverOrder, id)
	}
	if !r.set(w, n.Line().Number) {
		x.tally.Unrecognized(baseline.FacetLogging, n.Line().Number, "syslog server")
	}
}

func (r *syslogReceiver) set(w token.Words, line int) bool {
	value := w.At(7)
	switch w.At(6) {
	case "server":
		if len(w) != 8 || value == "" || r.server.Host != "" && r.server.Host != value {
			return false
		}
		if r.server.Host == "" {
			r.server.Host, r.server.Line = value, line
		}
	case "port":
		port, err := strconv.ParseUint(value, 10, 16)
		if len(w) != 8 || err != nil || port == 0 || r.server.Port != 0 && r.server.Port != int(port) {
			return false
		}
		if r.server.Port == 0 {
			r.server.Port, r.server.PortLine = int(port), line
		}
	case "transport":
		value = strings.ToLower(value)
		if len(w) != 8 || (value != "udp" && value != "tcp" && value != "ssl") {
			return false
		}
		if r.transport != "" && r.transport != value {
			return false
		}
		r.transport = value
	case "format", "facility": // independent of endpoint identity
	default:
		return false
	}
	return true
}

func (x *extraction) finishSyslog() {
	for _, id := range x.receiverOrder {
		r := x.receivers[id]
		if r.server.Host == "" || r.transport == "ssl" && r.server.Port == 0 {
			x.tally.Unrecognized(baseline.FacetLogging, r.firstLine, "syslog server")
		}
		if r.server.Host != "" {
			x.p.Logging.Hosts = append(x.p.Logging.Hosts, r.server)
		}
	}
	// Preserve address declaration order for existing address-only policies.
	slices.SortStableFunc(x.p.Logging.Hosts, func(a, b baseline.Server) int { return cmp.Compare(a.Line, b.Line) })
}
