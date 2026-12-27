package comware

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
)

// Name is the vendor key of this extractor.
const Name = "comware"

var comwareSensitive = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bkey\s+(?:authentication|authorization|accounting|simple|cipher)\s+(.+)`),
	regexp.MustCompile(`(?i)\bpassword\s+(?:hash|simple|cipher)\s+(.+)`),
	regexp.MustCompile(`(?i)\bsnmp-agent\s+usm-user\b.*?\b(?:authentication-mode|privacy-mode)\s+(.+)`),
	regexp.MustCompile(`(?i)\bntp-service\s+authentication-keyid\s+\S+\s+(.+)`),
	regexp.MustCompile(`(?i)\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?(["'].*)`),
	regexp.MustCompile(`(?i)\bsnmp-agent\s+target-host\b.*?\bparams\s+securityname\s+(?:(?:cipher|simple)\s+)?(["'].*|\S+)`),
}

// Extractor decodes Comware configurations. It is stateless and safe for
// concurrent use.
type Extractor struct{}

// New returns a Comware extractor.
func New() *Extractor { return &Extractor{} }

// Vendor returns "comware".
func (*Extractor) Vendor() string { return Name }

// Facets returns the management dimensions this extractor supports.
func (*Extractor) Facets() []evidence.Dimension {
	return baseline.Facets()
}

// Dialect returns the Comware configuration dialect.
func (*Extractor) Dialect() config.Dialect {
	d := profiles.Comware()
	d.Sensitive = slices.Concat(comwareSensitive, d.Sensitive)
	return d
}

// Extract builds the posture of d from doc.
func (e *Extractor) Extract(ctx context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	x := &extraction{
		p:             &baseline.Posture{Device: d, Config: doc, ACLs: map[string]baseline.ACL{}},
		tally:         baseline.NewTally(d.ID, Name, e.Facets()...),
		lineClass:     map[baseline.LineKind]*parse.Node{},
		globalDomains: map[string]baseline.NACDomain{},
		irfPorts:      map[string]int{},
	}
	// The port-security switch applies to every interface regardless of section order.
	for n := range doc.Root().Children() {
		switch n.Text() {
		case "port-security enable":
			x.securityLine = n.Line().Number
		case "undo port-security enable":
			x.securityLine = 0
		}
	}
	x.p.AAA.Default = "system"
	x.p.SNMP.Versions = []string{"v3"}
	x.p.Logging.State = baseline.StateEnabled
	x.p.Time.NTPState = baseline.StateDisabled
	x.p.SNMP.State = baseline.StateDisabled
	for _, s := range []*baseline.Service{&x.p.Services.Telnet, &x.p.Services.SSH, &x.p.Services.SSHv1,
		&x.p.Services.HTTP, &x.p.Services.HTTPS, &x.p.Services.NETCONF} {
		s.State = baseline.StateDisabled
	}
	for i := range doc.Root().ChildCount() {
		n := doc.Root().ChildAt(i)
		if i%256 == 0 && ctx.Err() != nil {
			return baseline.Extraction{}, ctx.Err()
		}
		x.statement(n)
	}
	x.finishWired()
	x.finish()
	x.boundACLs()
	if err := x.wirelessDomains(ctx); err != nil {
		return baseline.Extraction{}, err
	}
	if err := ctx.Err(); err != nil {
		return baseline.Extraction{}, err
	}
	return x.tally.Result(x.p), nil
}

// extraction is the state of one Extract call.
type extraction struct {
	irfPorts                                    map[string]int
	securityLine                                int
	securityDot1x, securityMAC, securityUnknown bool
	p                                           *baseline.Posture
	tally                                       *baseline.Tally
	lineClass                                   map[baseline.LineKind]*parse.Node
	lines                                       []*parse.Node
	globalDomains                               map[string]baseline.NACDomain
	portDomains                                 []baseline.NACDomain
	defaultDomainLine                           int
}

// statement dispatches one top-level statement or block.
func (x *extraction) statement(n *parse.Node) {
	w := token.Split(n.Text())
	undo := w.At(0) == "undo"
	if undo {
		w = w.From(1)
	}
	switch w.At(0) {
	case "sysname":
		x.p.Hostname = w.At(1)
	case "version":
		x.p.Version = strings.TrimSpace(strings.TrimPrefix(n.Text(), "version"))
	case "hwtacacs", "radius":
		x.aaaScheme(n, w)
	case "domain":
		x.domain(n, w, undo)
	case "local-user":
		x.account(n, w)
	case "line", "user-interface":
		x.line(n, w)
	case "ssh", "telnet", "stelnet", "sftp", "scp", "netconf":
		x.service(n, w, undo)
	case "ip":
		if w.At(1) == "http" || w.At(1) == "https" {
			x.service(n, w, undo)
		}
	case "info-center":
		x.logging(n, w, undo)
	case "ntp-service":
		x.ntp(n, w, undo)
	case "clock":
		x.clock(n, w)
	case "snmp-agent":
		x.snmp(n, w, undo)
	case "dot1x", "mac-authentication":
		x.nac(n, w, undo)
	case "irf-port":
		x.irfPort(n)
	case "interface":
		x.iface(n, w)
	case "acl":
		x.acl(n, w)
	}
}

// finish resolves what depends on the whole configuration: line classes
// and the default domain.
func (x *extraction) finish() {
	for _, n := range x.lines {
		x.p.Lines = append(x.p.Lines, x.decodeLine(n))
	}
	if _, ok := x.p.AAA.Set(x.p.AAA.Default); !ok && x.p.AAA.Default == "system" {
		local := baseline.MethodList{{Kind: baseline.MethodLocal}}
		x.p.AAA.Sets = append(x.p.AAA.Sets, baseline.MethodSet{
			Name: "system", Login: local, Authorization: local, Accounting: local,
		})
	}
	n := &x.p.NAC
	for _, method := range []string{"dot1x", "mac"} {
		if (method == "dot1x" && !n.Dot1x) || (method == "mac" && !n.MACAuth) {
			continue
		}
		global, haveGlobal := x.globalDomains[method]
		hasPort, inherits := false, false
		for _, port := range x.portDomains {
			if port.Method != method {
				continue
			}
			hasPort = true
			if haveGlobal && port.Domain == "" {
				inherits = true
			} else {
				n.Bindings = append(n.Bindings, port)
			}
		}
		if haveGlobal && (!hasPort || inherits) {
			n.Bindings = append(n.Bindings, global)
		}
	}
}

// unknown records n as an undecoded statement of facet.
func (x *extraction) unknown(n *parse.Node, facet evidence.Dimension) {
	x.tally.Unrecognized(facet, n.Line().Number, token.Keyword(n, x.p.Config.Dialect()))
}
