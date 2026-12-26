package ios

import (
	"context"
	"regexp"
	"time"

	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
)

// echo is the command echo that starts a captured configuration.
var echo = regexp.MustCompile(`^show running-config`)

// Name is the vendor key of this extractor.
const Name = "ios"

var (
	// blockKey masks "key 7 X" inside tacacs/radius server blocks, which
	// the netops Cisco dialect does not cover.
	blockKey = regexp.MustCompile(`(?i)^\s*(?:key|pac key)\s+(.+)`)
)

const defaultIdle = 10 * time.Minute

// Extractor decodes IOS configurations. It is stateless and safe for
// concurrent use.
type Extractor struct{}

// New returns an IOS extractor.
func New() *Extractor { return &Extractor{} }

// Vendor returns "ios".
func (*Extractor) Vendor() string { return Name }

// Facets returns the management dimensions this extractor supports.
func (*Extractor) Facets() []evidence.Dimension { return baseline.CoreFacets() }

// Dialect returns the Cisco dialect with block keys masked.
func (*Extractor) Dialect() config.Dialect {
	d := mgmt.CiscoDialect()
	d.Name = Name
	d.Sensitive = append(d.Sensitive, blockKey)
	d.Volatile = append(d.Volatile, echo)
	return d
}

// Extract builds the posture of d from doc.
func (e *Extractor) Extract(ctx context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	x := &extraction{
		p:     &baseline.Posture{Device: d, Config: doc, ACLs: map[string]baseline.ACL{}},
		tally: baseline.NewTally(d.ID, Name, e.Facets()...),
		hosts: map[serverRef]baseline.Server{}, keyed: map[string]bool{}, users: map[string]int{},
	}
	p := x.p
	p.AAA.Default = "default"
	p.Logging.State = baseline.StateEnabled
	p.SNMP.State = baseline.StateDisabled
	p.Services.SSH.State = baseline.StateEnabled
	p.Services.SSHv1.State = baseline.StateEnabled
	for _, s := range []*baseline.Service{&p.Services.Telnet, &p.Services.HTTP, &p.Services.HTTPS, &p.Services.NETCONF} {
		s.State = baseline.StateDisabled
	}
	x.wiredRole(doc)
	for i, n := range doc.Root().Children {
		if i%256 == 0 && ctx.Err() != nil {
			return baseline.Extraction{}, ctx.Err()
		}
		x.statement(n)
	}
	x.finish()
	if err := ctx.Err(); err != nil {
		return baseline.Extraction{}, err
	}
	return x.tally.Result(p), nil
}

type extraction struct {
	p         *baseline.Posture
	tally     *baseline.Tally
	hosts     map[serverRef]baseline.Server // server definitions by name or address
	order     []serverRef
	keyed     map[string]bool // global key per protocol
	users     map[string]int
	members   []member
	lines     []*parse.Node
	newModel  bool
	switching bool
	centec    bool
	sshV2     bool
}

type member struct {
	group, protocol, host string
	private               *baseline.Server
	line                  int
}

func (x *extraction) statement(n *parse.Node) {
	w := token.Split(n.Text)
	no := w.At(0) == "no"
	if no {
		w = w.From(1)
	}
	switch w.At(0) {
	case "hostname":
		x.p.Hostname = w.At(1)
	case "version":
		x.p.Version = w.At(1)
	case "aaa":
		x.aaa(n, w, no)
	case "tacacs", "radius":
		if !no {
			x.serverBlock(n, w)
		}
	case "tacacs-server", "radius-server":
		x.legacyServer(n, w, no)
	case "username":
		if !no {
			x.account(n, w)
		}
	case "line":
		x.lines = append(x.lines, n)
	case "logging":
		x.logging(n, w, no)
	case "ntp":
		x.ntp(n, w, no)
	case "clock":
		x.clock(n, w)
	case "snmp-server":
		x.snmp(n, w, no)
	case "ip":
		x.ip(n, w, no)
	case "access-list":
		if no {
			return
		}
		key := w.At(1)
		acl := x.p.ACLs[key]
		acl.Name, acl.Rules = key, acl.Rules+1
		if acl.Line == 0 {
			acl.Line = n.Line.Number
		}
		x.p.ACLs[key] = acl
	case "interface":
		x.iface(n, w)
	case "dot1x":
		if w.Prefix("dot1x", "system-auth-control") {
			x.p.NAC.Dot1x, x.p.NAC.Dot1xLine, x.p.NAC.Line = !no, n.Line.Number, n.Line.Number
		}
	}
}

func (x *extraction) finish() {
	x.resolveGroups()
	if !x.newModel {
		// Without aaa new-model, lines authenticate on their own and
		// there are no method lists.
		x.p.AAA.Sets = nil
	}
	if _, ok := x.p.AAA.Set("default"); !ok {
		x.p.AAA.Sets = append(x.p.AAA.Sets, baseline.MethodSet{Name: "default", Login: baseline.MethodList{{Kind: baseline.MethodLocal}}})
	}
	for i := range x.p.AAA.Sets {
		for _, l := range []baseline.MethodList{x.p.AAA.Sets[i].Login, x.p.AAA.Sets[i].Authorization,
			x.p.AAA.Sets[i].Commands, x.p.AAA.Sets[i].Accounting, x.p.AAA.Sets[i].CommandAccounting} {
			for j := range l {
				if l[j].Kind != baseline.MethodGroup {
					continue
				}
				if g, ok := x.p.AAA.GroupFor(l[j].Protocol, l[j].Group); ok {
					l[j].Protocol = g.Protocol
				} else {
					x.tally.Unrecognized(baseline.FacetAAA, x.p.AAA.Sets[i].Line, "aaa")
				}
			}
		}
	}
	x.finishLines()
	if x.sshV2 {
		x.p.Services.SSHv1.State = baseline.StateDisabled
	}
	if len(x.p.Time.NTP) > 0 {
		x.p.Time.NTPState = baseline.StateEnabled
	} else {
		x.p.Time.NTPState = baseline.StateDisabled
	}
}
