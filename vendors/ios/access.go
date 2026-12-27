package ios

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/mgmt"
	"github.com/gatework/baseline/internal/token"
)

// defaultLine establishes platform defaults before reading any line subcommands.
func (x *extraction) defaultLine(n *parse.Node) baseline.Line {
	w := token.Split(n.Text())
	l := baseline.Line{Range: strings.Join(w.From(2), " "), Idle: defaultIdle, IdleSet: true, Line: n.Line().Number}
	l.Kind = baseline.LineConsole
	switch w.At(1) {
	case "vty":
		l.Kind = baseline.LineVTY
		l.Protocols = x.defaultTransports()
		l.ProtocolUnknown = l.Protocols == nil
	case "aux":
		l.Kind = baseline.LineAux
	}
	return l
}

// decodeLine decodes "line con 0" and "line vty 0 4" blocks.
func (x *extraction) decodeLine(n *parse.Node) baseline.Line {
	l := x.defaultLine(n)
	login, local, password := false, false, false
	for c := range n.Children() {
		cw := token.Split(c.Text())
		switch {
		case cw.Prefix("login", "authentication"):
			l.MethodSet = cw.At(2)
		case cw.Prefix("login", "local"):
			login, local = true, true
		case cw.Prefix("login"):
			login = true
		case cw.Prefix("password"), cw.Prefix("line-password"):
			password = true
		case cw.Prefix("transport", "input"):
			l.Protocols, l.ProtocolUnknown = transports(cw.From(2))
			l.ProtocolLine = c.Line().Number
		case cw.Prefix("no", "transport", "input"), cw.Prefix("default", "transport", "input"):
			l.Protocols, l.ProtocolLine = x.defaultTransports(), c.Line().Number
			l.ProtocolUnknown = l.Protocols == nil
		case cw.Prefix("exec-timeout"):
			m, err1 := strconv.Atoi(cw.At(1))
			s, err2 := strconv.Atoi(cmp.Or(cw.At(2), "0"))
			if err1 != nil || err2 != nil {
				x.tally.Unrecognized(baseline.FacetLine, c.Line().Number, token.Keyword(c, x.p.Config.Dialect()))
				continue
			}
			l.Idle = time.Duration(m)*time.Minute + time.Duration(s)*time.Second
		case cw.Prefix("access-class"):
			if !cw.Has("out") {
				l.ACL, l.ACLLine = cw.At(1), c.Line().Number
			}
		case cw.Prefix("authorization", "commands", "15"):
			l.CommandAuthorizationSet, l.CommandAuthorizationLine = cw.At(3), c.Line().Number
		case cw.Prefix("accounting", "commands", "15"):
			l.CommandAccountingSet, l.CommandAccountingLine = cw.At(3), c.Line().Number
		}
	}
	switch {
	case x.newModel || local:
		// "login local" without new-model checks the local database.
		l.Auth = baseline.LineAuthAAA
	case login:
		l.Auth, l.PasswordSet = baseline.LineAuthPassword, password
	default:
		l.Auth = baseline.LineAuthNone
	}
	return l
}

func (x *extraction) defaultTransports() []string {
	if x.centec {
		return nil
	}
	return []string{"ssh", "telnet"}
}

func transports(w token.Words) ([]string, bool) {
	out := []string{}
	unknown := len(w) == 0
	for _, t := range w {
		switch t {
		case "all":
			return []string{"ssh", "telnet"}, false
		case "ssh", "telnet":
			out = append(out, t)
		case "none":
		default:
			unknown = true
		}
	}
	return out, unknown
}

// account decodes "username NAME [privilege N] [password|secret T X]".
func (x *extraction) account(n *parse.Node, w token.Words) {
	name := w.At(1)
	i, ok := x.users[name]
	if !ok {
		i = len(x.p.Accounts)
		x.users[name] = i
		x.p.Accounts = append(x.p.Accounts, baseline.Account{Name: name, Line: n.Line().Number})
	}
	a := &x.p.Accounts[i]
	if lvl, ok := w.After("privilege"); ok {
		a.Roles = append(a.Roles, "level-"+lvl)
		a.Admin = a.Admin || lvl == "15"
	}
	if kind, ok := w.After("secret"); ok {
		a.PasswordSet, a.Hashed = true, kind != "0" && kind != "7"
	} else if t, ok := w.After("password"); ok {
		a.PasswordSet = true
		a.Hashed = t == "5" || t == "8" || t == "9"
	}
	if w.Has("nopassword") {
		a.PasswordSet = false
	}
}

// ip decodes ip http/ssh switches and named access lists.
func (x *extraction) ip(n *parse.Node, w token.Words, no bool) {
	svc := &x.p.Services
	state := baseline.StateEnabled
	if no {
		state = baseline.StateDisabled
	}
	switch {
	case w.Prefix("ip", "http", "server"):
		svc.HTTP.State, svc.HTTP.Line = state, n.Line().Number
	case w.Prefix("ip", "http", "secure-server"):
		svc.HTTPS.State, svc.HTTPS.Line = state, n.Line().Number
	case w.Prefix("ip", "http", "access-class"):
		svc.HTTP.ACL = w.At(len(w) - 1)
		svc.HTTPS.ACL = svc.HTTP.ACL
	case w.Prefix("ip", "ssh", "version"):
		x.sshV2 = !no && w.At(3) == "2"
	case w.Prefix("ip", "access-list") && !no:
		name := w.At(3)
		if w.At(2) != "standard" && w.At(2) != "extended" {
			name = w.At(2)
		}
		a := baseline.ACL{Name: name, Rules: n.ChildCount(), Line: n.Line().Number}
		if len(w) == 4 && w.At(2) == "standard" {
			var bad *parse.Node
			a.Sources, bad = mgmt.SourceSet(n, false)
			if bad != nil {
				x.tally.Unrecognized(baseline.FacetACL, bad.Line().Number, token.Keyword(bad, x.p.Config.Dialect()))
			}
		}
		x.p.ACLs[name] = a
	}
}

// An explicit command list takes precedence even if it denies or bypasses
// remote checks. The login method list does not select command policy.
func (x *extraction) resolveCommands(l *baseline.Line) {
	if !x.newModel {
		return
	}
	if l.CommandAuthorizationLine == 0 {
		l.CommandAuthorizationSet = x.p.AAA.Default
	}
	if l.CommandAccountingLine == 0 {
		l.CommandAccountingSet = x.p.AAA.Default
	}
	auth, _ := x.p.AAA.Set(l.CommandAuthorizationSet)
	acct, _ := x.p.AAA.Set(l.CommandAccountingSet)
	l.CommandAuthorization = auth.Commands.Remote()
	l.CommandAccounting = acct.CommandAccounting.Remote()
	if l.CommandAuthorizationLine != 0 && len(auth.Commands) == 0 {
		x.tally.Unrecognized(baseline.FacetAAACommandAuthorization, l.CommandAuthorizationLine, "authorization commands")
	}
	if l.CommandAccountingLine != 0 && len(acct.CommandAccounting) == 0 {
		x.tally.Unrecognized(baseline.FacetAAAAccounting, l.CommandAccountingLine, "accounting commands")
	}
}

func (x *extraction) finishLines() {
	for _, n := range x.lines {
		l := x.decodeLine(n)
		x.resolveCommands(&l)
		x.p.Lines = append(x.p.Lines, l)
		if l.Kind == baseline.LineVTY && l.Usable() && l.Allows("telnet") {
			x.p.Services.Telnet.State, x.p.Services.Telnet.Line = baseline.StateEnabled, cmp.Or(l.ProtocolLine, l.Line)
		}
	}
	if x.p.Services.Telnet.State != baseline.StateEnabled {
		vty := x.p.LinesOf(baseline.LineVTY)
		if (x.centec && len(vty) == 0) || slices.ContainsFunc(vty, func(l baseline.Line) bool { return l.ProtocolUnknown }) {
			x.p.Services.Telnet.State = baseline.StateUnset
		}
	}
}
