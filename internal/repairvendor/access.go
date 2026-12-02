package repairvendor

import (
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/parse"
)

func wired(in remediate.RenderInput, p string) remediate.RenderResult {
	if in.Posture.NAC.PortSecurity {
		return blocked("全局端口安全模式管理认证，需单独审阅端口模式")
	}
	d, port := in.Device.WiredDeployment, in.Port
	if d == nil || d.Partial || d.Configuration != baseline.WiredConfigured || d.Expectation == "off" || !in.Posture.NAC.Dot1x || port == nil || port.State != baseline.PortFail || port.Aggregate != "" || port.Mode != baseline.PortAccess || port.Link.Kind != "" || !portName.MatchString(port.Name) {
		return blocked("需确认已部署交换机和普通终端接入口")
	}
	i := slices.IndexFunc(in.Posture.Interfaces, func(i baseline.Interface) bool { return i.Name == port.Name })
	if i < 0 || in.Posture.Interfaces[i].Member {
		return blocked("无法定位独立物理口")
	}
	target := in.Targets[in.Rules[0]]
	if target.Domain != "" && p != "comware" {
		return blocked("当前平台不支持接口强制 802.1X 域")
	}

	entry := in.Posture.Interfaces[i]
	n := nodeAt(in, entry.Line)
	if n == nil || n.Text != "interface "+port.Name {
		return blocked("物理接口原生配置不完整")
	}
	for _, c := range n.Children {
		w := token.Split(c.Text)
		if w.At(0) == "port-security" || w.Prefix("dot1x", "pae", "supplicant") || w.Prefix("dot1x", "pae", "both") {
			return blocked("现有端口安全模式或认证角色需要单独迁移")
		}
	}
	var lines []string
	exit := "exit"
	switch p {
	case "comware":
		exit = "quit"
		if target.Domain == "" {
			target.Domain = observedDomain(in, entry)
		}
		if !identifier.MatchString(target.Domain) {
			return blocked("需明确批准有线认证域")
		}
		if !radiusBinding(in.Posture, p, target.Domain) {
			return blocked("认证域缺少已定义、有密钥的接入 RADIUS 认证关联")
		}
		lines = []string{"dot1x mandatory-domain " + target.Domain, "dot1x port-control auto", "dot1x"}
	case "nxos":
		if !radiusBinding(in.Posture, p, "") {
			return blocked("缺少默认 802.1X 认证组的 RADIUS 关联")
		}
		lines = []string{"dot1x pae authenticator", "dot1x port-control auto"}
	case "ios":
		if !radiusBinding(in.Posture, p, "") {
			return blocked("缺少默认 802.1X 认证组的 RADIUS 关联")
		}
		lines = []string{"dot1x pae authenticator", "authentication port-control auto"}
	default:
		return blocked("缺少平台的端口认证写入能力")
	}
	return wiredStage(port, target, lines, exit)
}

func wiredStage(port *baseline.PortDecision, target remediate.Target, lines []string, exit string) remediate.RenderResult {
	lines = append([]string{"interface " + port.Name}, lines...)
	lines = append(lines, exit)
	verify := "dot1x_authenticated"
	if port.Shutdown {
		verify = "config_only"
	}
	r := steps(remediate.Stage{Name: "enforce_access", Commands: commands(lines...), Verify: verify, Targets: []string{port.Name}})
	r.WiredDomain = target.Domain
	if !target.Approved {
		r.Status = remediate.Manual
		r.Reason = "审阅同 VLAN 认证配置，确认准入目标和试点验证后可执行"
	}
	return r
}

// observedDomain considers only explicit wired domain declarations on the
// target or a consistently configured group of access ports in the same VLAN.
func observedDomain(in remediate.RenderInput, port baseline.Interface) string {
	if port.Dot1xDomain != "" {
		return port.Dot1xDomain
	}
	scope := ""
	for _, peer := range in.Posture.Interfaces {
		if peer.Name == port.Name || peer.Kind != baseline.InterfacePhysical || peer.Mode != baseline.PortAccess || peer.AccessVLAN != port.AccessVLAN || peer.AccessVLAN <= 0 || peer.Member || peer.Link.Kind != "" || !peer.Dot1x || peer.Control != baseline.ControlAuto || peer.Shutdown {
			continue
		}
		if peer.Dot1xDomain == "" || (scope != "" && scope != peer.Dot1xDomain) {
			return ""
		}
		scope = peer.Dot1xDomain
	}
	return scope
}

// WiredPathVerified checks that the reviewed port's authentication domain still
// leads to a keyed RADIUS service in the fresh configuration.
func WiredPathVerified(posture *baseline.Posture, action remediate.Action) bool {
	if !slices.Contains(action.Rules, "nac.ports") {
		return true
	}
	if posture == nil || posture.Config == nil || posture.NAC.PortSecurity {
		return false
	}
	p := platform(posture.Device.Vendor)
	domain := action.Targets["nac.ports"].Domain
	switch p {
	case "comware":
		if domain == "" {
			return false
		}
	case "ios", "nxos":
		if domain != "" {
			return false
		}
	default:
		return false
	}
	return radiusBinding(posture, p, domain)
}

// radiusBinding checks the access authentication path, which is distinct from
// the method list authenticating administrators on the same device.
func radiusBinding(posture *baseline.Posture, p, domain string) bool {
	var group string
	for _, n := range posture.Config.Root().Children {
		w := token.Split(n.Text)
		if p == "comware" {
			if !w.Prefix("domain", domain) || len(w) != 2 {
				continue
			}
			for _, c := range n.Children {
				r := token.Split(c.Text)
				if !r.Prefix("authentication", "lan-access") {
					continue
				}
				if !r.Prefix("authentication", "lan-access", "radius-scheme") || len(r) != 4 || group != "" {
					return false
				}
				group = r[3]
			}
		} else if w.Prefix("aaa", "authentication", "dot1x", "default") {
			if len(w) != 6 || w[4] != "group" || group != "" {
				return false
			}
			group = w[5]
		}
	}
	g, ok := posture.AAA.Group(group)
	return ok && g.Protocol == "radius" && slices.ContainsFunc(g.For("authentication"), func(s baseline.Server) bool { return s.Keyed && ipv4(s.Host) })
}

// Only direct top-level objects can be targets of globally rendered commands.
func nodeAt(in remediate.RenderInput, line int) *parse.Node {
	for _, n := range in.Posture.Config.Root().Children {
		if n.Line.Number == line {
			return n
		}
	}
	return nil
}

func management(in remediate.RenderInput, p string) remediate.RenderResult {
	id := in.Rules[0]
	var t remediate.Target
	seen := false
	for _, rule := range in.Rules {
		v, ok := in.Targets[rule]
		if !ok {
			continue
		}
		if seen && !reflect.DeepEqual(t, v) {
			return blocked("同一资源有冲突的修复参数")
		}
		t = v
		seen = true
	}
	if !t.Approved || !ipv4(t.ManagementSource) {
		return blocked("需要批准的管理来源和独立验证端点")
	}
	if strings.HasPrefix(string(id), "snmp.") {
		return snmp(in, p, t)
	}
	if !validFallback(in.Posture, t.FallbackAccount) || !in.Posture.Services.SSH.State.Enabled() {
		return blocked("需先确认可用 SSH 路径及本地应急管理员")
	}
	switch id {
	case "line.vty_ssh_only":
		return vty(in, p, t)
	case "aaa.login_remote", "aaa.login_fallback", "aaa.servers":
		return aaa(in, p, t)
	case "service.ssh_acl":
		return sshACL(in, p, t)
	}
	return blocked("需明确管理入口迁移目标")
}

func validFallback(p *baseline.Posture, name string) bool {
	return identifier.MatchString(name) && slices.ContainsFunc(p.Accounts, func(a baseline.Account) bool {
		return a.Name == name && a.Admin && a.PasswordSet && (a.Services == nil || slices.Contains(a.Services, "ssh"))
	})
}

var vtyHeader = regexp.MustCompile(`^(line|user-interface) vty [0-9]{1,3}( [0-9]{1,3})?$`)

func vty(in remediate.RenderInput, p string, t remediate.Target) remediate.RenderResult {
	for _, l := range in.Posture.LinesOf(baseline.LineVTY) {
		if in.Subject.Key() != strings.TrimSpace("vty "+l.Range) {
			continue
		}
		head := strings.Join(source(in, l.Line), " ")
		if !vtyHeader.MatchString(head) || l.ProtocolUnknown || !l.Allows("ssh") || !l.Allows("telnet") {
			break
		}
		lines := []string{head, "transport input ssh", "exit"}
		if p == "comware" {
			lines = []string{head, "protocol inbound ssh", "quit"}
		}
		return resourceSteps([]string{"line:" + strings.TrimSpace("vty "+l.Range)}, remediate.Stage{Name: "restrict_vty", Commands: commands(lines...), Verify: "management_login", Targets: []string{t.ManagementSource}})
	}
	return blocked("需确认 VTY 的现有 SSH 通道及原生行范围")
}

func sshACL(in remediate.RenderInput, p string, t remediate.Target) remediate.RenderResult {
	if !permits(in, p, t.ACL, t.ManagementSource) {
		return blocked("现有来源 ACL 未能证明允许指定管理源且限制其他地址")
	}
	var lines, resources []string
	if p == "comware" && in.Subject.Key() == "ssh" && numeric.MatchString(t.ACL) {
		lines = []string{"ssh server acl " + t.ACL}
		resources = append(resources, "ssh-service")
	} else {
		for _, l := range in.Posture.LinesOf(baseline.LineVTY) {
			if !l.Usable() || !l.Allows("ssh") {
				continue
			}
			if in.Subject.Key() != "ssh" && in.Subject.Key() != strings.TrimSpace("vty "+l.Range) {
				continue
			}
			if in.Subject.Key() == "ssh" && l.ACL != "" {
				continue
			}
			resources = append(resources, "line:"+strings.TrimSpace("vty "+l.Range))
			head := strings.Join(source(in, l.Line), " ")
			if !vtyHeader.MatchString(head) {
				return blocked("需确认所有受影响的 VTY 范围")
			}
			if p == "comware" {
				if !numeric.MatchString(t.ACL) {
					return blocked("需要数字型基本 ACL")
				}
				lines = append(lines, head, "acl "+t.ACL+" inbound", "quit")
			} else {
				lines = append(lines, head, "access-class "+t.ACL+" in", "exit")
			}
		}
	}
	if len(lines) == 0 {
		return blocked("无法定位应绑定的 SSH 管理入口")
	}
	return resourceSteps(resources, remediate.Stage{Name: "restrict_ssh", Commands: commands(lines...), Verify: "management_login", Targets: []string{t.ManagementSource}})
}

// permits is deliberately limited to IPv4 source-only permit lists. A complex
// ACL requires an independent proof of effective first-match behavior.
func permits(in remediate.RenderInput, p, acl, host string) bool {
	a, ok := in.Posture.ACLs[acl]
	if !ok || !identifier.MatchString(acl) || !ipv4(host) {
		return false
	}
	n := nodeAt(in, a.Line)
	if n == nil {
		return false
	}
	h := token.Split(n.Text)
	switch p {
	case "comware":
		if len(h) != 3 || !h.Prefix("acl", "basic") || h[2] != acl {
			return false
		}
	case "ios":
		if len(h) != 4 || !h.Prefix("ip", "access-list", "standard") || h[3] != acl {
			return false
		}
	default:
		return false
	}
	client := netip.MustParseAddr(host).As4()
	allowed := false
	for _, c := range n.Children {
		match, valid := sourcePermit(p, token.Split(c.Text), client)
		if !valid {
			return false
		}
		allowed = allowed || match
	}
	return allowed
}

func sourcePermit(p string, w token.Words, client [4]byte) (match, valid bool) {
	if p == "comware" {
		if len(w) != 6 || w[0] != "rule" || !numeric.MatchString(w[1]) || w[2] != "permit" || w[3] != "source" {
			return false, false
		}
		w = w[4:]
	} else {
		if numeric.MatchString(w.At(0)) {
			w = w[1:]
		}
		if w.At(0) != "permit" {
			return false, false
		}
		w = w[1:]
		if w.At(0) == "host" && len(w) == 2 {
			w = token.Words{w[1], "0.0.0.0"}
		}
	}
	if len(w) != 2 {
		return false, false
	}
	addr, err := netip.ParseAddr(w[0])
	if err != nil || !addr.Is4() {
		return false, false
	}
	mask, err := netip.ParseAddr(w[1])
	if err != nil || !mask.Is4() || w[1] == "255.255.255.255" {
		return false, false
	}
	src, wild := addr.As4(), mask.As4()
	for i := range src {
		if (client[i]^src[i]) & ^wild[i] != 0 {
			return false, true
		}
	}
	return true, true
}

func aaa(in remediate.RenderInput, p string, t remediate.Target) remediate.RenderResult {
	set, ok := in.Posture.AAA.Set(in.Subject.Key())
	if !ok || !identifier.MatchString(set.Name) {
		return blocked("无法确认现有管理认证方法列表")
	}
	if !identifier.MatchString(t.ServerGroup) {
		return blocked("需确认现有远端认证组")
	}
	group, ok := in.Posture.AAA.Group(t.ServerGroup)
	if !ok || (group.Protocol != "tacacs" && group.Protocol != "radius") {
		return blocked("批准的认证组或协议不可用")
	}
	endpoints := group.For("authentication")
	if len(endpoints) == 0 || slices.ContainsFunc(endpoints, func(s baseline.Server) bool { return !s.Keyed }) {
		return blocked("认证组缺少已配置密钥的关联")
	}
	id := in.Rules[0]
	if id == "aaa.servers" {
		return aaaServers(in, p, t, set, group, endpoints)
	}
	if (len(set.Login) > 0 && set.Login.Remote() && set.Login[0].Group != group.Name) || len(set.Login) > 2 || set.Login.Has(baseline.MethodNone) || set.Commands.Has(baseline.MethodNone) || set.Authorization.Has(baseline.MethodNone) {
		return blocked("需逐条核对现有认证与授权方法")
	}
	for i, m := range set.Login {
		if m.Kind != baseline.MethodLocal && !(i == 0 && m.Kind == baseline.MethodGroup && m.Group == group.Name) {
			return blocked("需保留现有管理认证链")
		}
	}
	var lines []string
	if p == "comware" {
		proto := group.Protocol
		if proto == "tacacs" {
			proto = "hwtacacs"
		}
		lines = []string{"domain " + set.Name, "authentication login " + proto + "-scheme " + group.Name + " local", "quit"}
	} else {
		lines = []string{"aaa authentication login " + set.Name + " group " + group.Name + " local"}
	}
	return resourceSteps([]string{"aaa-method:" + set.Name}, remediate.Stage{Name: "configure_login_fallback", Commands: commands(lines...), Verify: "management_login", Targets: []string{t.ManagementSource}})
}

func aaaServers(in remediate.RenderInput, p string, t remediate.Target, set baseline.MethodSet, g baseline.ServerGroup, endpoints []baseline.Server) remediate.RenderResult {
	spec, ok := serverSpec(in.Params[in.Rules[0]])
	if !ok || p != "comware" || len(spec.Expected) != 2 || spec.Min > 2 || len(set.Login) != 2 || !set.Login.Remote() || !set.Login.Has(baseline.MethodLocal) || set.Login[0].Group != g.Name || g.Protocol != "tacacs" || len(endpoints) != 1 || endpoints[0].Rank != baseline.RankPrimary || endpoints[0].Host != spec.Expected[0] {
		return blocked("需确认原生主备槽位、管理路径和不中断当前主认证服务的过渡")
	}
	group := nodeAt(in, g.Line)
	if group == nil {
		return blocked("认证方案原始声明不可定位")
	}
	var line string
	for _, n := range group.Children {
		w := token.Split(n.Text)
		if w.Prefix("key", "authentication") && len(w) >= 3 {
			line = "secondary authentication " + spec.Expected[1]
		}
	}
	if line == "" || len(source(in, endpoints[0].Line)) != 3 {
		return blocked("需确认方案级共享密钥、来源和服务器参数")
	}
	return resourceSteps([]string{"aaa-group:" + g.Name}, remediate.Stage{Name: "add_secondary_authentication", Commands: commands("hwtacacs scheme "+g.Name, line, "quit"), Verify: "management_login", Targets: []string{t.ManagementSource, spec.Expected[1]}})
}

func snmp(in remediate.RenderInput, p string, t remediate.Target) remediate.RenderResult {
	if !permits(in, p, t.ACL, t.ManagementSource) || !versioned.MatchString(t.CredentialRef) || !versioned.MatchString(t.PreviousCredentialRef) || t.CredentialRef == t.PreviousCredentialRef {
		return blocked("需要允许监控源的现有 ACL 和两个不同的版本化团体引用")
	}
	if len(in.Lines) == 0 {
		return blocked("需定位单一团体声明")
	}
	line, err := strconv.Atoi(strings.TrimPrefix(in.Subject.Key(), "line-"))
	if err != nil || line <= 0 || !slices.Contains(in.Lines, line) {
		return blocked("缺少绑定的旧团体声明")
	}
	idx := slices.IndexFunc(in.Posture.SNMP.Communities, func(c baseline.Community) bool { return c.Line == line })
	if idx < 0 {
		return blocked("缺少旧团体的声明依据")
	}
	w := source(in, line)
	newRef, oldRef := "{{secret:"+t.CredentialRef+"}}", "{{secret:"+t.PreviousCredentialRef+"}}"
	var prepare, retire string
	switch p {
	case "comware":
		if !numeric.MatchString(t.ACL) || !w.Prefix("snmp-agent", "community") || w.Has("cipher") {
			return blocked("需验证原生团体标识和数字型 ACL")
		}
		prepare, retire = "snmp-agent community read simple "+newRef+" acl "+t.ACL, "undo snmp-agent community "+oldRef
	case "ios":
		if !w.Prefix("snmp-server", "community") {
			return blocked("需验证原生团体声明")
		}
		prepare, retire = "snmp-server community "+newRef+" RO "+t.ACL, "no snmp-server community "+oldRef
	default:
		return blocked("缺少可验证的团体迁移语法")
	}
	return steps(remediate.Stage{Name: "add_monitoring_credential", Commands: []change.Command{{Text: prepare, Sensitive: true}}, Verify: "snmp_poll", Targets: []string{t.ManagementSource, t.CredentialRef}}, remediate.Stage{Name: "retire_monitoring_credential", Commands: []change.Command{{Text: retire, Sensitive: true}}, Verify: "snmp_poll", Targets: []string{t.ManagementSource, t.CredentialRef}})
}

func resourceSteps(resources []string, stage remediate.Stage) remediate.RenderResult {
	return remediate.RenderResult{Status: remediate.Ready, Stages: []remediate.Stage{stage}, Resources: resources}
}
