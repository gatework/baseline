package repairvendor

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/change"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/remediate"
)

var panVersion = regexp.MustCompile(`^(11\.[12]|12\.1)\.[0-9]+(-h[0-9]+)?$`)
var hostSlot = regexp.MustCompile(`^hst[1-9][0-9]?$`)
var numeric = regexp.MustCompile(`^[0-9]{1,5}$`)
var interfaceToken = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9./_-]{0,63}$`)

func serverSpec(params map[string]any) (check.ServerSpec, bool) {
	var spec check.ServerSpec
	switch v := params["servers"].(type) {
	case []string:
		spec.Expected = slices.Clone(v)
	case []any:
		for _, value := range v {
			s, ok := value.(string)
			if !ok {
				return spec, false
			}
			spec.Expected = append(spec.Expected, s)
		}
	}
	order, _ := params["order"].(string)
	spec.Order = check.Order(order)
	spec.Exclusive, _ = params["exclusive"].(bool)
	switch v := params["min"].(type) {
	case int:
		spec.Min = v
	case float64:
		spec.Min = int(v)
	case int64:
		spec.Min = int(v)
	}
	if !spec.Order.Valid() || (len(spec.Expected) == 0 && params["endpoints"] == nil) {
		return spec, false
	}
	for i, h := range spec.Expected {
		if !ipv4(h) || slices.Contains(spec.Expected[:i], h) {
			return spec, false
		}
	}
	return spec, true
}

func monitoring(in remediate.RenderInput, p string) remediate.RenderResult {
	id := in.Rules[0]
	spec, ok := serverSpec(in.Params[id])
	if !ok {
		return needInput("endpoint_targets_required", "需要明确且有效的目标服务器、顺序及数量")
	}
	isNTP := id == "ntp.servers"
	actual, verify, sourceName := in.Posture.Logging.Hosts, "syslog_received", in.Posture.Logging.Source
	if isNTP {
		actual, verify, sourceName = in.Posture.Time.NTP, "ntp_sync", in.Posture.Time.Source
		if in.Posture.Time.Auth {
			return needInput("authenticated_endpoint_review", "NTP 认证密钥和目标关联需单独确认")
		}
	}
	endpoints, err := check.EndpointItems(in.Params[id]["endpoints"], isNTP)
	if err != nil {
		return blocked("目标端点属性无效")
	}
	// IOS and NX-OS derive service enablement from the association list.
	// The first association changes ntp.enabled even if a filter hid that check.
	if isNTP && (p == "ios" || p == "nxos") && len(actual) == 0 && len(spec.Expected)+len(endpoints) > 0 {
		return remediate.RenderResult{Status: remediate.Blocked, ManualDesign: true, Reason: remediate.NTPActivationReview}
	}
	if len(endpoints) > 0 {
		return endpointChanges(in, p, spec, actual, endpoints, isNTP, verify)
	}
	if len(spec.Expected) == 0 {
		return needInput("endpoint_targets_required", "缺少明确目标地址")
	}
	if len(baseline.Hosts(actual)) != len(actual) {
		return blocked("存在同名服务器或多路由实例，需指定实例")
	}
	if p == "panos" || p == "alteon" {
		result := slots(in, p, spec, actual, verify)
		if p == "panos" && result.Status == remediate.Manual && panVersion.MatchString(in.Device.Device.Version) {
			result.Status = remediate.Ready
			result.Reason = ""
		}
		return bindMonitoringTargets(result, actual, isNTP, sourceName)
	}
	base := ""
	for _, s := range actual {
		pattern, ok := serverPattern(p, isNTP, source(in, s.Line), s.Host)
		if !ok {
			return blocked(fmt.Sprintf("端点 %s 的原生选项尚不支持生成", s.Host))
		}
		if base != "" && base != pattern {
			return blocked(fmt.Sprintf("端点 %s 的配置模板与其他目标不同，需通过 endpoints 指定 VRF、来源和端口", s.Host))
		}
		base = pattern
	}
	prefix := serverPrefix(p, isNTP)
	if base == "" {
		base = prefix + " {host}"
	}
	result := reconcile(p, spec, actual, base, prefix, verify, in.Targets[id].Approved)
	return bindMonitoringTargets(result, actual, isNTP, sourceName)
}

// Host-only policies inherit the reviewed native template for new receivers.
func bindMonitoringTargets(result remediate.RenderResult, actual []baseline.Server, ntp bool, source string) remediate.RenderResult {
	byHost := make(map[string]baseline.Server, len(actual))
	byRank := make(map[baseline.Rank]baseline.Server)
	var template baseline.Server
	for _, srv := range actual {
		byHost[srv.Host], byRank[srv.Rank] = srv, srv
		template = srv
	}
	for i := range result.Stages {
		st := &result.Stages[i]
		for _, host := range st.Targets {
			srv, ok := byHost[host]
			if !ok {
				srv = template
			}
			switch st.Name {
			case "replace_slot_1":
				srv = byRank[baseline.RankPrimary]
			case "replace_slot_2":
				srv = byRank[baseline.RankSecondary]
			}
			srv.Host = host
			st.ConfigTargets = append(st.ConfigTargets, check.EndpointOf(srv, ntp, source).String())
		}
	}
	return result
}

type serverChange struct {
	add, remove, rollback []change.Command
	projected             []baseline.Server
}

func reconcile(p string, spec check.ServerSpec, actual []baseline.Server, base, prefix, verify string, approved bool) remediate.RenderResult {
	have := baseline.Hosts(actual)
	d := serverChange{projected: slices.Clone(actual)}
	negate := "no "
	if p == "comware" {
		negate = "undo "
	}
	for _, h := range spec.Expected {
		if slices.Contains(have, h) {
			continue
		}
		d.add = append(d.add, change.Command{Text: strings.Replace(base, "{host}", h, 1)})
		d.projected = append(d.projected, baseline.Server{Host: h, Rank: baseline.RankOrdered})
		if base == prefix+" {host}" {
			d.rollback = append(d.rollback, change.Command{Text: negate + prefix + " " + h})
		}
	}
	if spec.Exclusive {
		for _, s := range actual {
			if slices.Contains(spec.Expected, s.Host) {
				continue
			}
			if !approved {
				return needInput("site_target_unconfirmed", "替换现有服务器须确认站点目标")
			}
			if base != prefix+" {host}" || !ipv4(s.Host) {
				return blocked("删除非默认关联须确认原生删除范围")
			}
			d.remove = append(d.remove, change.Command{Text: negate + prefix + " " + s.Host})
			d.projected = slices.DeleteFunc(d.projected, func(other baseline.Server) bool { return other.Host == s.Host })
		}
	}
	if verify == "ntp_sync" && len(spec.Expected) <= 2 && len(spec.Compare(baseline.Hosts(d.projected))) != 0 && spec.Order != check.OrderAny {
		d.prefer(p, base, spec.Expected[0], have)
	}
	if len(spec.Compare(baseline.Hosts(d.projected))) != 0 {
		return blocked("现有顺序或最低数量不能通过已确认的目标无损收敛")
	}
	var stages []remediate.Stage
	if len(d.add) > 0 {
		slices.Reverse(d.rollback)
		stages = append(stages, remediate.Stage{Name: "configure_targets", Commands: d.add, Rollback: d.rollback, Verify: verify, Targets: spec.Expected})
	}
	if len(d.remove) > 0 {
		stages = append(stages, remediate.Stage{Name: "retire_targets", Commands: d.remove, Verify: verify, Targets: spec.Expected})
	}
	if len(stages) == 0 {
		return blocked("没有可验证的服务器变更")
	}
	return steps(stages...)
}

func (d *serverChange) prefer(p, base, host string, original []string) {
	if slices.ContainsFunc(d.projected, func(s baseline.Server) bool { return s.Rank == baseline.RankPrimary }) {
		return
	}
	if slices.Contains(original, host) {
		d.rollback = nil
	}
	flag := " prefer"
	if p == "comware" {
		flag = " priority"
	}
	cmd := strings.Replace(base, "{host}", host, 1)
	d.add = slices.DeleteFunc(d.add, func(c change.Command) bool { return c.Text == cmd })
	d.add = append(d.add, change.Command{Text: cmd + flag})
	for i := range d.projected {
		if d.projected[i].Host == host {
			d.projected[i].Rank = baseline.RankPrimary
		}
	}
}

func serverPrefix(p string, ntp bool) string {
	if ntp {
		if p == "comware" {
			return "ntp-service unicast-server"
		}
		return "ntp server"
	}
	switch p {
	case "comware":
		return "info-center loghost"
	case "nxos":
		return "logging server"
	case "hillstone":
		return "logging syslog"
	default:
		return "logging host"
	}
}

// serverPattern recognizes only the attributes whose original semantics can
// be carried over to another endpoint. Authentication keys are never copied.
func serverPattern(p string, ntp bool, w token.Words, host string) (string, bool) {
	prefix := serverPrefix(p, ntp)
	head := strings.Fields(prefix)
	if !ipv4(host) || !w.Prefix(head...) {
		return "", false
	}
	out := slices.Clone(head)
	rest := w[len(head):]
	if (p == "comware" && rest.At(0) == "vpn-instance") || (p == "ios" && ntp && rest.At(0) == "vrf") {
		if !identifier.MatchString(rest.At(1)) {
			return "", false
		}
		out = append(out, rest[:2]...)
		rest = rest[2:]
	}
	if rest.At(0) != host {
		return "", false
	}
	out = append(out, "{host}")
	rest = rest[1:]
	for len(rest) > 0 {
		k, v := rest.At(0), rest.At(1)
		switch {
		case ntp && (k == "prefer" || k == "priority"):
			rest = rest[1:]
			continue
		case !ntp && p == "nxos" && len(k) == 1 && k >= "0" && k <= "7":
			out = append(out, k)
			rest = rest[1:]
			continue
		default:
			if !validOption(k, v) {
				return "", false
			}
		}
		out = append(out, k, v)
		rest = rest[2:]
	}
	return strings.Join(out, " "), true
}

func validOption(k, v string) bool {
	switch k {
	case "use-vrf", "vrouter", "vrf", "facility", "type":
		return identifier.MatchString(v)
	case "source":
		return interfaceToken.MatchString(v) || ipv4(v)
	case "udp", "port":
		n, e := strconv.Atoi(v)
		return e == nil && n >= 1 && n <= 65535
	case "transport":
		return v == "tcp" || v == "udp"
	default:
		return false
	}
}

func slots(in remediate.RenderInput, p string, spec check.ServerSpec, observed []baseline.Server, verify string) remediate.RenderResult {
	if !in.Targets[in.Rules[0]].Approved {
		return blocked("命名槽位替换需要确认现有对象和目标")
	}
	actual := baseline.Ordered(observed)
	if len(actual) != len(spec.Expected) || len(actual) == 0 {
		return blocked("需要原生槽位映射及足够的可用容量")
	}
	if p == "alteon" {
		// A multi-tenant dump can contain the same path in different contexts.
		count := 0
		section := "/c/sys/ntp"
		if verify == "syslog_received" {
			section = "/c/sys/syslog"
		}
		for n := range in.Posture.Config.Root().Children() {
			if n.Text() == section {
				count++
			}
			if strings.Contains(strings.ToLower(n.Text()), "vadc") {
				return blocked("需确认全局与 vADC 的配置归属")
			}
		}
		if count != 1 {
			return blocked("原生配置段不唯一")
		}
	}
	if len(spec.Expected) < spec.Min {
		return blocked("槽位数量小于策略最低要求")
	}
	if verify == "ntp_sync" {
		return timeSlots(in, p, spec, actual, verify)
	}
	return logSlot(in, p, spec, actual, verify)
}

func timeSlots(in remediate.RenderInput, p string, spec check.ServerSpec, actual []baseline.Server, verify string) remediate.RenderResult {
	var stages []remediate.Stage
	have := baseline.Hosts(actual)
	if !in.Posture.Time.NTPState.Enabled() || len(actual) != 2 || actual[0].Rank != baseline.RankPrimary || (len(actual) == 2 && actual[1].Rank != baseline.RankSecondary) || (spec.Order != check.OrderStrict && len(actual) > 1) {
		return blocked("需要已启用服务和明确主备槽位")
	}
	// Update the secondary first so the current primary remains available.
	for i := len(actual) - 1; i >= 0; i-- {
		old, h := actual[i].Host, spec.Expected[i]
		if old == h {
			continue
		}
		if !spec.Exclusive || slices.Contains(have, h) || actual[i].Keyed {
			return blocked("该主备替换将覆盖保留项、复用占用槽位或涉及认证")
		}
		var cmd string
		if p == "panos" {
			name := "primary"
			if i == 1 {
				name = "secondary"
			}
			cmd = fmt.Sprintf("set deviceconfig system ntp-servers %s-ntp-server ntp-server-address %s", name, h)
		} else {
			name := "prisrv"
			if i == 1 {
				name = "secsrv"
			}
			cmd = "/cfg/sys/ntp/" + name + " " + h
		}
		have[i] = h
		stages = append(stages, remediate.Stage{Name: "replace_slot_" + strconv.Itoa(i+1), Commands: commands(cmd), Verify: verify, Targets: []string{h}})
	}
	return manualStages(stages)
}

func logSlot(in remediate.RenderInput, p string, spec check.ServerSpec, actual []baseline.Server, verify string) remediate.RenderResult {
	var stages []remediate.Stage

	if !spec.Exclusive || len(actual) != 1 || actual[0].Host == spec.Expected[0] {
		return blocked("需确定现有日志对象与新接收端的一一映射")
	}
	w := source(in, actual[0].Line)
	h := spec.Expected[0]
	var cmd string
	if p == "panos" {
		if len(w) != 9 || !w.Prefix("set", "shared", "log-settings", "syslog") || w[5] != "server" || w[7] != "server" || !identifier.MatchString(w[4]) || !identifier.MatchString(w[6]) || w[8] != actual[0].Host {
			return blocked("日志配置对象标识不完整")
		}
		cmd = strings.Join(w[:8], " ") + " " + h
	} else {
		if len(w) != 6 || !hostSlot.MatchString(w.At(0)) || w.At(1) != actual[0].Host || !numeric.MatchString(w.At(2)) || !numeric.MatchString(w.At(3)) || w.At(4) != "all" || !numeric.MatchString(w.At(5)) {
			return blocked("需确认日志槽位及传输参数")
		}
		cmd = "/cfg/sys/syslog/" + w[0] + " " + h + " " + strings.Join(w[2:], " ")
	}
	stages = append(stages, remediate.Stage{Name: "replace_receiver", Commands: commands(cmd), Verify: verify, Targets: []string{h}})
	return manualStages(stages)
}

func manualStages(stages []remediate.Stage) remediate.RenderResult {
	if len(stages) == 0 {
		return blocked("槽位配置不能满足目标")
	}
	return remediate.RenderResult{Status: remediate.Manual, Reason: "审阅命名对象后按平台原生事务提交并核对持久化结果", Stages: stages}
}

// endpointChanges only adds associations. Templates must have matching
// effective attributes and agree on options outside the typed model.
func endpointChanges(in remediate.RenderInput, p string, spec check.ServerSpec, actual []baseline.Server, targets []check.Endpoint, ntp bool, verify string) remediate.RenderResult {
	if len(spec.Expected) > 0 {
		return blocked("servers 与 endpoints 只能选一个")
	}
	sourceName := in.Posture.Logging.Source
	if ntp {
		sourceName = in.Posture.Time.Source
	}
	var have []string
	for _, s := range baseline.Ordered(actual) {
		key := check.EndpointOf(s, ntp, sourceName).String()
		if !slices.Contains(have, key) {
			have = append(have, key)
		}
	}
	spec.EndpointIdentity = true
	var commands []change.Command
	for index, e := range targets {
		if !ipv4(e.Host) {
			return blocked("目标端点必须使用有效的单播地址")
		}
		key := e.String()
		spec.Expected = append(spec.Expected, key)
		if slices.Contains(have, key) {
			continue
		}
		for _, prior := range targets[:index] {
			if prior.Host == e.Host && (p != "comware" || prior.VRF == e.VRF) {
				return blocked("目标 " + key + " 与另一目标共用原生关联")
			}
		}
		template, reason := endpointTemplate(in, p, actual, e, ntp, sourceName)
		if reason != "" {
			return blocked(reason)
		}
		commands = append(commands, change.Command{Text: strings.Replace(template, "{host}", e.Host, 1)})
		have = append(have, key)
	}
	if len(spec.Compare(have)) > 0 {
		return blocked("端点顺序、数量或独占要求需人工核对")
	}
	if len(commands) == 0 {
		return blocked("没有可验证的端点变更")
	}
	return steps(remediate.Stage{Name: "configure_targets", Commands: commands, Verify: verify, Targets: spec.Expected, ConfigTargets: spec.Expected})
}

func endpointTemplate(in remediate.RenderInput, p string, actual []baseline.Server, e check.Endpoint, ntp bool, sourceName string) (string, string) {
	key := e.String()
	template := ""
	for _, s := range actual {
		observed := check.EndpointOf(s, ntp, sourceName)
		if observed.Host == e.Host && (p != "comware" || observed.VRF == e.VRF) {
			return "", "目标 " + key + " 已存在其他关联，需确认原生更新范围"
		}
		observed.Host = e.Host
		if observed != e {
			continue
		}
		pattern, ok := serverPattern(p, ntp, source(in, s.Line), s.Host)
		if !ok || template != "" && template != pattern {
			return "", "目标 " + key + " 的原生选项无法唯一确定"
		}
		template = pattern
	}
	if template == "" {
		if p != "comware" {
			return "", "目标 " + key + " 缺少相同属性的已验证模板"
		}
		template = serverPrefix(p, ntp)
		if e.VRF != "" {
			if !identifier.MatchString(e.VRF) {
				return "", "目标 VRF 无效"
			}
			template += " vpn-instance " + e.VRF
		}
		template += " {host}"
		if !ntp && e.Port != 514 {
			template += " port " + strconv.Itoa(e.Port)
		}
		if e.Source != sourceName {
			if !ntp || e.Source == "" || !interfaceToken.MatchString(e.Source) {
				return "", "目标 " + key + " 需确认来源接口"
			}
			template += " source " + e.Source
		}
	}
	return template, ""
}
