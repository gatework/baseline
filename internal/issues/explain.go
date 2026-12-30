package issues

import "strings"

// Guidance describes a potential impact, never an assertion of a runtime failure.
type Guidance struct {
	Purpose string   `json:"purpose"`
	Impact  string   `json:"possible_impact"`
	Checks  []string `json:"review_steps"`
	Verify  string   `json:"verification"`
}

// Explain is deliberately independent of user-supplied titles and excerpts.
func Explain(rule, reason string) Guidance {
	family, _, _ := strings.Cut(rule, ".")
	g := Guidance{
		Purpose: "核对设备配置与生效策略的一致性",
		Impact:  "配置偏离既定要求，实际业务影响仍需核实",
		Checks:  []string{"核对设备角色、命中的策略层和获批例外", "由授权人员在本机复核原始配置及对应对象"},
		Verify:  "按原规则和对象，使用时间更晚且可核验的独立配置复验。业务恢复另验。",
	}
	switch family {
	case "ntp", "clock":
		g.Purpose = "保持设备时间与站点授时策略一致"
		g.Impact = "时间偏差可能影响日志关联、审计和故障时间线"
		g.Checks = []string{"核对站点时区、时间源、顺序及源接口要求", "根据规则核对实际时间和站点要求，配置检查不能证明时钟已同步"}
	case "aaa", "account":
		g.Purpose = "核对管理账号、认证、授权和记账策略"
		g.Impact = "管理登录、权限控制或审计记录可能受影响"
		g.Checks = []string{"核对登录入口、认证方法及主备服务关联", "复核应急访问与已批准的例外，变更前确认管理通道可用"}
	case "snmp":
		g.Purpose = "核对网管协议版本、授权范围与访问限制"
		g.Impact = "网管访问范围或监控采集可用性可能与预期不符"
		g.Checks = []string{"核对允许的协议版本、管理站点及访问限制引用", "由网管平台核对最近采集结果，避免在终端回显凭据"}
	case "logging":
		g.Purpose = "核对日志服务、目的端与发送源"
		g.Impact = "集中日志可能出现缺口，影响事件追溯"
		g.Checks = []string{"核对站点日志服务器及源接口要求", "在接收端核实是否收到近期日志"}
	case "service", "line":
		g.Purpose = "核对远程管理服务和登录入口限制"
		g.Impact = "管理访问范围、登录协议或会话控制可能不符合策略"
		g.Checks = []string{"核对启用的服务、管理入口及访问控制引用是否有效", "确认授权管理路径和应急访问方式后再计划变更"}
	case "nac":
		g.Purpose = "核对接入认证要求与端口实际配置"
		g.Impact = "可能影响终端准入或认证策略覆盖"
		g.Checks = []string{"核实端口用途、全局开关、接口认证与上联例外", "由接入管理人员核对授权记录，缺少会话不能推断业务状态"}
	case "iface":
		g.Purpose = "核对接口用途及二层配置"
		g.Impact = "端口角色、接入范围或转发行为可能与设计不符"
		g.Checks = []string{"复核端口用途、对端、聚合关系和允许的 VLAN", "核对现场端口与预期业务对象的对应关系"}
	}
	if review := RuntimeFor(rule); review.Operation != "" || rule == "clock.timezone" {
		g.Checks[1] = review.Purpose
	}
	switch reason {
	case "missing_endpoint", "insufficient_endpoints":
		g.Checks = append([]string{"按当前策略核对缺失的服务端及最低数量要求"}, g.Checks...)
	case "endpoint_order", "primary_missing":
		g.Checks = append([]string{"按实际优先顺序逐项对照主备关系"}, g.Checks...)
	}
	return g
}

// RuntimeReview describes only the fact an independent inspector can supply.
// The caller must still prove device, port and batch eligibility.
type RuntimeReview struct {
	Kind      string `json:"kind"`
	Purpose   string `json:"purpose"`
	Operation string `json:"operation,omitempty"`
	Dimension string `json:"dimension,omitempty"`
	NeedsPort bool   `json:"-"`
}

// RuntimeFor uses exact declared checks. A common family does not imply a
// common runtime measurement, even for related time or authentication rules.
func RuntimeFor(rule string) RuntimeReview {
	switch rule {
	case "ntp.enabled", "ntp.servers":
		return RuntimeReview{Kind: "direct", Purpose: "核对 NTP 同步状态以及可比的时间源", Operation: "netops.clock.check", Dimension: "ntp"}
	case "clock.timezone":
		return RuntimeReview{Kind: "manual", Purpose: "人工核对时区、当地时间与站点要求，NTP 同步状态仅供参考"}
	case "nac.ports":
		return RuntimeReview{Kind: "direct", Purpose: "核对该物理接入口的授权会话和认证方法，无会话时保留未知", Operation: "netops.access.check", Dimension: "access_sessions", NeedsPort: true}
	case "iface.edge", "iface.vlan1":
		return RuntimeReview{Kind: "auxiliary", Purpose: "仅辅助核对物理端口管理和链路状态，边缘角色和 VLAN 需另验", Operation: "netops.port.check", Dimension: "interfaces", NeedsPort: true}
	default:
		return RuntimeReview{Kind: "manual", Purpose: "请按规则在相关业务系统或设备上独立核验"}
	}
}
