// Package repairvendor turns typed baseline repair intents into native configuration steps.
package repairvendor

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/change"

	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/remediate"
)

var (
	identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	portName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*[0-9]+(/[0-9]+){1,4}$`)
	versioned  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

func platform(name string) string {
	switch strings.ToLower(name) {
	case "h3c", "comware", "hp_comware":
		return "comware"
	case "cisco_nxos", "nxos":
		return "nxos"
	case "cisco_ios", "cisco_xe", "ios":
		return "ios"
	case "palo_alto", "panos":
		return "panos"
	case "radware", "alteon":
		return "alteon"
	case "hillstone":
		return "hillstone"
	case "h3c_wireless", "comware-wlan":
		return "comware-wlan"
	default:
		return ""
	}
}

func scriptCapability(name string, rule assess.RuleID) remediate.Status {
	p := platform(name)
	if p == "" {
		return remediate.Blocked
	}
	switch rule {
	case "ntp.servers", "logging.hosts":
		if p == "alteon" {
			return remediate.Manual
		}
		return remediate.Ready
	case "aaa.servers":
		if p == "comware" {
			return remediate.Ready
		}
	case "nac.ports":
		if p == "comware" || p == "nxos" || p == "ios" {
			return remediate.Ready
		}
		return remediate.NotApplicable
	case "line.vty_ssh_only", "aaa.login_remote", "aaa.login_fallback", "service.ssh_acl", "snmp.write_community", "snmp.community_acl", "snmp.default_community":
		if p == "comware" || p == "ios" {
			return remediate.Ready
		}
	}
	return remediate.Blocked
}

// Render produces immutable review steps from a freshly extracted posture and resolved policy.
func Render(in remediate.RenderInput) remediate.RenderResult {
	result := renderScript(in)
	if result.Status != remediate.Ready {
		return result
	}
	proof := qualifications().match(in.Device.Device, in.Posture.Version, in.Rules, result.Stages)
	if proof == "" {
		result.Status = remediate.Manual
		result.Reason = "write_not_qualified"
	}
	result.Qualification = proof
	return result
}

func renderScript(in remediate.RenderInput) remediate.RenderResult {
	if len(in.Rules) == 0 || in.Posture == nil || in.Posture.Config == nil {
		return blocked("缺少可重放的原始配置")
	}
	id := in.Rules[0]
	p := devicePlatform(in.Device.Device)
	if p == "" {
		return blocked("设备写入方言尚未验证")
	}
	dialect := p
	if p == "comware-wlan" {
		dialect = "comware"
	}
	if dialect != in.Device.Vendor || dialect != in.Posture.Config.Dialect().Name {
		return blocked("清单平台与配置方言不一致")
	}
	status := scriptCapability(p, id)
	switch status {
	case remediate.Manual, remediate.Ready:
	// Continue to per-device evidence.
	case remediate.NotApplicable:
		return remediate.RenderResult{Status: status, Reason: "设备类型不适用"}
	case remediate.Blocked:
		return remediate.RenderResult{Status: remediate.Blocked, ManualDesign: true, Reason: "此平台和检查项尚无经过验证的原生命令"}
	}
	if !profileKnown(in, dialect) {
		return blocked("软件版本缺少相应原生写入语法的证据")
	}
	switch id {
	case "ntp.servers", "logging.hosts":
		return monitoring(in, dialect)
	case "nac.ports":
		return wired(in, p)
	default:
		return bindSourceACL(in, management(in, p))
	}
}

func needInput(code, reason string) remediate.RenderResult {
	return remediate.RenderResult{Status: remediate.Blocked, InputRequired: code, Reason: reason}
}

func blocked(reason string) remediate.RenderResult {
	return remediate.RenderResult{Status: remediate.Blocked, Reason: reason}
}
func steps(stages ...remediate.Stage) remediate.RenderResult {
	return remediate.RenderResult{Status: remediate.Ready, Stages: stages}
}
func commands(lines ...string) []change.Command {
	out := make([]change.Command, 0, len(lines))
	for _, line := range lines {
		out = append(out, change.Command{Text: line})
	}
	return out
}

func source(in remediate.RenderInput, line int) token.Words {
	l, ok := in.Posture.Config.Content().Line(line)
	if !ok {
		return nil
	}
	return token.Split(l.Text)
}

func ipv4(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && host != "255.255.255.255"
}

// ScriptContext gives an operator the entry/exit and persistence context of
// the native commands exported for this inventory platform.
func ScriptContext(name string) string {
	switch platform(name) {
	case "comware", "comware-wlan":
		return "从用户视图执行 system-view。每个阶段从系统视图开始，使用 return 退出。完成配置和业务验证后保存。"
	case "ios", "nxos":
		return "从特权模式执行 configure terminal。每个阶段从全局配置模式开始，使用 end 退出。验证后将运行配置保存到启动配置。"
	case "hillstone":
		return "从特权模式执行 configure。每个阶段从全局配置模式开始，使用 end 退出，复验后保存配置。"
	case "panos":
		return "从操作模式执行 configure。在持有配置锁和提交锁且候选差异仅属于本计划时分阶段提交，检查提交回执并用 exit 返回操作模式。"
	case "alteon":
		return "从主菜单执行导出的绝对路径。先检查待应用差异及 HA 主备状态，分阶段 apply，业务验证后 save。"
	default:
		return "该库存平台缺少经过验证的写入上下文。"
	}
}

func profileKnown(in remediate.RenderInput, p string) bool {
	ver := in.Posture.Version
	if ver == "" {
		ver = in.Device.Device.Version
	}
	switch p {
	case "comware":
		return strings.HasPrefix(ver, "7.") || (strings.HasPrefix(ver, "5.") && (in.Rules[0] == "ntp.servers" || in.Rules[0] == "logging.hosts"))
	case "nxos":
		return strings.HasPrefix(ver, "7.") || strings.HasPrefix(ver, "9.") || strings.HasPrefix(ver, "10.")
	case "ios":
		return strings.HasPrefix(ver, "17.")
	case "hillstone":
		return strings.HasPrefix(ver, "5.5")
	default:
		return true
	}
}
