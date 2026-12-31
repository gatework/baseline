package cli

import (
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/patrol"
)

func recordCoverage(r *patrol.Report, rows []assess.Observation, now time.Time, ttl time.Duration) {
	r.Checked = len(rows)
	r.CheckCounts = make(map[string]int)
	r.Coverage = map[string]int{"applicable": 0, "verified": 0, "noncompliant": 0, "needs_review": 0}
	for _, row := range rows {
		r.CheckCounts[row.Status]++
		if row.ObservedAt.After(r.ObservedAt) && !row.ObservedAt.After(now) {
			r.ObservedAt = row.ObservedAt
		}
		if excludedDecision(row.Status) {
			r.Coverage[row.Status]++
			continue
		}
		r.Coverage["applicable"]++
		switch row.Status {
		case "pass", "fail":
			if gap := observationGap(row, now, ttl); gap != "" {
				// Compare omits unchanged passes, so record their gaps here.
				if row.Status == "pass" {
					r.Gaps = append(r.Gaps, gap)
				}
				r.Coverage["needs_review"]++
				continue
			}
			r.Coverage["verified"]++
			if row.Status == "fail" {
				r.Coverage["noncompliant"]++
			}
		case "error", "incomplete", "parse_failed":
			r.Coverage[row.Status]++
			r.Coverage["needs_review"]++
		default:
			r.Coverage["needs_review"]++
		}
	}
	if len(rows) > 0 && r.Coverage["applicable"] == 0 {
		r.Gaps = append(r.Gaps, "no_applicable_checks")
	}
}

// Guidance never invokes a command or consumes an unbound deployment flag.
func verifyBaseline(rule string) []string {
	family, _, _ := strings.Cut(rule, ".")
	switch family {
	case "ntp", "clock":
		return []string{"核对同设备、VRF、源接口及预期时间源的同步状态。", "核对整改后同目标的时间服务验证记录和实际偏差是否达标。"}
	case "logging":
		return []string{"核对日志目标、源接口和发送状态。", "在目标接收端复核整改后该设备的日志记录及到达时间。"}
	case "snmp":
		return []string{"核对受管设备、管理视图及允许的监控源。", "核验整改后指定监控源的轮询回执和预期指标。"}
	case "service", "line", "account":
		return []string{"核对对应管理服务、授权访问源和访问控制范围。", "核对整改后独立管理会话的登录和预期权限验证记录。"}
	case "aaa", "nac":
		return []string{"核对认证服务组、接入接口及服务器运行状态。", "核对整改后同一试点终端或账号的认证与授权回执。"}
	}
	return []string{"核对相同对象、相同规则的配置与运行状态。", "核对变更后同一业务目标的验证记录、判定条件和执行时间。"}
}
