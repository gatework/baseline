package cli

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
)

// Keep the two identifiers within the unified inspector's input contract.
var runtimePin = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$`)
var inspectionPort = regexp.MustCompile(`^[A-Za-z][A-Za-z-]*[0-9]+([./:-][0-9]+)*$`)

type runtimeCounts struct {
	Ready   int `json:"ready"`
	Blocked int `json:"blocked"`
	Manual  int `json:"manual"`
}

type runtimeFollowup struct {
	issues.RuntimeReview
	Status string                   `json:"status"`
	Inputs []string                 `json:"required_inputs,omitempty"`
	Window *bootstrap.RuntimeWindow `json:"runtime_evidence,omitempty"`
	// Only the authorized local terminal may display an actual port name.
	command string
}

// Build once per rechecked device. Never let a second configuration alias
// silently replace the first port with the same canonical name.
type reviewPorts map[string]*baseline.Interface

func (ports *reviewPorts) lookup(model *baseline.Posture, port, rule string) string {
	if model == nil || !issues.RuntimeFor(rule).NeedsPort {
		return ""
	}
	names := profiles.Interfaces()
	if *ports == nil {
		index := make(reviewPorts, len(model.Interfaces))
		for i := range model.Interfaces {
			p := &model.Interfaces[i]
			key := names.Key(p.Name)
			if _, duplicate := index[key]; duplicate {
				index[key] = nil
				continue
			}
			index[key] = p
		}
		*ports = index
	}
	p := (*ports)[names.Key(port)]
	if p == nil || p.Kind != baseline.InterfacePhysical || len(p.Name) > 64 || !inspectionPort.MatchString(p.Name) {
		return ""
	}
	if rule == "nac.ports" && (model.NAC.Wired != baseline.WiredSwitch || p.Member || p.Link.Kind != "" ||
		(p.Mode != baseline.PortAccess && p.Mode != baseline.PortHybrid) || model.NAC.Dot1xUnknown || p.Control == "" || p.Control == baseline.ControlUnknown) {
		return ""
	}
	return p.Name
}

func (r *shiftRow) planRuntime(p handoffProof) {
	review := issues.RuntimeFor(r.Rule)
	if review.NeedsPort && p.port == "" {
		review = issues.RuntimeReview{Kind: "manual", Purpose: "请人工核对端口类型和对象映射，当前配置无法唯一定位支持的物理口"}
	}
	r.Review = &runtimeFollowup{RuntimeReview: review, Status: "manual"}
	if review.Operation == "" {
		r.Next = "manual_review"
		return
	}
	r.Next = "select_runtime"
	r.Review.Status = "needs_evidence"
	r.Review.Inputs = []string{"runtime_id"}
	if !p.collected {
		r.Review.Inputs = []string{"configuration_id", "runtime_id"}
	}
}

// A pair is only a handoff to a dedicated offline inspector. The optional
// read has no authority to alter any configuration verification receipt.
func (a *app) prepareRuntime(ctx context.Context, o handoffOptions, h bootstrap.History, at time.Time, s *shiftResult, proofs map[string]handoffProof) error {
	counts := new(runtimeCounts)
	s.Runtime = counts
	rows := make(map[bootstrap.RuntimeTarget][]*shiftRow)
	for i := range s.all {
		r := &s.all[i]
		if r.Review == nil {
			continue
		}
		if r.Review.Operation == "" {
			counts.Manual++
			continue
		}
		p := proofs[r.Finding]
		target := bootstrap.RuntimeTarget{Key: r.Device, Dimension: evidence.Dimension(r.Review.Dimension), ObservedAt: r.Observed, Digest: p.digest}
		rows[target] = append(rows[target], r)
	}
	if len(rows) == 0 {
		s.Partial = true
		return ctx.Err()
	}
	targets := slices.Collect(maps.Keys(rows))
	sel := bootstrap.RuntimeSelection{Layout: a.runtimeEnv(), At: at, Configuration: o.batch, Runtime: o.runtime}
	windows, err := h.RuntimePairs(ctx, sel, targets)
	if err != nil {
		return err
	}
	for target, group := range rows {
		w, ok := windows[target]
		if !ok || w.Reason == "" && len(w.Evidence) == 0 {
			w.Reason = "member_unavailable"
		}
		for _, r := range group {
			r.Review.Window = &w
			if w.Reason != "" {
				s.Partial = true
				counts.Blocked++
				r.Next = "review_runtime_gap"
				r.Review.Status = "blocked"
				continue
			}
			counts.Ready++
			r.Review.Inputs = nil
			r.Review.Status = "ready"
			r.Next = "verify_runtime"
			action := strings.TrimSuffix(strings.TrimPrefix(r.Review.Operation, "netops."), ".check")
			args := []string{"netops", action + "-check", "--environment", h.Environment, "--device-key", r.Device, "--configuration-id", o.batch, "--runtime-id", o.runtime}
			if r.Review.NeedsPort {
				args = append(args, "--port", proofs[r.Finding].port)
			}
			r.Review.command = term.ShellCommand(args)
		}
	}
	return ctx.Err()
}

func (f *runtimeFollowup) describe(out *strings.Builder) {
	fmt.Fprintln(out, "    "+f.Purpose)
	switch f.Status {
	case "ready":
		fmt.Fprintln(out, "    离线联查  "+f.command)
	case "needs_evidence":
		if len(f.Inputs) > 1 {
			fmt.Fprintln(out, "    快照只能复验配置。请改用独立的 --collection-id 与 --runtime-id 配对。")
		} else {
			fmt.Fprintln(out, "    请在原交接命令中指定同设备 SWTele 批次 --runtime-id。")
		}
	case "blocked":
		fmt.Fprintln(out, "    "+runtimeReason(f.Window.Reason))
	}
}

func runtimeReason(code string) string {
	switch code {
	case "identity_unverified", "configuration_changed":
		return "请核对设备清单、配置批次和原复验记录。"
	case "before_recheck":
		return "运行观测早于配置复验，请更换运行批次。"
	case "observation_time_skew":
		return "各观测时间跨度超过五分钟，请重新配对。"
	case "change_pending", "change_invalidated":
		return "存在未完成或时间更晚的变更，请确认完成后选择新批次。"
	case "stale_evidence", "time_unverified":
		return "观测时间存疑或已过期，请检查两份批次的有效期。"
	default:
		return "请确认运行批次包含该设备、对应维度和完整的独立采集回执。"
	}
}
