package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
)

// StandardShow groups equivalent public requirements without exposing inventory.
type StandardShow struct {
	Environment    string                `json:"environment"`
	StandardDigest evidence.Digest       `json:"standard_sha256"`
	Devices        int                   `json:"devices"`
	Total          int                   `json:"total"`
	Requirements   []standardRequirement `json:"requirements"`
}

type standardRequirement struct {
	Group       int                `json:"group"`
	Check       string             `json:"check"`
	Devices     int                `json:"devices"`
	Requirement report.Requirement `json:"requirement"`
	Parameters  string             `json:"local_parameters,omitempty"`
}

// StandardSuggestions contains recommendation references, not configuration fragments.
type StandardSuggestions struct {
	Environment     string               `json:"environment"`
	StandardDigest  evidence.Digest      `json:"standard_sha256"`
	Snapshot        string               `json:"snapshot_id"`
	Devices         int                  `json:"devices"`
	MinSamples      int                  `json:"min_samples"`
	Quorum          float64              `json:"quorum"`
	Exact           bool                 `json:"exact_endpoints"`
	Recommendations []standardSuggestion `json:"recommendations"`
}

type standardSuggestion struct {
	NotApplicable int             `json:"not_applicable"`
	Unsupported   int             `json:"unsupported"`
	Check         string          `json:"check"`
	Parameter     string          `json:"parameter"`
	Eligible      int             `json:"eligible"`
	Unknown       int             `json:"unknown"`
	Support       int             `json:"support"`
	Share         float64         `json:"share"`
	Reached       bool            `json:"reached"`
	Reason        string          `json:"reason,omitempty"`
	Reference     evidence.Digest `json:"recommendation_sha256,omitempty"`
	Value         string          `json:"local_value,omitempty"`
}

// StandardPreview binds an explicit review to the selected evidence and policy.
type StandardPreview struct {
	Before          *previousRequirements `json:"local_previous,omitempty"`
	Environment     string                `json:"environment"`
	Snapshot        string                `json:"snapshot_id"`
	Check           string                `json:"check"`
	Devices         int                   `json:"devices"`
	StandardDigest  evidence.Digest       `json:"standard_sha256"`
	CandidateDigest evidence.Digest       `json:"candidate_sha256"`
	PreviewDigest   evidence.Digest       `json:"preview_sha256"`
	Impact          PolicyImpact          `json:"impact"`
	PlansReviewed   bool                  `json:"plans_reviewed"`
	Name            string                `json:"name,omitempty"`
	Scope           string                `json:"local_scope,omitempty"`
	Change          string                `json:"local_change,omitempty"`
	SavedBy         string                `json:"saved_by,omitempty"`
	SavedAt         time.Time             `json:"saved_at,omitzero"`
}

// StandardPublication is a local policy document receipt, never a device change.
type StandardPublication struct {
	Environment string          `json:"environment"`
	Name        string          `json:"name"`
	Ticket      string          `json:"ticket"`
	Rollback    bool            `json:"rollback"`
	Previous    evidence.Digest `json:"previous_sha256"`
	Current     evidence.Digest `json:"standard_sha256"`
	Actor       string          `json:"actor,omitempty"`
	EffectiveAt time.Time       `json:"effective_at,omitzero"`
}

type standardOptions struct {
	standardEdit
	name, confirm, ticket, from string
	rollback, saved             bool
	page                        checkOptions
}

// standardEdit is the replayable intent saved privately under the environment.
// Keep the formal document and its sensitive parameters out of this record.
type standardEdit struct {
	Environment    string          `json:"environment"`
	Snapshot       string          `json:"snapshot"`
	Scope          string          `json:"scope"`
	Check          string          `json:"check"`
	Params         string          `json:"params,omitempty"`
	Recommendation string          `json:"recommendation,omitempty"`
	Quorum         float64         `json:"quorum"`
	MinSamples     int             `json:"min_samples"`
	Exact          bool            `json:"exact_endpoints"`
	Waiver         string          `json:"waiver,omitempty"`
	Owner          string          `json:"owner,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	Expires        string          `json:"expires,omitempty"`
	ReviewPlans    []string        `json:"review_plans,omitempty"`
	From           string          `json:"from,omitempty"`
	FromPreview    evidence.Digest `json:"from_preview,omitempty"`
}

func (a *app) standardCmd() *cobra.Command {
	root := &cobra.Command{Use: "standard", Short: "查看正式标准、提取建议并在固定快照上试算局部调整"}
	root.AddCommand(a.standardAction("show", "按设备范围查看当前生效的要求"),
		a.standardAction("suggest", "从固定快照中统计候选值并生成建议引用"),
		a.standardAction("preview", "比较局部调整前后的要求，不保存或发布"),
		a.standardAction("save", "确认试算摘要后保存一份新候选，正式标准保持不变"))
	if a.localStandards() {
		root.AddCommand(a.standardAction("history", "在本机查看候选、发布与回退记录及工单"))
		root.AddCommand(a.standardAction("publish", "凭工单和确认摘要发布或回退本机正式标准"))
	}
	return root
}

func (a *app) localStandards() bool {
	return !a.env.linked && a.env.OperatorEnvironment == ""
}

func (a *app) standardAction(name, short string) *cobra.Command {
	var o standardOptions
	cmd := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runStandard(cmd, o)
		}}
	a.standardFlags(cmd, name, &o)
	return cmd
}

func (a *app) runStandard(cmd *cobra.Command, o standardOptions) error {
	name := cmd.Name()
	if a.read.Live || a.policy != "" || a.envFile != "" || a.noSettings || a.config != "" {
		return usageError("standard 只使用当前环境正式设置和离线证据，请去掉 --live、--policy、--env-file、--no-settings 和 --settings")
	}
	if name == "publish" {
		return a.publishStandard(cmd, o)
	}
	if name == "history" {
		return a.standardHistory(cmd, o)
	}
	filter, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	if name == "show" && cmd.Flags().Changed("name") {
		return a.reviewStandard(cmd, o)
	}
	if name == "show" {
		if o.saved {
			return usageError(textStandardSavedName)
		}
		if cmd.Flags().Changed("offset") || cmd.Flags().Changed("layer-offset") || cmd.Flags().Changed("revision") || cmd.Flags().Changed("limit") {
			return usageError("仅在审阅候选 --name 时支持试算续页")
		}
		return a.showStandard(cmd, filter, o.Check)
	}
	if cmd.Flags().Changed("from") {
		return a.recalculateStandard(cmd, o)
	}
	o.Snapshot = a.snapshotID
	if err := ncli.ValidateSnapshotID(o.Snapshot); err != nil {
		return err
	}
	if o.MinSamples < 1 || survey.ValidateQuorum(o.Quorum) != nil {
		return usageError("--min-samples 必须至少为 1，--quorum 应大于 0 且不超过 1")
	}
	o.Scope = filter.String()
	if name == "suggest" {
		return a.suggestStandard(cmd, filter, o.standardEdit)
	}
	return a.previewStandard(cmd, o, nil)
}

func (a *app) standardFlags(cmd *cobra.Command, name string, o *standardOptions) {
	f := cmd.Flags()
	o.page.limit = 20
	if name == "history" {
		f.IntVar(&o.page.limit, "limit", 20, "每页记录数（1–100）")
		f.IntVar(&o.page.offset, "offset", 0, "跳过的记录数")
		return
	}
	if name == "preview" || name == "show" && a.localStandards() {
		f.IntVar(&o.page.limit, "limit", 20, "试算对象每页条数（1–100）")
		f.IntVar(&o.page.offset, "offset", 0, "试算对象续页起点")
		f.IntVar(&o.page.layerOffset, "layer-offset", 0, "策略层续页起点，与对象分开")
		f.StringVar(&o.page.revision, "revision", "", "试算续页时传入首轮的 impact.revision")
	}
	if name == "show" && a.localStandards() {
		f.StringVar(&o.name, "name", "", "本机审阅候选，发布后可回看变更内容、工单和回退记录")
		f.BoolVar(&o.saved, "saved", false, flagStandardSaved)
	}
	if name != "publish" {
		f.StringVar(&o.Check, "check", "", "一个检查项 ID，如 ntp.servers")
	}
	if name == "suggest" || name == "preview" || name == "save" {
		f.Float64Var(&o.Quorum, "quorum", 0.6, flagQuorum)
		f.IntVar(&o.MinSamples, "min-samples", survey.DefaultMinSamples, "支持同一设置的最少独立设备数")
		f.BoolVar(&o.Exact, "exact-endpoints", false, "按完整端点调查 NTP 和日志服务")
	}
	if name == "preview" || name == "save" {
		f.StringVar(&o.Params, "params", "", "只修改指定参数的 JSON 对象，范围限单个 site= 或 id=")
		f.StringVar(&o.Recommendation, "recommendation", "", "同一范围的建议摘要，替代 --params")
		if a.localStandards() {
			f.StringVar(&o.from, "from", "", flagRecalculateDraft)
			f.StringSliceVar(&o.ReviewPlans, "review-plan", nil, flagStandardPlanReview)
			f.StringVar(&o.Waiver, "waiver", "", "续期的现有单条豁免 ID")
			f.StringVar(&o.Owner, "owner", "", "豁免责任人")
			f.StringVar(&o.Reason, "reason", "", "续期理由")
			f.StringVar(&o.Expires, "expires", "", "新的到期日 YYYY-MM-DD")
		}
		cmd.Example = fmt.Sprintf("  "+cliPrefix()+" standard %s --snapshot ID --select site=LAB1 --check ntp.servers --params '{\"servers\":[\"192.0.2.10\",\"192.0.2.11\"]}'", name)
	}
	if name == "save" || name == "publish" {
		f.StringVar(&o.name, "name", "", "当前环境内唯一的候选名称")
		f.StringVar(&o.confirm, "confirm", "", "保存时确认试算摘要，发布时确认候选摘要，回退时确认原标准摘要")
	}
	if name == "save" {
		cmd.Example += " --name ntp-lab --confirm PREVIEW_SHA"
	}
	if name == "publish" {
		f.StringVar(&o.ticket, "ticket", "", "审批工单编号")
		f.BoolVar(&o.rollback, "rollback", false, "恢复这次发布前保留的原文件")
	}
}

// ResultStatus preserves partial evidence for linked preview callers.
func (p StandardPreview) ResultStatus() string {
	if p.Impact.Partial {
		return "partial"
	}
	return "ok"
}

// ResultStatus marks advice with unknown observations as partial.
func (s StandardSuggestions) ResultStatus() string {
	for _, r := range s.Recommendations {
		if r.Unknown > 0 {
			return "partial"
		}
	}
	return "ok"
}

func (o standardOptions) pageImpact(impact *PolicyImpact) error {
	p := o.page
	if p.limit < 1 || p.limit > 100 || p.offset < 0 || p.layerOffset < 0 || p.offset > 0 && p.layerOffset > 0 {
		return usageError("试算对象每页 1–100 条，层和对象须分别使用非负起点续页")
	}
	more := p.offset > 0 || p.layerOffset > 0
	if more && !evidence.Digest(p.revision).Valid() || !more && p.revision != "" {
		return usageError("试算续页需要首轮返回的 --revision")
	}
	return impact.page(p)
}
