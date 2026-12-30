package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/survey"
)

type surveyResult struct {
	selectedInventory
	Survey       survey.Survey `json:"survey"`
	Draft        string        `json:"draft,omitempty"`
	DraftFile    string        `json:"draft_file,omitempty"`
	DraftSkipped string        `json:"draft_skipped,omitempty"`
	DraftNotice  string        `json:"draft_notice,omitempty"`
}

func (a *app) surveyCmd() *cobra.Command {
	var quorum float64
	var draft string
	var opts survey.Options
	cmd := &cobra.Command{Use: "survey", Short: shortSurvey, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := survey.ValidateQuorum(quorum); err != nil {
				return err
			}
			if opts.MinSamples < 1 {
				return usageError("--min-samples 必须至少为 1")
			}
			if draft != "" && (a.policy != "" || a.noSettings || a.config != "") {
				return usageError("生成草案时须保留环境正式策略，请移除 --policy、--no-settings 和 --settings")
			}
			rows, selected, err := extractRows(cmd, a, func(x workflow.Extracted) survey.Observation {
				return opts.Measure(survey.Sample{
					Device: x.Device, Vendor: x.Vendor, Posture: x.Extraction.Posture, Coverage: x.Extraction.Coverage,
					RecommendationEligible: x.Error == "" && x.Source.RecommendationEligible(x.AssessedAt),
				})
			})
			if err != nil {
				return err
			}
			s, err := opts.BuildObservations(rows, quorum)
			if err != nil {
				return err
			}
			var completion error
			if slices.ContainsFunc(selected.Targets, func(r receipt) bool { return r.Error != "" }) ||
				slices.ContainsFunc(s.Distributions, func(d survey.Distribution) bool { return d.Unknown > 0 }) {
				completion = errIncomplete
			}
			if err := a.outputSurvey(cmd, s, selected, draft); err != nil {
				return err
			}
			return completion
		},
	}
	cmd.Flags().Float64Var(&quorum, "quorum", 0.6, flagQuorum)
	cmd.Flags().IntVar(&opts.MinSamples, "min-samples", survey.DefaultMinSamples, "每个范围内支持同一设置的最少独立设备数")
	cmd.Flags().BoolVar(&opts.ExactEndpoints, "exact-endpoints", false, "按完整端点调查 NTP 和日志服务，包括端口、VRF 与生效来源")
	cmd.Flags().StringVar(&draft, "draft", "", flagDraft+"，文件仅允许新建")
	return cmd
}

func (a *app) outputSurvey(cmd *cobra.Command, s survey.Survey, selected selectedInventory, path string) error {
	result := surveyResult{selectedInventory: selected, Survey: s}
	if path != "" {
		body, err := a.surveyDraft(cmd.Context(), s, selected.Targets)
		if err != nil {
			return err
		}
		if len(body) > 0 {
			result.DraftNotice = textDraftScope
			body = append([]byte("# "+textDraftScope+"\n"), body...)
			if !a.json && path != "-" {
				fmt.Fprintln(cmd.ErrOrStderr(), textDraftScope)
			}
		}
		switch {
		case len(body) == 0:
			result.DraftSkipped = "no_recommendations"
			if !a.json {
				fmt.Fprintln(cmd.ErrOrStderr(), "没有达到推荐条件的设置，跳过策略草案。请核对有效样本、证据覆盖和共识比例。")
				if path == "-" {
					return errIncomplete
				}
			}
		case path != "-":
			result.DraftFile = path
			if err := a.writeDraft(cmd, path, body); err != nil {
				return err
			}
		case a.json:
			result.Draft = string(body)
		default:
			_, err := cmd.OutOrStdout().Write(body)
			return runError(err)
		}
	}
	if err := a.writeObserved(cmd, result, selected.Targets); err != nil {
		return err
	}
	if !a.json {
		if err := renderSurvey(cmd.OutOrStdout(), s); err != nil {
			return err
		}
	}
	if result.DraftSkipped != "" {
		return errIncomplete
	}
	return nil
}

// Resolve minima using the policy frozen before extraction. The draft
// must not import other formal values, including sensitive deny lists.
func (a *app) surveyDraft(ctx context.Context, s survey.Survey, targets []receipt) ([]byte, error) {
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return nil, err
	}
	pol, err := cfg.CompiledPolicy(ctx)
	if err != nil {
		return nil, err
	}
	cat, err := cfg.CheckCatalog(ctx)
	if err != nil {
		return nil, err
	}
	known, now := cat.IDs(), a.env.Now()
	floors := []survey.Minimum{}
	for i := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		d := targets[i].Device
		resolved, err := pol.Resolve(d, now, known)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", policy.ErrInvalid, err)
		}
		for id, r := range resolved.Policy.Rules {
			raw, ok := r.Params["min"]
			if !ok {
				continue
			}
			count, err := strconv.Atoi(fmt.Sprint(raw))
			if err != nil || count < 0 {
				return nil, fmt.Errorf("%w: %s.min", policy.ErrInvalid, id)
			}
			floors = append(floors, survey.Minimum{DeviceID: d.ID, Check: string(id), Count: count})
		}
	}
	body, err := s.DraftWithMinimums(floors)
	if err != nil || len(body) == 0 {
		return body, err
	}
	draft, err := policy.Decode(body)
	if err != nil {
		return nil, err
	}
	if err := draft.ValidateParameters(cat.Metas()); err != nil {
		return nil, err
	}
	return body, nil
}

func (a *app) writeDraft(cmd *cobra.Command, path string, body []byte) error {
	if err := a.env.WriteFile(path, body); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return runError(fmt.Errorf("草案目标已存在，请另选新文件名: %w", err))
		}
		return runError(err)
	}
	_, err := fmt.Fprintf(cmd.ErrOrStderr(), textDraftSaved, term.SingleLine(path))
	return runError(err)
}

func renderSurvey(out io.Writer, s survey.Survey) error {
	b := bufio.NewWriter(out)
	fmt.Fprintf(b, "推荐条件  至少 %d 台独立设备支持同一设置，且占适用设备的 %.1f%% 或以上\n", s.MinSamples, s.Quorum*100)
	if s.ExactEndpoints {
		fmt.Fprintln(b, "NTP 和日志按完整端点统计，包含端口、VRF 与生效来源。")
	}
	for _, d := range s.Distributions {
		consensus := textNoConsensus
		switch {
		case d.Tied:
			consensus = textTied
		case d.Reached:
			consensus = d.Consensus
		case d.Reason == "insufficient_samples":
			consensus = fmt.Sprintf("支持设备不足（%d/%d）", d.Support, s.MinSamples)
		case d.Reason == "below_quorum":
			consensus = "支持比例不足"
		case d.Reason == "no_votes":
			consensus = "无有效投票"
		}
		fmt.Fprintf(
			b, textDistTitle, d.Check, term.SingleLine(d.Scope),
			d.Eligible, d.Observed, d.Mixed, d.Absent, d.Unknown, d.Unsupported,
			term.SingleLine(consensus), d.Share*100,
		)
		renderSurveyValues(b, d.Values)
		if len(d.ReferenceValues) > 0 {
			fmt.Fprintln(b, textReferenceValues)
			renderSurveyValues(b, d.ReferenceValues)
		}
	}
	return runError(b.Flush())
}

func renderSurveyValues(b *bufio.Writer, values []survey.Value) {
	for _, v := range values[:min(len(values), 5)] {
		fmt.Fprintf(b, textDistRow, v.Count, term.SingleLine(v.Value), term.SingleLine(strings.Join(v.Devices, ", ")))
	}
}
