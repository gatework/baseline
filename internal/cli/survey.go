package cli

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/survey"
)

type surveyResult struct {
	selectedInventory
	Survey    survey.Survey `json:"survey"`
	Draft     string        `json:"draft,omitempty"`
	DraftFile string        `json:"draft_file,omitempty"`
}

func (a *app) surveyCmd() *cobra.Command {
	var quorum float64
	var draft string
	cmd := &cobra.Command{Use: "survey", Short: shortSurvey, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := survey.ValidateQuorum(quorum); err != nil {
				return err
			}
			xs, selected, err := a.extract(cmd)
			if err != nil {
				return err
			}
			samples := make([]survey.Sample, 0, len(xs))
			for _, x := range xs {
				samples = append(samples, survey.Sample{Device: x.Device, Vendor: x.Vendor, Posture: x.Extraction.Posture, Coverage: x.Extraction.Coverage})
			}
			s, err := survey.Build(samples, quorum)
			if err != nil {
				return err
			}
			var completion error
			if slices.ContainsFunc(selected.Targets, func(r receipt) bool { return r.Error != "" }) ||
				slices.ContainsFunc(s.Distributions, func(d survey.Distribution) bool { return d.Unknown > 0 }) {
				completion = errIncomplete
			}
			if draft != "" && selected.Source.Available == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "没有可用的配置备份，跳过策略草案。")
				if draft == "-" && !a.json {
					return errIncomplete
				}
				draft = ""
			}
			if err := a.outputSurvey(cmd, s, selected, draft); err != nil {
				return err
			}
			return completion
		},
	}
	cmd.Flags().Float64Var(&quorum, "quorum", 0.6, flagQuorum)
	cmd.Flags().StringVar(&draft, "draft", "", flagDraft)
	return cmd
}

func (a *app) outputSurvey(cmd *cobra.Command, s survey.Survey, selected selectedInventory, path string) error {
	result := surveyResult{selectedInventory: selected, Survey: s}
	if path != "" {
		body, err := s.Draft()
		if err != nil {
			return err
		}
		switch {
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
	if err := a.writeObserved(cmd, result, selected.Targets); err != nil || a.json {
		return err
	}
	return renderSurvey(cmd.OutOrStdout(), s)
}

func (a *app) writeDraft(cmd *cobra.Command, path string, body []byte) error {
	if err := a.env.WriteFile(path, body); err != nil {
		return runError(err)
	}
	_, err := fmt.Fprintf(cmd.ErrOrStderr(), textDraftSaved, term.SingleLine(path))
	return runError(err)
}

func renderSurvey(out io.Writer, s survey.Survey) error {
	b := bufio.NewWriter(out)
	for _, d := range s.Distributions {
		consensus := textNoConsensus
		switch {
		case d.Tied:
			consensus = textTied
		case d.Reached:
			consensus = d.Consensus
		}
		fmt.Fprintf(b, textDistTitle, d.Check, term.SingleLine(d.Scope), d.Eligible, d.Observed, d.Mixed, d.Absent, d.Unknown, d.Unsupported, term.SingleLine(consensus), d.Share*100)
		for _, v := range d.Values[:min(len(d.Values), 5)] {
			fmt.Fprintf(b, textDistRow, v.Count, term.SingleLine(v.Value), term.SingleLine(strings.Join(v.Devices, ", ")))
		}
	}
	return runError(b.Flush())
}
