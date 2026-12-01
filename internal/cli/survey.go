package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/survey"
)

func (a *app) surveyCmd() *cobra.Command {
	var quorum float64
	var draft string
	cmd := &cobra.Command{Use: "survey", Short: shortSurvey, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := survey.ValidateQuorum(quorum); err != nil {
				return err
			}
			if draft == "-" && a.json {
				return errors.New(errQuorumDraft)
			}
			xs, selected, err := a.extract(cmd.Context())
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
			if draft != "" {
				if err := a.writeDraft(cmd, draft, s); err != nil {
					return err
				}
				if draft == "-" {
					return completion
				}
			}
			if err := a.writeObserved(cmd, struct {
				survey.Survey
				inventory
			}{s, selected}, selected.Targets); err != nil {
				return err
			}
			if !a.json {
				err = renderSurvey(cmd.OutOrStdout(), s)
			}
			if err != nil {
				return err
			}
			return completion
		},
	}
	cmd.Flags().Float64Var(&quorum, "quorum", 0.6, flagQuorum)
	cmd.Flags().StringVar(&draft, "draft", "", flagDraft)
	return cmd
}

func (a *app) writeDraft(cmd *cobra.Command, path string, s survey.Survey) error {
	body, err := s.Draft()
	if err != nil {
		return err
	}
	if path == "-" {
		_, err = cmd.OutOrStdout().Write(body)
		return runError(err)
	}
	if err := a.env.WriteFile(path, body); err != nil {
		return runError(err)
	}
	_, err = fmt.Fprintf(cmd.ErrOrStderr(), textDraftSaved, term.SingleLine(path))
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
