package cli

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/netops/assess"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func (a *app) repairRecheck() *cobra.Command {
	var path string
	var opt checkOptions
	cmd := &cobra.Command{Use: "recheck", Short: shortRecheck, Args: cobra.NoArgs}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if path == "" {
			return errors.New(errRecheckReport)
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return err
		}
		ids, err := a.checkIDs(cmd.Context(), opt)
		if err != nil {
			return err
		}
		saved, ids, err := reviewedScope(path, ids)
		if err != nil {
			return err
		}
		saved.Devices = slices.DeleteFunc(saved.Devices, func(d report.Device) bool {
			return !sel.Match(d.Device) || !slices.ContainsFunc(d.Results, func(r report.Result) bool { return r.Open() && slices.Contains(ids, r.Finding.Rule) })
		})
		saved.Checks = slices.DeleteFunc(saved.Checks, func(c report.Check) bool { return !slices.Contains(ids, c.ID) })
		rows, err := a.recheckRows(cmd, opt, *saved, ids)
		if err != nil {
			return err
		}
		if a.json {
			if err := writeResult(cmd, rows); err != nil {
				return err
			}
		} else {
			for _, r := range rows {
				fmt.Fprintln(cmd.OutOrStdout(), term.SingleLine(r.Device), term.SingleLine(string(r.Rule)), term.SingleLine(r.Subject.String()), term.SingleLine(r.Port), r.State)
			}
		}
		if slices.ContainsFunc(rows, func(r remediate.RecheckReceipt) bool { return r.State != "still_open" && r.State != "config_resolved" }) {
			return errIncomplete
		}
		if slices.ContainsFunc(rows, func(r remediate.RecheckReceipt) bool { return r.State == "still_open" }) {
			return errFindings
		}
		return nil
	}
	opt.flags(cmd)
	cmd.Flags().BoolVar(&opt.collect, "collect", false, flagRecheckCollect)
	cmd.Flags().StringSliceVar(&opt.checks, "check", nil, flagRecheckRules)
	cmd.Flags().StringVar(&path, "report", "", flagRecheckReport)
	return cmd
}

func (a *app) recheckRows(cmd *cobra.Command, opt checkOptions, saved report.Report, ids []assess.RuleID) ([]remediate.RecheckReceipt, error) {
	var addresses []string
	for _, d := range saved.Devices {
		if d.Device.Mgmt.IsValid() {
			addresses = append(addresses, d.Device.Mgmt.String())
		}
	}
	current := report.Report{}
	var models map[string]*baseline.Posture
	if len(addresses) > 0 {
		scope, err := device.ParseSelection(addresses, nil)
		if err != nil {
			return nil, err
		}
		var progress *onlineProgress
		if opt.collect {
			progress = newOnlineProgress(cmd.Context(), a.progressOutput(cmd), a.env.Environ["TERM"] == "dumb")
			defer progress.Close()
		}
		app, _, err := a.checkSource(cmd, opt.onlineOptions, scope, progress)
		if err != nil {
			return nil, err
		}
		selection, err := app.Runner.Select(cmd.Context(), scope)
		if err != nil && !errors.Is(err, workflow.ErrNoTargets) {
			return nil, runError(err)
		}
		if err == nil {
			current, models, err = app.Runner.ReviewInputs(cmd.Context(), selection, ids)
			if err != nil {
				return nil, runError(err)
			}
		}
	}
	byID := map[string]report.Device{}
	for _, d := range current.Devices {
		byID[d.Device.ID] = d
	}
	rows := []remediate.RecheckReceipt{}
	for _, d := range saved.Devices {
		rows = append(rows, remediate.Recheck(d, byID[d.Device.ID], models[d.Device.ID], saved.Checks, current.Checks)...)
	}
	return rows, nil
}
