package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"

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
			return usageError(errRecheckReport)
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return err
		}
		ids := make([]assess.RuleID, 0, len(opt.checks))
		for _, id := range opt.checks {
			ids = append(ids, assess.RuleID(strings.TrimSpace(id)))
		}
		binding, err := a.reportBinding(cmd.Context(), false)
		if err != nil {
			return err
		}
		saved, err := readRecheckReport(cmd.Context(), path, sel, ids, &binding)
		if err != nil {
			return err
		}
		if len(saved.Devices) == 0 {
			return workflow.ErrNoTargets
		}
		saved.Devices = slices.DeleteFunc(saved.Devices, func(d report.Device) bool { return len(d.Results) == 0 })
		rows, err := a.recheckRows(cmd, opt, saved)
		if err != nil {
			return err
		}
		if a.json {
			if err := writeResult(cmd, rows); err != nil {
				return err
			}
		} else {
			for _, r := range rows {
				fmt.Fprintln(cmd.OutOrStdout(), term.SingleLine(r.Device), term.SingleLine(string(r.Rule)), term.SingleLine(r.Subject.String()), term.SingleLine(r.Port), term.SingleLine(r.Deviation), term.SingleLine(r.Endpoint), r.State, r.Reason)
			}
		}
		if binding.partial || slices.ContainsFunc(rows, func(r remediate.RecheckReceipt) bool { return r.State != "still_open" && r.State != "config_resolved" }) {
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

func (a *app) recheckRows(cmd *cobra.Command, opt checkOptions, saved report.Report) ([]remediate.RecheckReceipt, error) {
	if len(saved.Devices) == 0 {
		return []remediate.RecheckReceipt{}, nil
	}
	ctx := cmd.Context()
	ids, declared, err := a.recheckRules(ctx, saved)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]int, len(saved.Devices))
	rows := make([][]remediate.RecheckReceipt, len(saved.Devices))
	var addresses []string
	reviewed := map[string]bool{}
	for i, d := range saved.Devices {
		if _, duplicate := byID[d.Device.ID]; duplicate {
			return nil, errors.New(errReport)
		}
		byID[d.Device.ID] = i
		if d.Device.Mgmt.IsValid() && slices.ContainsFunc(d.Results, func(r report.Result) bool { return slices.Contains(ids, r.Finding.Rule) }) {
			addresses = append(addresses, d.Device.Mgmt.String())
			reviewed[cache.DeviceKey(d.Device, d.Device.Labels["view"])] = true
		}
	}
	var mu sync.Mutex
	accept := func(now report.Device, p *baseline.Posture, checks []report.Check) error {
		i, ok := byID[now.Device.ID]
		if !ok {
			return nil
		}
		receipts, err := remediate.RecheckContext(ctx, saved.Devices[i], now, p, saved.Checks, checks)
		if err != nil {
			return err
		}
		mu.Lock()
		rows[i] = receipts
		mu.Unlock()
		return nil
	}
	if len(addresses) > 0 && len(ids) > 0 {
		if opt.collect || a.read.Live {
			cmd.SetContext(collection.WithTargetGuard(ctx, reviewedTargets(reviewed)))
		}
		if err := a.reviewDevices(cmd, opt, addresses, ids, accept); err != nil {
			return nil, err
		}
	}
	out := []remediate.RecheckReceipt{}
	for i, d := range saved.Devices {
		if rows[i] == nil {
			rows[i], err = remediate.RecheckContext(ctx, d, report.Device{}, nil, saved.Checks, declared)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, rows[i]...)
	}
	return out, nil
}

func (a *app) reviewDevices(cmd *cobra.Command, opt checkOptions, addresses []string, ids []assess.RuleID, accept func(report.Device, *baseline.Posture, []report.Check) error) error {
	scope, err := device.ParseSelection(addresses, nil)
	if err != nil {
		return err
	}
	var progress *onlineProgress
	if opt.collect {
		progress = newOnlineProgress(cmd.Context(), a.progressOutput(cmd), a.env.Environ["TERM"] == "dumb")
		defer progress.Close()
	}
	app, batch, err := a.checkSource(cmd, opt.onlineOptions, scope, progress)
	if err != nil {
		return err
	}
	selection, err := app.Runner.Select(cmd.Context(), scope)
	if errors.Is(err, workflow.ErrNoTargets) {
		return nil
	}
	if err != nil {
		return runError(err)
	}
	return runError(app.Runner.ReviewEach(cmd.Context(), selection, ids, func(now report.Device, p *baseline.Posture, checks []report.Check) error {
		if batch != nil && batch.ID != "" {
			now.Source.BatchID = batch.ID
		}
		return accept(now, p, checks)
	}))
}

func (a *app) recheckRules(ctx context.Context, saved report.Report) ([]assess.RuleID, []report.Check, error) {
	catalog, err := loadCatalog(ctx, a)
	if err != nil {
		return nil, nil, err
	}
	ids := []assess.RuleID{}
	declared := []report.Check{}
	open := map[assess.RuleID]bool{}
	for _, d := range saved.Devices {
		for _, r := range d.Results {
			open[r.Finding.Rule] = true
		}
	}
	for _, old := range saved.Checks {
		if _, ok := catalog.Lookup(old.ID); ok && open[old.ID] {
			ids = append(ids, old.ID)
			declared = append(declared, report.Check{ID: old.ID})
		}
	}
	return ids, declared, nil
}

func reviewedTargets(reviewed map[string]bool) func([]device.Device) error {
	return func(ds []device.Device) error {
		for _, d := range ds {
			if !reviewed[cache.DeviceKey(d, d.Labels["view"])] {
				return rejectedReport("report_device_mismatch", "复验设备身份与报告不一致")
			}
		}
		return nil
	}
}
