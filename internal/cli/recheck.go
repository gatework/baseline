package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func (a *app) repairRecheck() *cobra.Command {
	var path string
	var opt checkOptions
	var output receiptOptions
	cmd := &cobra.Command{Use: "recheck", Short: shortRecheck, Args: cobra.NoArgs}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if err := output.validate(cmd, a.json); err != nil {
			return err
		}
		if output.read != "" {
			return output.page(cmd)
		}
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
		if err := a.restoreTimes(cmd.Context(), saved.Devices); err != nil {
			return err
		}
		sink := newReceiptSink(len(saved.Devices), a.scratchDir)
		defer sink.close()
		if err := a.recheckRows(cmd, opt, saved, sink); err != nil {
			return err
		}
		sink.summary.Partial = binding.partial || a.partialLive
		return a.deliverReceipts(cmd, sink, output.bundle)
	}
	if !a.env.linked && a.env.OperatorEnvironment == "" {
		output.bind(cmd)
	}
	opt.flags(cmd)
	cmd.Flags().BoolVar(&opt.collect, "collect", false, flagRecheckCollect)
	cmd.Flags().StringSliceVar(&opt.checks, "check", nil, flagRecheckRules)
	cmd.Flags().StringVar(&path, "report", "", flagRecheckReport)
	return cmd
}

func printRecheck(w io.Writer, rows []remediate.RecheckReceipt) error {
	for _, r := range rows {
		reason := "-"
		if r.Reason != "" {
			reason = reasonText(r.Reason) + " (" + sanitize(r.Reason) + ")"
		}
		object := cmp.Or(r.Port, r.ObjectKey, r.Subject.String())
		if _, err := fmt.Fprintf(w, "%s  %s  %s  %s (%s)  %s  %d/%d/%d\n", sanitize(r.Device), sanitize(string(r.Rule)), sanitize(object), verificationText(r.State), sanitize(r.State), reason, r.PriorCount, r.OpenCount, r.WaivedCount); err != nil {
			return runError(err)
		}
	}

	return nil
}

func (a *app) recheckRows(cmd *cobra.Command, opt checkOptions, saved report.Report, sink *receiptSink) error {
	if len(saved.Devices) == 0 {
		return nil
	}
	ctx := cmd.Context()
	ids, declared, err := a.recheckRules(ctx, saved)
	if err != nil {
		return err
	}
	byID := make(map[string]int, len(saved.Devices))

	var addresses []string
	reviewed := map[string]bool{}
	for i, d := range saved.Devices {
		if _, duplicate := byID[d.Device.ID]; duplicate {
			return errors.New(errReport)
		}
		byID[d.Device.ID] = i
		if d.Device.Mgmt.IsValid() && slices.ContainsFunc(d.Results, func(r report.Result) bool { return slices.Contains(ids, r.Finding.Rule) }) {
			addresses = append(addresses, d.Device.Mgmt.String())
			reviewed[cache.DeviceKey(d.Device, d.Device.Labels["view"])] = true
		}
	}

	accept := func(now report.Device, p *baseline.Posture, checks []report.Check) error {
		i, ok := byID[now.Device.ID]
		if !ok {
			return nil
		}
		receipts, err := remediate.RecheckContext(ctx, saved.Devices[i], now, p, saved.Checks, checks)
		if err != nil {
			return err
		}
		return sink.put(ctx, i, receipts)
	}
	if len(addresses) > 0 && len(ids) > 0 {
		if opt.collect || a.read.Live {
			cmd.SetContext(collection.WithTargetGuard(ctx, reviewedTargets(reviewed)))
		}
		if err := a.reviewDevices(cmd, opt, addresses, ids, accept); err != nil {
			return err
		}
	}
	for i, d := range saved.Devices {
		if sink.written(i) {
			continue
		}
		rows, err := remediate.RecheckContext(ctx, d, report.Device{}, nil, saved.Checks, declared)
		if err != nil {
			return err
		}
		if err := sink.put(ctx, i, rows); err != nil {
			return err
		}
	}
	return nil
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

func (a *app) buildReview(ctx context.Context) (*bootstrap.App, error) {
	cfg, err := a.load(ctx)
	if err != nil {
		return nil, err
	}
	if cfg.Pinned == nil {
		return a.buildLoaded(ctx, cfg)
	}
	history, err := a.reviewHistory(ctx)
	if err != nil {
		return nil, err
	}
	return history.BuildReviewSnapshot(ctx, cfg, a.env.Now())
}

func (a *app) reviewHistory(ctx context.Context) (bootstrap.History, error) {
	dir, name, inv, err := a.snapshotInventory(ctx)
	if err != nil || inv == nil {
		return bootstrap.History{}, err
	}
	h := bootstrap.History{Environment: name, Snapshots: dir, DatabaseRoot: a.runtimeEnv().DatabaseTarget(name), Members: inv}
	return h.WithNaming(*a.resolved)
}

// Unavailable local history leaves the source unqualified. Cancellation must
// still abort the operation, including during inventory resolution.
func (a *app) restoreTimes(ctx context.Context, rows []report.Device) error {
	var history bootstrap.History
	if slices.ContainsFunc(rows, func(d report.Device) bool {
		return (d.Source.TimeBasis == "" || d.Source.TimeBasis == report.TimeObservation) && (d.Source.Snapshot.Valid() || d.Source.BatchID != "")
	}) {
		history, _ = a.reviewHistory(ctx)
	}
	return history.RestoreTimes(ctx, rows)
}
