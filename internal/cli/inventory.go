package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

type selectedInventory struct {
	Source  backup.Counts `json:"source"`
	Targets []receipt     `json:"targets"`
}

type receipt struct {
	Device device.Device `json:"device"`
	Vendor string        `json:"vendor,omitempty"`
	Source report.Source `json:"source"`
	Error  string        `json:"error,omitempty"`
}

// configurationEvidence describes only the configuration actually read. Manifest
// values for an unreadable file remain available under the result's source.
type configurationEvidence struct {
	Identity    cache.IdentityStatus `json:"identity,omitempty"`
	Snapshot    evidence.Digest      `json:"snapshot_id,omitempty"`
	Attempt     *cache.Status        `json:"attempt,omitempty"`
	Device      device.Device        `json:"device"`
	Environment string               `json:"environment,omitempty"`
	Source      cache.Source         `json:"source"`
	TimeBasis   report.TimeBasis     `json:"time_basis,omitempty"`
	ObservedAt  time.Time            `json:"observed_at,omitzero"`
	Digest      evidence.Digest      `json:"sha256,omitempty"`
	Status      backup.Status        `json:"status"`
	Reason      string               `json:"reason,omitempty"`
}

func (r receipt) evidence() configurationEvidence {
	src := r.Source
	f := configurationEvidence{Identity: src.Identity, Snapshot: src.Snapshot, Device: r.Device, Attempt: src.Attempt, Environment: src.Environment, Source: cache.SourceUnavailable, Status: src.Status, Reason: src.Reason}
	if src.Status == backup.StatusAvailable && src.Digest != "" {
		f.ObservedAt, f.TimeBasis, f.Digest, f.Source = src.CapturedAt, src.TimeBasis, src.Digest, src.Origin
		if f.Source == "" {
			f.Source = cache.SourceStored
		}
	}
	return f
}

func (a *app) writeObserved(cmd *cobra.Command, value any, targets []receipt) error {
	var rows []configurationEvidence
	if a.json {
		rows = make([]configurationEvidence, 0, len(targets))
	}
	for _, t := range targets {
		f := t.evidence()
		if f.Source == cache.SourceCollected && f.Reason != "" {
			a.partialLive = a.partialLive || a.read.Live
			if !a.json {
				if _, err := fmt.Fprintf(cmd.ErrOrStderr(), textReadFailure, term.SingleLine(t.Device.Label()), term.SingleLine(f.Reason)); err != nil {
					return runError(err)
				}
			}
		}
		if a.json {
			rows = append(rows, f)
		} else if f.Source == cache.SourceFallback {
			if _, err := fmt.Fprintf(cmd.ErrOrStderr(), textFallback, term.SingleLine(t.Device.Label()), term.Time(f.ObservedAt), term.SingleLine(f.Reason)); err != nil {
				return runError(err)
			}
		}
	}
	if a.json {
		return runError(ncli.WriteCommandResult(cmd, value, rows))
	}
	return nil
}

func extractRows[T any](cmd *cobra.Command, a *app, project func(workflow.Extracted) T) ([]T, selectedInventory, error) {
	app, err := a.build(cmd.Context())
	if err != nil {
		return nil, selectedInventory{}, err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return nil, selectedInventory{}, err
	}
	type row struct {
		receipt receipt
		value   T
	}
	rows, err := workflow.Project(cmd.Context(), app.Runner, sel, func(x workflow.Extracted) row {
		return row{receipt{x.Device, x.Vendor, x.Source, x.Error}, project(x)}
	})
	if err != nil {
		return nil, selectedInventory{}, runError(err)
	}
	selected := selectedInventory{Targets: make([]receipt, len(rows))}
	values := make([]T, len(rows))
	for i, r := range rows {
		selected.Source.Add(r.receipt.Source.Status)
		selected.Targets[i], values[i] = r.receipt, r.value
	}
	return values, selected, nil
}

func incompleteExtraction(xs []report.Device) error {
	for _, x := range xs {
		if x.Error != "" || x.Source.Incomplete() {
			return errIncomplete
		}
		for _, dim := range x.Coverage.Dimensions() {
			switch x.Coverage.Status(dim) {
			case evidence.StatusPartial, evidence.StatusFailed, evidence.StatusNotRequested, evidence.StatusUnset:
				return errIncomplete
			case evidence.StatusComplete, evidence.StatusUnsupported:
			}
		}
	}
	return nil
}
