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
	ObservedAt  time.Time            `json:"observed_at,omitzero"`
	Digest      evidence.Digest      `json:"sha256,omitempty"`
	Status      backup.Status        `json:"status"`
	Reason      string               `json:"reason,omitempty"`
}

func (r receipt) evidence() configurationEvidence {
	src := r.Source
	f := configurationEvidence{Identity: src.Identity, Snapshot: src.Snapshot, Device: r.Device, Attempt: src.Attempt, Environment: src.Environment, Source: cache.SourceUnavailable, Status: src.Status, Reason: src.Reason}
	if src.Status == backup.StatusAvailable && src.Digest != "" {
		f.ObservedAt, f.Digest, f.Source = src.CapturedAt, src.Digest, src.Origin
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

func (a *app) extract(cmd *cobra.Command) ([]workflow.Extracted, selectedInventory, error) {
	app, err := a.build(cmd.Context())
	if err != nil {
		return nil, selectedInventory{}, err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return nil, selectedInventory{}, err
	}
	xs, err := app.Runner.Extract(cmd.Context(), sel)
	var selected selectedInventory
	for _, x := range xs {
		selected.Source.Add(x.Source.Status)
		selected.Targets = append(selected.Targets, receipt{x.Device, x.Vendor, x.Source, x.Error})
	}
	return xs, selected, runError(err)
}

func incompleteExtraction(xs []workflow.Extracted) error {
	for _, x := range xs {
		if x.Error != "" {
			return errIncomplete
		}
		for _, dim := range x.Extraction.Coverage.Dimensions() {
			switch x.Extraction.Coverage.Status(dim) {
			case evidence.StatusPartial, evidence.StatusFailed, evidence.StatusNotRequested, evidence.StatusUnset:
				return errIncomplete
			case evidence.StatusComplete, evidence.StatusUnsupported:
			}
		}
	}
	return nil
}
