package cli

import (
	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/backup"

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
