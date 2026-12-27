package cli

import (
	"bufio"
	"cmp"
	"fmt"
	"maps"
	"slices"

	"strconv"

	"github.com/gatework/netops/v2/term"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

type coverageResult struct {
	selectedInventory
	Rows []report.CoverageRow `json:"rows"`
}

func (a *app) coverageCmd() *cobra.Command {
	return &cobra.Command{
		Use: "coverage", Short: shortCoverage, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			xs, selected, err := a.extract(cmd)
			if err != nil {
				return err
			}
			devices := make([]report.Device, 0, len(xs))
			for _, x := range xs {
				devices = append(devices, x.DeviceResult())
			}
			rep := report.New(a.env.Now(), nil, devices)
			out := bufio.NewWriter(cmd.OutOrStdout())
			facets := baseline.Facets()
			rows := rep.Coverage(facets)
			if err := a.writeObserved(cmd, coverageResult{selected, rows}, selected.Targets); err != nil {
				return err
			}
			if a.json {
				return incompleteExtraction(xs)
			}
			c := selected.Source
			fmt.Fprintf(out, textSource, c.Selected, c.Available, c.Missing, c.Invalid, c.Conflicts)
			names := make([]string, len(facets))
			for i, f := range facets {
				names[i] = string(f)
			}
			table := term.NewTable(append([]string{textVendor, textDevice}, names...)...)

			for _, row := range rows {
				cells := make([]string, len(facets))
				for i, f := range facets {
					cells[i] = coverageCell(row.Facets[f], row.Devices)
				}
				table.Add(append([]string{row.Vendor, strconv.Itoa(row.Devices)}, cells...)...)
			}
			if _, err := table.Render(out, 0); err != nil {
				return runError(err)
			}
			for _, row := range rows {
				if len(row.Issues) == 0 {
					continue
				}
				fmt.Fprintf(out, textIssues, term.SingleLine(row.Vendor))
				keys := slices.SortedFunc(maps.Keys(row.Issues), func(x, y string) int {
					return cmp.Or(cmp.Compare(row.Issues[y], row.Issues[x]), cmp.Compare(x, y))
				})
				for _, k := range keys[:min(len(keys), 20)] {
					fmt.Fprintf(out, textIssueRow, row.Issues[k], term.SingleLine(k))
				}
			}
			if err := out.Flush(); err != nil {
				return runError(err)
			}
			return incompleteExtraction(xs)
		},
	}
}

// coverageCell renders one facet's coverage: "✓" when complete everywhere,
// "-" when unsupported, otherwise the counts.
func coverageCell(counts map[evidence.Status]int, total int) string {
	switch {
	case counts[evidence.StatusComplete] == total:
		return "✓"
	case counts[evidence.StatusUnsupported] == total:
		return "-"
	}
	return fmt.Sprintf("%d✓/%d~/%d-/%d?", counts[evidence.StatusComplete], counts[evidence.StatusPartial],
		counts[evidence.StatusUnsupported], counts[evidence.StatusFailed]+counts[evidence.StatusNotRequested])
}
