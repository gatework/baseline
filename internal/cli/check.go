package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	nreport "github.com/gatework/netops/report"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline/report"
)

func (a *app) checkCmd() *cobra.Command {
	var format, failOn string
	var limit int
	cmd := &cobra.Command{
		Use: "check", Short: shortCheck, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return errors.New(errLimit)
			}
			if format != "text" && format != "table" && format != "matrix" && format != "json" {
				return fmt.Errorf(errFormat, format)
			}
			threshold := assess.SeverityUnset
			if failOn != "" {
				v, err := assess.ParseSeverity(failOn)
				if err != nil {
					return fmt.Errorf(errSeverity, failOn)
				}
				threshold = v
			}
			app, err := a.build(cmd.Context())
			if err != nil {
				return err
			}
			sel, err := a.selector()
			if err != nil {
				return err
			}
			rep, err := app.Runner.Check(cmd.Context(), sel)
			if err != nil && len(rep.Devices) == 0 {
				return runError(err)
			}
			if writeErr := a.writeCheck(cmd, rep, format, limit); writeErr != nil {
				return writeErr
			}
			if err != nil {
				return runError(err)
			}
			switch {
			case rep.Incomplete() > 0:
				return errIncomplete
			case threshold != assess.SeverityUnset && rep.Highest() >= threshold:
				return errFindings
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "text", flagFormat+"（text、json、matrix）")
	cmd.Flags().StringVar(&failOn, "fail-on", "", flagFailOn+"（info|low|medium|high|critical）")
	cmd.Flags().IntVar(&limit, "limit", 50, flagLimit)
	return cmd
}

func (a *app) writeCheck(cmd *cobra.Command, rep report.Report, format string, limit int) error {
	targets := make([]receipt, 0, len(rep.Devices))
	for _, d := range rep.Devices {
		targets = append(targets, receipt{d.Device, d.Vendor, d.Source, d.Error})
	}
	if err := a.writeObserved(cmd, rep, targets); err != nil || a.json {
		return err
	}
	out := cmd.OutOrStdout()
	if format == "matrix" {
		return runError(renderMatrix(out, rep))
	}
	b := bufio.NewWriter(out)
	renderSummary(b, rep, limit)
	return runError(b.Flush())
}

func renderSummary(out io.Writer, rep report.Report, limit int) {
	failed := len(rep.Failed())
	violations := 0
	for _, d := range rep.Devices {
		if d.Verification.Compliance == report.Noncompliant {
			violations++
		}
	}
	fmt.Fprintf(out, textSummary, len(rep.Devices), rep.Compliant(), violations, rep.Incomplete(), severityName(rep.Highest()))
	c := rep.Source
	fmt.Fprintf(out, textSource, c.Selected, c.Available, c.Missing, c.Invalid, c.Conflicts)
	renderPortSummary(out, rep.Devices)
	renderByCheck(out, rep)

	var open []openFinding
	waived := 0
	var expired []string
	for _, d := range rep.Devices {
		for _, r := range d.Results {
			if !r.Open() {
				waived++
				continue
			}
			open = append(open, openFinding{device: d.Device.Label(), f: r.Finding})
		}
		for _, w := range d.ExpiredWaivers {
			if !slices.Contains(expired, w) {
				expired = append(expired, w)
			}
		}
	}
	slices.SortStableFunc(open, func(x, y openFinding) int { return int(y.f.Severity) - int(x.f.Severity) })
	if len(open) > 0 {
		fmt.Fprint(out, textFindings)
		table := term.NewTable(textSeverity, textID, textDevice, textSubject, textDetail)
		for i, o := range open {
			if limit > 0 && i == limit {
				break
			}
			table.Add(o.f.Severity.String(), string(o.f.Rule), o.device, subjectTail(o.f.Subject), findingDetail(o.f))
		}
		_, _ = table.Render(out, 0)
		if limit > 0 && len(open) > limit {
			fmt.Fprintf(out, textMore, len(open)-limit)
		}
	}
	if waived > 0 || len(expired) > 0 {
		fmt.Fprintf(out, textWaivedCount, waived, term.SingleLine(joinOr(expired, textNone)))
	}
	if failed > 0 {
		fmt.Fprint(out, textFailed)
		for _, d := range rep.Failed() {
			fmt.Fprintf(out, textFailedRow, term.SingleLine(d.Device.Label()), term.SingleLine(strings.TrimSpace(d.Error+" "+d.Source.Reason)))
		}
	}
}

func renderByCheck(out io.Writer, rep report.Report) {
	table := term.NewTable(strings.Split(strings.TrimSpace(textByCheck), "\t")...)
	for _, s := range rep.ByCheck() {
		row := []string{string(s.Check.ID), s.Check.Severity.String()}
		for _, status := range report.Statuses() {
			row = append(row, strconv.Itoa(s.Counts[status]))
		}
		table.Add(append(row, s.Check.Title)...)
	}
	fmt.Fprintln(out)
	_, _ = table.Render(out, 0)

}

type openFinding struct {
	device string
	f      assess.Finding
}

// renderMatrix writes the device × check status matrix as CSV.
func renderMatrix(out io.Writer, rep report.Report) error {
	table := nreport.Table{Columns: []string{"device", "site", "role", "vendor", "compliance", "complete"}}
	for _, c := range rep.Checks {
		table.Columns = append(table.Columns, string(c.ID))
	}
	for _, d := range rep.Devices {
		row := []string{term.SingleLine(d.Device.Label()), term.SingleLine(d.Device.Site), term.SingleLine(d.Device.Role), term.SingleLine(d.Vendor), d.Verification.Compliance, fmt.Sprint(d.Verification.Complete)}
		for _, c := range rep.Checks {
			row = append(row, string(d.Status(c.ID)))
		}
		table.Add(row...)
	}
	return nreport.CSV(out, &table)
}

func findingDetail(f assess.Finding) string {
	var names []string
	for _, field := range f.Fields {
		if field.Key == "interface" && len(names) < 10 {
			names = append(names, field.Value)
		}
	}
	if len(names) == 0 {
		return f.Detail
	}
	return f.Detail + " (" + strings.Join(names, ", ") + ")"
}

func subjectTail(s assess.Subject) string {
	parts := s.Parts()
	if len(parts) <= 1 {
		return "-"
	}
	tail := make([]string, 0, len(parts)-1)
	for _, p := range parts[1:] {
		tail = append(tail, p.Kind+":"+p.Key)
	}
	return strings.Join(tail, "/")
}

func severityName(s assess.Severity) string {
	if !s.Valid() {
		return textNone
	}
	return s.String()
}

func joinOr(v []string, empty string) string {
	if len(v) == 0 {
		return empty
	}
	return strings.Join(v, ", ")
}
