package cli

import (
	"fmt"
	"io"
	"strings"

	nreport "github.com/gatework/netops/v2/report"
	"github.com/gatework/netops/v2/report/render"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/term"
)

// renderMatrix writes the device × check status matrix as CSV.
func renderMatrix(out io.Writer, rep report.Report) error {
	table := nreport.Table{Columns: []string{"device", "site", "role", "vendor", "compliance", "complete"}}
	for _, c := range rep.Checks {
		table.Columns = append(table.Columns, string(c.ID))
	}
	for _, d := range rep.Devices {
		row := []string{term.SingleLine(d.Device.Label()), term.SingleLine(d.Device.Site), term.SingleLine(d.Device.Role), term.SingleLine(d.Vendor), d.Verification.Compliance, fmt.Sprint(d.Verification.Complete)}
		statuses := d.CheckStatuses(rep.Checks)
		for _, c := range rep.Checks {
			row = append(row, string(statuses[c.ID]))
		}
		table.Add(row...)
	}
	return render.CSV(out, &table)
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

func joinOr(v []string, empty string) string {
	if len(v) == 0 {
		return empty
	}
	return strings.Join(v, ", ")
}

// sanitize escapes control characters so that device-derived text cannot
// drive the terminal.
func sanitize(s string) string { return term.SingleLine(s) }
