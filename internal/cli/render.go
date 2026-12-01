package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/term"
)

// renderMatrix writes the device × check status matrix as CSV.
func renderMatrix(out io.Writer, rep report.Report) {
	head := []string{"device", "site", "role", "vendor"}
	for _, c := range rep.Checks {
		head = append(head, string(c.ID))
	}
	fmt.Fprintln(out, strings.Join(head, ","))
	for _, d := range rep.Devices {
		row := []string{csv(d.Device.Label()), csv(d.Device.Site), csv(d.Device.Role), csv(d.Vendor)}
		statuses := d.CheckStatuses(rep.Checks)
		for _, c := range rep.Checks {
			row = append(row, string(statuses[c.ID]))
		}
		fmt.Fprintln(out, strings.Join(row, ","))
	}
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

func csv(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// sanitize escapes control characters so that device-derived text cannot
// drive the terminal.
func sanitize(s string) string { return term.SingleLine(s) }
