package cli

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

type pendingPage struct {
	Since                 string          `json:"since,omitempty"`
	Until                 string          `json:"until,omitempty"`
	Reason                string          `json:"reason,omitempty"`
	Ref                   string          `json:"group_ref"`
	Total                 int             `json:"total"`
	DistinctDevices       int             `json:"distinct_devices"`
	DistinctRegistrations int             `json:"distinct_registrations"`
	Offset                int             `json:"offset"`
	Next                  int             `json:"next_offset,omitempty"`
	Rows                  []pendingDevice `json:"rows"`
	ticket                string
	limit                 int
	all                   []pendingEntry
}

type pendingDevice struct {
	ticket       string
	Device       string `json:"device_key"`
	Date         string `json:"registered_date_utc"`
	Reason       string `json:"reason_code"`
	Next         string `json:"next_step"`
	Manual       bool   `json:"manual"`
	Name         string `json:"name,omitempty"`
	Registration string `json:"registration_id,omitempty"`
}

type pendingEntry struct {
	pendingDevice
	at           time.Time
	verification string
}

// PendingReasons lists the filter values accepted by the CLI and the operator.
func PendingReasons() []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(progressLabels)), closedProgress)
}

func (p *pendingPage) parse(cmd *cobra.Command) error {
	f := cmd.Flags()
	p.Rows = []pendingDevice{}
	if f.Changed("ticket") {
		p.ticket, _ = f.GetString("ticket")
		if !validLocalTicket(cmd, p.ticket) {
			return usageError(textPendingTicketInvalid)
		}
	}
	p.Since, _ = f.GetString("since")
	p.Until, _ = f.GetString("until")
	p.Reason, _ = f.GetString("reason")
	p.Offset, _ = f.GetInt("offset")
	p.limit, _ = f.GetInt("limit")
	if f.Changed("reason") && !slices.Contains(PendingReasons(), p.Reason) {
		return usageError(textUnknownPendingReason)
	}
	for _, key := range []string{"since", "until"} {
		v, _ := f.GetString(key)
		if _, err := time.Parse(time.DateOnly, v); f.Changed(key) && err != nil {
			return usageError(textPendingDates, key)
		}
	}
	if p.Until != "" && p.Since > p.Until || p.Offset < 0 || p.limit < 1 || p.limit > 100 || p.Offset != 0 && !f.Changed("group-ref") {
		return usageError(textPendingPageInvalid)
	}
	return nil
}

func (p *pendingPage) add(key, name, date string, v manualProgress) {
	row := pendingDevice{ticket: v.ticket, Device: key, Date: date, Reason: v.Reason, Next: v.Next, Manual: v.Manual, Name: name, Registration: v.Registration}
	p.all = append(p.all, pendingEntry{row, v.RegisteredAt.UTC(), v.Verification})
}

// Sort after merging the two independent receipt sources. The fingerprint
// includes the whole filtered result, not only the requested page.
func (p *pendingPage) finish(local, partial bool) {
	slices.SortFunc(p.all, func(a, b pendingEntry) int {
		return cmp.Or(b.at.Compare(a.at), cmp.Compare(a.Registration, b.Registration), cmp.Compare(a.Device, b.Device))
	})
	h := evidence.NewHasher("baseline/pending-rows/v2").Bool("partial", partial)
	for i, row := range p.all {
		h.String("device", row.Device).String("registration", row.Registration).String("verification", row.verification).
			String("at", row.at.Format(time.RFC3339Nano)).String("reason", row.Reason).String("next", row.Next).Bool("manual", row.Manual)
		if i < p.Offset || len(p.Rows) >= p.limit {
			continue
		}
		if !local {
			row.Name, row.Registration, row.ticket = "", "", ""
		}
		p.Rows = append(p.Rows, row.pendingDevice)
	}
	p.Ref = string(h.Sum())
	p.Total = len(p.all)
	p.all = nil
}

func (p *pendingPage) bind(cmd *cobra.Command, assessment string) error {
	f := cmd.Flags()
	selection, _ := f.GetStringArray("select")
	excluded, _ := f.GetStringArray("exclude")
	p.Ref = string(evidence.NewHasher("baseline/pending/v2").String("assessment", assessment).
		Set("select", selection).Set("exclude", excluded).String("since", p.Since).String("until", p.Until).
		String("reason", p.Reason).String("rows", p.Ref).Sum())
	if p.ticket != "" {
		p.Ref = string(evidence.NewHasher("baseline/pending-ticket/v1").String("ref", p.Ref).String("ticket", p.ticket).Sum())
	}
	ref, _ := f.GetString("group-ref")
	if f.Changed("group-ref") && ref != p.Ref || p.Offset > 0 && p.Offset >= p.Total {
		return usageError(textPendingStale)
	}
	if end := p.Offset + len(p.Rows); end < p.Total {
		p.Next = end
	}
	return nil
}

// Keep the resolved environment even when the original query relied on its default.
// A configuration overview must not inherit the ticket or the registration cursor.
func (s *managementStatus) statusCommand(cmd *cobra.Command, args ...string) string {
	base := append([]string{"status"}, issueScopeArgs(cmd, checkOptions{})...)
	if s.Environment != "" && !cmd.Flags().Changed("environment") {
		base = append(base, "--environment", s.Environment)
	}
	return cliPrefix() + " " + term.ShellCommand(append(base, args...))
}

func (s *managementStatus) renderPending(cmd *cobra.Command, assessmentPartial bool) {
	out := cmd.OutOrStdout()
	p, t := s.Pending, s.Tracking
	fmt.Fprintf(out, textPendingContext, term.SingleLine(cmp.Or(s.Environment, "本地")))
	if p.ticket != "" {
		fmt.Fprintf(out, textPendingFilter+"\n", term.SingleLine(p.ticket))
	}
	if p.Reason != "" {
		fmt.Fprintf(out, textPendingByReason+"\n", progressLabels[p.Reason])
	}
	fmt.Fprintf(out, textPendingHeader, p.DistinctDevices, p.DistinctRegistrations, p.Total)
	switch {
	case t.Partial:
		fmt.Fprintln(out, textPendingPartial)
	case t.Registrations == 0:
		fmt.Fprintln(out, textPendingEmpty)
	case p.Reason == "":
		fmt.Fprintf(out, textTrackingSummary, t.Registrations, t.Complete, t.ManualAccepted)
	}
	for _, row := range p.Rows {
		fmt.Fprintf(out, "%s  %s  %s", row.Date, term.SingleLine(cmp.Or(row.Name, row.Device)), progressLabels[row.Reason])
		// Legacy manual changes allow free-form tickets. Do not copy such text into a list.
		if row.Registration != "" && fieldReference.MatchString(row.ticket) && p.ticket == "" {
			fmt.Fprintf(out, textPendingTicketLabel, row.ticket)
		}
		fmt.Fprintln(out)
		if row.Registration != "" {
			fmt.Fprintf(out, textPendingDetail, showChangeCommand(s.Environment, row.Registration))
		}
	}
	if p.ticket != "" && t.Registrations == 1 && t.Pending == 0 && !t.Partial && len(t.Groups) > 0 && t.Groups[0].Registration != "" {
		fmt.Fprintf(out, textPendingDetail, showChangeCommand(s.Environment, t.Groups[0].Registration))
	}
	if p.Next > 0 {
		args := []string{"--pending"}
		for _, name := range []string{"ticket", "reason", "since", "until", "limit"} {
			if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
				args = append(args, "--"+name, f.Value.String())
			}
		}
		args = append(args, "--group-ref", p.Ref, "--offset", strconv.Itoa(p.Next))
		fmt.Fprintf(out, textPendingNext, s.statusCommand(cmd, args...))
	}
	if p.ticket != "" && fieldReference.MatchString(p.ticket) && s.Environment != "" {
		args := []string{"change", "--show-ticket", p.ticket, "--environment", s.Environment}
		fmt.Fprintf(out, textTicketHint, cliPrefix()+" "+term.ShellCommand(args))
	}
	s.renderSummary(out)
	if assessmentPartial {
		fmt.Fprintln(out, textPendingAssessment)
	}
	fmt.Fprintf(out, textPendingOverview, s.statusCommand(cmd))
}
