package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// Local history is indexed by the original registration, not today's device
// selector. A removed device must not disappear or inherit another's identity.
type ticketHistory struct {
	Environment string      `json:"environment"`
	Partial     bool        `json:"partial"`
	Rows        []ticketRow `json:"registrations"`
}

type ticketRow struct {
	Registration string    `json:"registration_id"`
	RegisteredAt time.Time `json:"registered_at"`
	Manual       bool      `json:"manual"`
	Devices      int       `json:"devices"`
	Pending      int       `json:"pending_devices"`
	Reason       string    `json:"reason_code"`
	name         string
}

func (h ticketHistory) ResultStatus() string {
	if h.Partial {
		return "partial"
	}
	return "ok"
}

func validLocalTicket(cmd *cobra.Command, ticket string) bool {
	return operator.ManagedActor(cmd.Context()) == "" && ticket != "" && len(ticket) <= 128 && ticket != "TICKET_ID" && strings.TrimSpace(ticket) == ticket && term.SingleLine(ticket) == ticket
}

func (a *app) showTicket(cmd *cobra.Command, ticket string) error {
	if !a.localStandards() || !validLocalTicket(cmd, ticket) || a.stateEnvironment == "" {
		return usageError(textPendingTicketInvalid)
	}
	h := ticketHistory{Environment: a.stateEnvironment, Rows: []ticketRow{}}
	idx := map[trackedRegistration]int{}
	f := progressFilter{env: h.Environment, ticket: ticket, at: a.env.Now(), historyOnly: true}
	h.Partial = a.walkProgress(cmd.Context(), f, func(d device.Device, p manualProgress) {
		id := trackedRegistration{p.Registration, p.Manual}
		i, seen := idx[id]
		if !seen {
			i = len(h.Rows)
			idx[id] = i
			h.Rows = append(h.Rows, ticketRow{Registration: p.Registration, RegisteredAt: p.RegisteredAt.UTC(), Manual: p.Manual, Reason: p.Reason, name: cmp.Or(d.Name, d.ID)})
		}
		row := &h.Rows[i]
		row.Devices++
		if !closedProgress(p.Reason) {
			row.Pending++
		}
		if p.Reason != row.Reason {
			row.Reason = "mixed"
		}
	})
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	slices.SortFunc(h.Rows, func(x, y ticketRow) int {
		return cmp.Or(y.RegisteredAt.Compare(x.RegisteredAt), cmp.Compare(x.Registration, y.Registration))
	})
	if a.json {
		if err := writeChangeResult(cmd, "show_ticket", h); err != nil {
			return err
		}
	} else {
		h.render(cmd, ticket)
	}
	if h.Partial {
		return errIncomplete
	}
	return nil
}

func (h ticketHistory) render(cmd *cobra.Command, ticket string) {
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, textTicketHistory, term.SingleLine(h.Environment), term.SingleLine(ticket))
	if h.Partial {
		fmt.Fprintln(w, textTicketPartial)
	} else if len(h.Rows) == 0 {
		fmt.Fprintln(w, textTicketEmpty)
	} else {
		fmt.Fprintf(w, textTicketCount, len(h.Rows))
	}
	for _, row := range h.Rows {
		label := ticketLabel(row.Reason)
		name := term.SingleLine(row.name)
		if row.Devices > 1 {
			name = fmt.Sprintf(textTicketDevices, row.Devices, row.Pending)
		}
		fmt.Fprintf(w, "%s  %s  %s\n", row.RegisteredAt.Format(time.DateTime), name, label)
		fmt.Fprintf(w, textPendingDetail, showChangeCommand(h.Environment, row.Registration))
	}
}

// Local-only states are not filter choices in the shared pending schema.
func ticketLabel(reason string) string {
	switch reason {
	case "mixed":
		return textTicketMixed
	case "scope_unverified":
		return textTicketScopeMissing
	default:
		return progressLabels[reason]
	}
}
