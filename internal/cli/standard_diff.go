package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
)

type previousRequirements struct {
	stepParams string               // Rebuilt from public parameters only, never persisted.
	Groups     []previousParameters `json:"groups"`
	Omitted    int                  `json:"omitted_devices"`
}
type previousParameters struct {
	Devices int    `json:"devices"`
	Values  string `json:"parameters"`
}

// Retain only the fields the operator actually changed. The export omits the
// inventory and refuses sensitive fields even if the caller forgot to filter.
func (e *standardEdit) previous(ctx context.Context, app *bootstrap.App, targets []device.Device, at time.Time) (*previousRequirements, error) {
	requested, err := policy.LiteralParameters(e.Params)
	if err != nil {
		return nil, err
	}
	id := assess.RuleID(e.Check)
	rule, ok := app.Catalog.Lookup(id)
	if !ok {
		return nil, workflow.ErrUnknownCheck
	}
	defaults := make(map[string]any)
	for _, param := range rule.Meta().Params {
		if _, changed := requested[param.Name()]; changed && !check.SensitiveParam(e.Check, param.Name()) {
			defaults[param.Name()] = param.DefaultValue()
		}
	}
	known := app.Catalog.IDs()
	before := new(previousRequirements)
	// Do not copy raw operator input into the next command. A missing or
	// private field suppresses replay of the whole set, never just that field.
	if len(defaults) == len(requested) {
		raw, err := json.Marshal(requested)
		if err != nil {
			return nil, runError(err)
		}
		before.stepParams = string(raw)
	}
	room := 64 << 10
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := app.Policy.Resolve(target, at, known)
		if err != nil {
			return nil, err
		}
		values := make(map[string]any, len(defaults))
		for key, def := range defaults {
			v, ok := r.Policy.Rules[id].Params[key]
			if !ok {
				v = def
			}
			values[key] = v
		}
		b, err := json.Marshal(values)
		if err != nil {
			return nil, runError(err)
		}
		room = before.add(string(b), room)
	}
	return before, nil
}

func (p *previousRequirements) add(values string, room int) int {
	for i, row := range p.Groups {
		if row.Values == values {
			p.Groups[i].Devices++
			return room
		}
	}
	if len(p.Groups) >= 16 || len(values) > room {
		p.Omitted++
		return room
	}
	p.Groups = append(p.Groups, previousParameters{Devices: 1, Values: values})
	return room - len(values)
}

func (p *previousRequirements) write(w io.Writer) {
	if p == nil {
		return
	}
	for _, row := range p.Groups {
		fmt.Fprintf(w, "  原参数（%d 台） %s\n", row.Devices, term.SingleLine(row.Values))
	}
	if p.Omitted > 0 {
		fmt.Fprintf(w, "  另有 %d 台的原参数未列出，请在发布前按设备核对。\n", p.Omitted)
	}
}

func (s *standardTrial) describe(ctx context.Context, e standardEdit, formal *bootstrap.App, targets []device.Device, at time.Time, local bool) error {
	s.change = e.Params
	if e.Waiver != "" {
		for _, w := range formal.Policy.ReviewWaivers(targets, at, 0) {
			if w.ID == e.Waiver {
				s.change = fmt.Sprintf("豁免 %s，对象 %s，有效期 %s → %s，责任人 %s → %s，理由 %s → %s", w.ID, cmp.Or(w.Subject, "全部对象"), w.Expires, e.Expires, w.Owner, e.Owner, w.Reason, e.Reason)
				break
			}
		}
	} else {
		var err error
		s.before, err = e.previous(ctx, formal, targets, at)
		if err != nil {
			return err
		}
	}
	if local {
		s.preview.Scope, s.preview.Change, s.preview.Before = e.Scope, s.change, s.before
	}
	return nil
}
