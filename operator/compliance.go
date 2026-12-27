package operator

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

// Compliance groups the saved object outcomes, never the text or identities
// of findings. A custom rule ID can be arbitrary user input.
type complianceFact struct {
	Rule     string        `json:"rule"`
	Severity string        `json:"severity"`
	Verdict  report.Status `json:"verdict"`
	Objects  int           `json:"objects"`
}

var publicRules = sync.OnceValues(func() (map[string]bool, error) {
	catalog, err := bootstrap.Catalog(&policy.Policy{})
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, id := range catalog.IDs() {
		ids[string(id)] = true
	}
	return ids, nil
})

// PublicRule preserves built-in rule identities without disclosing user-defined names.
func PublicRule(id string) (string, error) {
	public, err := publicRules()
	if err != nil {
		return "", err
	}
	if id != "" && !public[id] {
		return "custom", nil
	}
	return id, nil
}

func savedCompliance(ctx context.Context, req replay.Request, base baselineRow, name func(string) (string, error)) (replay.Page[baselineRow], error) {
	page := replay.Page[baselineRow]{Evidence: []string{base.ObservationID}}
	outcomes, err := environment.OutcomesFor(ctx, req.Path, req.Ref, []string{req.DeviceKey})
	if errors.Is(err, environment.ErrReplayUnavailable) {
		page.Gaps = []string{"not_assessed"}
		return page, nil
	}
	if err != nil {
		return page, err
	}
	var rows []baselineRow
	counts := map[complianceFact]int{}
	for _, o := range outcomes {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		if o.DeviceKey != req.DeviceKey || o.ObservationID != base.ObservationID || !o.ObservedAt.Equal(base.ObservedAt) {
			page.Gaps = []string{"assessment_evidence_mismatch"}
			return page, nil
		}
		severity, _ := assess.ParseSeverity(o.Severity)
		if !severity.Valid() || !slices.Contains(report.Statuses(), report.Status(o.Status)) {
			page.Gaps = []string{"invalid_assessment"}
			return page, nil
		}
		rule, err := name(o.Rule)
		if err != nil {
			return page, err
		}
		key := complianceFact{Rule: rule, Severity: o.Severity, Verdict: report.Status(o.Status)}
		if i, ok := counts[key]; ok {
			rows[i].Compliance.Objects++
			continue
		}
		counts[key] = len(rows)
		key.Objects = 1
		row := base
		row.Compliance = &key
		rows = append(rows, row)
	}
	result := replay.Paginate(req, rows)
	result.Evidence = page.Evidence
	return result, nil
}
