package issues

import (
	"slices"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
)

// Gap describes the missing evidence independently of known violations.
type Gap struct {
	Device      string               `json:"device_key"`
	Rule        string               `json:"rule,omitempty"`
	Object      string               `json:"object_key,omitempty"`
	Code        string               `json:"reason_code"`
	Next        string               `json:"next_step"`
	Recoverable bool                 `json:"recoverable"`
	Recovery    string               `json:"recovery"`
	Dimensions  []evidence.Dimension `json:"dimensions"`
	Evidence    string               `json:"evidence_ref,omitempty"`
}

// DescribeGaps adds recovery hints and allowlisted dimensions. The caller
// supplies the same rule names as those used in the projection.
func DescribeGaps(rows []Gap, d *report.Device, byName map[string]report.Check) {
	facets := baseline.Facets()
	for i := range rows {
		row := &rows[i]
		row.Evidence = EvidenceID(d.Source, row.Device)
		row.Recovery = "manual_review"
		switch row.Code {
		case "unsupported_rule":
			row.Recovery = "platform_support_required"
		case "evidence_incomplete", "stale_evidence":
			row.Recovery = "new_evidence_required"
			row.Recoverable = true
		}
		// Imported reports may contain free-form dimensions. Limit output to
		// known facets. For object-level gaps identify the affected rule scope.
		req := byName[row.Rule].Requires
		missing := d.Coverage.Missing(req...)
		if len(missing) == 0 {
			missing = req
		}
		for _, dim := range missing {
			if slices.Contains(facets, dim) && !slices.Contains(row.Dimensions, dim) {
				row.Dimensions = append(row.Dimensions, dim)
			}
		}
		if len(row.Dimensions) == 0 {
			row.Dimensions = []evidence.Dimension{"configuration"}
		}
	}
}
