package operator

import (
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

// Only a single-device page can share its evidence key. Fleet rows keep
// their own identity even when a page happens to include only one device.
type shortRisk struct {
	Rule     string `json:"rule"`
	Object   string `json:"object_key"`
	Finding  string `json:"finding_id"`
	Severity string `json:"severity"`
	Open     bool   `json:"open"`
	Code     string `json:"reason_code"`
	Line     int    `json:"line,omitempty"`
}
type shortGap struct {
	Rule        string               `json:"rule,omitempty"`
	Object      string               `json:"object_key,omitempty"`
	Code        string               `json:"reason_code"`
	Next        string               `json:"next_step"`
	Recoverable bool                 `json:"recoverable"`
	Recovery    string               `json:"recovery"`
	Dimensions  []evidence.Dimension `json:"dimensions"`
}
type shortAssessment struct {
	Rule     string        `json:"rule"`
	Severity string        `json:"severity"`
	Status   report.Status `json:"status"`
	Complete bool          `json:"complete"`
	Objects  int           `json:"objects"`
	Scope    string        `json:"scope"`
	Object   string        `json:"object_key,omitempty"`
	Kind     string        `json:"object_kind,omitempty"`
	Line     int           `json:"line,omitempty"`
}

func projectShort[T, U any](p page[T], project func(T) (U, string)) any {
	rows := make([]U, len(p.Rows))
	ref := ""
	for i, row := range p.Rows {
		item, id := project(row)
		if i > 0 && ref != id {
			return p
		}
		rows[i], ref = item, id
	}
	return page[U]{Assessment: p.Assessment, Device: p.Device, View: p.View, Evidence: ref, Revision: p.Revision, Summary: p.Summary, Total: p.Total, Offset: p.Offset, Next: p.Next, Rows: rows}
}

func compactResult[T any](p page[T]) any {
	p.View = "compact"
	if p.Device == "" {
		return p
	}
	switch v := any(p).(type) {
	case page[riskRow]:
		return projectShort(v, func(x riskRow) (shortRisk, string) {
			return shortRisk{x.Rule, x.Object, x.Finding, x.Severity, x.Open, x.Code, x.Line}, x.Evidence
		})
	case page[gapRow]:
		return projectShort(v, func(x gapRow) (shortGap, string) {
			return shortGap{x.Rule, x.Object, x.Code, x.Next, x.Recoverable, x.Recovery, x.Dimensions}, x.Evidence
		})
	case page[assessmentRow]:
		return projectShort(v, func(x assessmentRow) (shortAssessment, string) {
			return shortAssessment{x.Rule, x.Severity, x.Status, x.Complete, x.Objects, x.Scope, x.Object, x.Kind, x.Line}, x.Evidence
		})
	case page[issues.Group]:
		for i := range v.Rows {
			x := &v.Rows[i]
			if x.Device == v.Device && x.Evidence != "" {
				v.Evidence = x.Evidence
				x.Device, x.Evidence = "", ""
			}
		}
		return v
	}
	return p
}

func allowCompact(out fields, action string) {
	var compact fields
	switch action {
	case "findings":
		compact = op.ResultSchemaFor[shortRisk]()
	case "gaps":
		compact = op.ResultSchemaFor[shortGap]()
	case "assess":
		compact = op.ResultSchemaFor[shortAssessment]()
	}
	props, _ := resultShape(out)["properties"].(fields)
	rows, _ := props["rows"].(fields)
	rows["items"] = fields{"anyOf": []any{rows["items"], resultShape(compact)}}
}

func resultShape(schema fields) fields {
	props, _ := schema["properties"].(fields)
	result, _ := props["result"].(fields)
	shapes, _ := result["anyOf"].([]any)
	shape, _ := shapes[0].(fields)
	return shape
}

// The shared page Go type is a superset. Only advertise optional fields
// that this operation actually emits.
func narrowResultSchema(out fields, action string) {
	props, _ := out["properties"].(fields)
	result, _ := props["result"].(fields)
	variants, _ := result["anyOf"].([]any)
	for _, v := range variants {
		shape, _ := v.(fields)
		fieldsMap, _ := shape["properties"].(fields)
		if action != "assess" && action != "findings" && action != "gaps" {
			delete(fieldsMap, "view")
			delete(fieldsMap, "evidence_ref")
			if action != "diagnose" && action != "standard.explain" {
				delete(fieldsMap, "assessment_ref")
			}
		}
		if action != "compare" {
			summary, _ := fieldsMap["summary"].(fields)
			columns, _ := summary["properties"].(fields)
			delete(columns, "device_rules")
		}
	}
}
