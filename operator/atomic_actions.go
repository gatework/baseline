package operator

import (
	"encoding/json"
	"maps"

	"github.com/gatework/baseline/internal/issues"
)

// Build arguments from the fixed selection. Never forward target text,
// local report paths, offsets or inputs belonging to an unrelated action.
func readAction(name, env string, in fields) fields {
	if env != "" {
		in["environment"] = env
	}
	return fields{"operation": "baseline." + name, "arguments": in}
}

func followups[T any](id string, r *assessmentRun, t totals, rows []T, args fields) []fields {
	env := environmentArg(args)
	if id == "baseline.sources" {
		return sourceActions(r, rows, env)
	}
	if r.Report != "" && r.ReportRef == "" {
		return nil
	}
	if id == "baseline.finding.recheck" {
		if rec, ok := any(rows).([]verification); ok && len(rec) == 1 && rec[0].State == "insufficient_evidence" && r.ReportRef != "" && r.Finding != "" {
			return []fields{r.sourceRequest(env)}
		}
		return nil
	}
	in := r.queryArgs()
	var out []fields
	switch id {
	case "baseline.gaps":
		out = gapActions(rows, env)
	case "baseline.assess":
		if t.Open+t.Waived > 0 {
			out = append(out, readAction("findings", env, maps.Clone(in)))
		}
	case "baseline.findings":
		if r.PatrolRef != "" && (len(rows) != 1 || t.Open != 1) {
			if r.notice != "" {
				return []fields{readAction("sources", env, fields{"device_key": r.Device})}
			}
			return nil
		}
		out = findingActions(rows, env, in, args)
	case "baseline.diagnose":
		if r.ReportRef != "" && t.Open > 0 {
			out = append(out, r.sourceRequest(env))
			out = append(out, readAction("finding.repair_preview", env, fields{"report_ref": r.ReportRef, "device_key": r.Device, "finding_id": r.Finding}))
		}
	default:
		return nil
	}
	if t.Gaps > 0 && id != "baseline.gaps" && (r.GroupBy == "" || r.ReportRef == "") {
		if r.GroupRef != "" {
			in["group_ref"] = r.GroupRef
		}
		out = append(out, readAction("gaps", env, in))
	}
	if t.Gaps > 0 && r.Device != "" {
		out = append(out, readAction("current", env, fields{"device_key": r.Device}))
	}
	return out
}

func (r *assessmentRun) queryArgs() fields {
	args := fields{}
	for k, v := range map[string]string{"report_ref": r.ReportRef, "device_key": r.Device, "collection_id": r.Batch,
		"snapshot_id": r.Snapshot, "rule": r.Rule, "assessment_ref": r.AssessmentRef} {
		if v != "" {
			args[k] = v
		}
	}
	return args
}

func gapActions[T any](rows []T, env string) []fields {
	gaps, _ := any(rows).([]gapRow)
	for _, gap := range gaps {
		if gap.Recoverable && gap.Device != "" {
			return []fields{readAction("sources", env, fields{"device_key": gap.Device})}
		}
	}
	return nil
}

func findingActions[T any](rows []T, env string, scope, args fields) []fields {
	var out []fields
	if groups, ok := any(rows).([]issues.Group); ok {
		out = groupActions(groups, env, scope, args)
	}
	if key, finding := representative(rows); finding != "" {
		in := maps.Clone(scope)
		in["device_key"], in["finding_id"] = key, finding
		out = append(out, readAction("diagnose", env, in))
	}
	return out
}

func sourceActions[T any](r *assessmentRun, rows []T, env string) []fields {
	var out []fields
	add := func(name string, params fields) { out = append(out, readAction(name, env, params)) }
	if r.notice != "" {
		return nil
	}
	for _, raw := range rows {
		c, ok := any(raw).(sourceRow)
		if !ok || c.Status == "gap" {
			continue
		}
		in := fields{"device_key": r.Device}
		if c.ReportRef != "" {
			if r.Finding == "" {
				in["report_ref"] = c.ReportRef
				add("findings", in)
			}
		} else {
			if c.SnapshotID != "" {
				in["snapshot_id"] = c.SnapshotID
			} else if c.CollectionID != "" {
				in["collection_id"] = c.CollectionID
			} else {
				continue
			}
			if r.Finding == "" {
				add("assess", in)
			} else if c.Eligible {
				in["report_ref"], in["finding_id"] = r.ReportRef, r.Finding
				add("finding.recheck", in)
			}
		}
		if len(out) >= 4 {
			break
		}
	}
	return out
}
func representative[T any](rows []T) (string, string) {
	for _, raw := range rows {
		var key, finding string
		switch row := any(raw).(type) {
		case riskRow:
			key, finding = row.Device, row.Finding
		case issues.Group:
			key, finding = row.Device, row.Finding
		}
		if finding != "" {
			return key, finding
		}
	}
	return "", ""
}

func (in assessmentInput) recoverSources() fields {
	args := fields{"device_key": in.Device}
	if in.ReportRef != "" && in.Finding != "" {
		args["report_ref"], args["finding_id"] = in.ReportRef, in.Finding
	}
	return readAction("sources", in.Environment, args)
}

// Keep the injected HTTP environment off the public follow-up.
func (r *assessmentRun) sourceRequest(env string) fields {
	in := r.assessmentInput
	in.Environment = env
	return in.recoverSources()
}

func groupActions(groups []issues.Group, env string, scope, args fields) []fields {
	var out []fields
	for _, g := range groups {
		if g.Ref == "" {
			continue
		}
		if g.Open+g.Waived > 0 {
			in := maps.Clone(scope)
			in["group_ref"] = g.Ref
			for _, k := range []string{"state", "severity", "view"} {
				if arg, ok := args[k]; ok {
					in[k] = arg
				}
			}
			out = append(out, readAction("findings", env, in))
		}
		if g.Gaps > 0 {
			in := maps.Clone(scope)
			in["group_ref"] = g.Ref
			out = append(out, readAction("gaps", env, in))
		}
	}
	return out
}

// Preserve the exact query for each displayed row. The provider checks
// group_ref against the original effective scope, evidence and standard.
func (c *invocation) statusActions(doc, args fields) {
	var s struct {
		Snapshot string `json:"snapshot_id"`
		Pending  *struct {
			Ref  string `json:"group_ref"`
			Next int    `json:"next_offset"`
		} `json:"pending_changes"`
		Priority []struct {
			Ref string `json:"group_ref"`
		}
		Detail *struct {
			Next int `json:"next_offset"`
		}
	}
	raw, err := json.Marshal(doc["result"])
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return
	}
	scope := fields{}
	if !c.bound {
		scope["environment"] = c.environment
	}
	copyStatusFields(scope, args, "select", "exclude")
	if s.Snapshot != "" {
		scope["snapshot"] = s.Snapshot
	}
	var out = []fields{}
	if s.Pending != nil {
		if s.Pending.Next > 0 {
			scope["pending"], scope["group_ref"], scope["offset"] = true, s.Pending.Ref, s.Pending.Next
			copyStatusFields(scope, args, "since", "until", "reason", "limit")
			out = append(out, readAction("status", "", scope))
		}
	} else if s.Detail != nil {
		if s.Detail.Next == 0 {
			return
		}
		scope["group_ref"], scope["offset"] = args["group_ref"], s.Detail.Next
		if args["limit"] != nil {
			scope["limit"] = args["limit"]
		}
		out = append(out, readAction("status", "", scope))
	} else {
		for _, p := range s.Priority {
			in := maps.Clone(scope)
			in["group_ref"] = p.Ref
			out = append(out, readAction("status", "", in))
		}
	}
	doc["next_actions"] = out
}

func copyStatusFields(scope, args fields, names ...string) {
	for _, k := range names {
		if args[k] != nil {
			scope[k] = args[k]
		}
	}
}
