package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// A first pass keeps only the membership and evidence references needed for
// batched clock verification. The second pass must consume the identical bytes.
type shiftSource struct {
	unbound   bool
	dir, name string
	history   bootstrap.History
	meta      Assessment
	sources   []report.Device
	members   map[string]int
	checks    []report.Check
}

func (s *shiftSource) scan(ctx context.Context, accept issueVisitor) (Assessment, error) {
	return visitReport(accept, func(p *reportProjection) (Assessment, error) {
		f, err := artifactReport(ctx, s.dir, s.name)
		if err != nil {
			return Assessment{}, err
		}
		defer f.Close()
		// Allow retired members here only. They cannot participate in verification.
		binding := reportBinding{historical: true, environment: s.history.Environment}
		doc, err := decodeAssessment(ctx, f, &binding, p)
		if err != nil {
			return Assessment{}, err
		}
		r := &doc.Report
		if r.Environment != s.history.Environment || r.Environment == "" || r.PolicyBasis != policyFormal || r.SchemaVersion != report.SchemaVersion || p.count == 0 {
			return Assessment{}, rejectedReport("formal_report_required", "交接需要本环境的正式 v6 报告")
		}
		return doc, nil
	})
}

func shiftDeviceKey(d device.Device) string { return cache.DeviceKey(d, d.Labels["view"]) }

func (a *app) readShift(ctx context.Context, h bootstrap.History, name string, sel device.Selector) (*shiftSource, error) {
	dir, ref, err := a.namedReport(h.Environment, name)
	if err != nil {
		return nil, err
	}
	s := &shiftSource{dir: dir, name: ref, history: h}
	if err := s.selectMembers(ctx, sel.Match); err != nil {
		return nil, err
	}
	if err := h.RestoreHandoffTimes(ctx, s.sources); err != nil {
		return nil, err
	}
	return s, nil
}

// The local CLI may inspect retired members. Remote queries reject an
// unbound report before reading any of its original evidence.
func (s *shiftSource) selectMembers(ctx context.Context, keep func(device.Device) bool) error {
	s.members = make(map[string]int)
	meta, err := s.scan(ctx, func(d report.Device, _ []report.Check) error {
		if !s.history.Matches(d.Device) || d.Source.Environment != s.history.Environment {
			s.unbound = true
		}
		if keep(d.Device) {
			key := shiftDeviceKey(d.Device)
			if _, ok := s.members[key]; ok {
				return rejectedReport("report_device_mismatch", "报告存在重复设备")
			}
			s.members[key] = len(s.sources)
			s.sources = append(s.sources, report.Device{Device: d.Device, Source: d.Source})
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.meta = meta
	return ctx.Err()
}

func chooseShiftChecks(a, b *shiftSource, o issueOptions) (map[string]string, error) {
	if len(a.members)+len(b.members) == 0 {
		return nil, workflow.ErrNoTargets
	}
	if a.meta.Digest == b.meta.Digest {
		return nil, usageError("两份报告内容相同，请选择不同班次的报告")
	}
	var metas []assess.Meta
	seen := map[assess.RuleID]bool{}
	for _, src := range []*shiftSource{a, b} {
		for _, c := range src.meta.Report.Checks {
			if !seen[c.ID] {
				metas = append(metas, assess.Meta{ID: c.ID})
				seen[c.ID] = true
			}
		}
	}
	ids, err := o.selectedChecks(metas)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(ids))
	for _, id := range ids {
		public, err := bootstrap.ExportedRule(string(id))
		if err != nil {
			return nil, err
		}
		names[string(id)] = public
	}
	for _, src := range []*shiftSource{a, b} {
		for _, c := range src.meta.Report.Checks {
			if _, ok := names[string(c.ID)]; ok {
				src.checks = append(src.checks, c)
			}
		}
	}
	return names, nil
}

type shiftVisit func(issues.ShiftDevice, *report.Device) error

func (s *shiftSource) project(ctx context.Context, at time.Time, visit shiftVisit) error {
	meta, err := s.scan(ctx, func(d report.Device, _ []report.Check) error {
		key := shiftDeviceKey(d.Device)
		i, selected := s.members[key]
		if !selected {
			return nil
		}
		d.Source = s.sources[i].Source
		valid := s.history.Matches(d.Device) && d.Source.Environment == s.history.Environment
		v, err := issues.ObserveShift(ctx, s.history.Environment, &d, s.checks, at, valid)
		if err != nil {
			return err
		}
		v.ScopeChanged = valid && (d.Source.Reason == "scope_changed" || !s.history.MatchesScope(d.Device))
		return visit(v, &d)
	})
	if err != nil {
		return err
	}
	if meta.Digest != s.meta.Digest {
		return errors.New("读取期间报告已变化，请重新查询")
	}
	return ctx.Err()
}

func (s *shiftSource) info() shiftInfo {
	return shiftInfo{Historical: s.unbound, Digest: s.meta.Digest, Generated: s.meta.Report.GeneratedAt, Partial: s.meta.Partial, Devices: len(s.members), Checks: len(s.checks)}
}

type shiftInfo struct {
	Historical bool            `json:"historical_members,omitempty"`
	Digest     evidence.Digest `json:"report_sha256"`
	Generated  time.Time       `json:"generated_at"`
	Partial    bool            `json:"partial"`
	Devices    int             `json:"devices"`
	Checks     int             `json:"checks"`
}

func shiftRuleDelta(a, b *shiftSource, names map[string]string) []string {
	present := map[assess.RuleID]bool{}
	for _, c := range a.checks {
		present[c.ID] = true
	}
	var missing []string
	for _, c := range b.checks {
		if !present[c.ID] {
			missing = append(missing, names[string(c.ID)])
		}
	}
	slices.Sort(missing)
	return missing
}

// Match opaque custom selectors against this archived catalog, never the
// current settings. Preserve native exact names for authorized local callers.
func (o issueOptions) selectedChecks(metas []assess.Meta) ([]assess.RuleID, error) {
	checks := slices.Clone(o.checks)
	var aliases map[string]string
	for i, id := range checks {
		key := strings.TrimSpace(id)
		if !strings.HasPrefix(key, bootstrap.PrivateRulePrefix) {
			continue
		}
		if aliases == nil {
			aliases = make(map[string]string)
			for _, m := range metas {
				name, err := bootstrap.ExportedRule(string(m.ID))
				if err != nil {
					return nil, err
				}
				if strings.HasPrefix(name, bootstrap.PrivateRulePrefix) {
					aliases[name] = string(m.ID)
				}
			}
		}
		raw, ok := aliases[key]
		if !ok {
			return nil, workflow.ErrUnknownCheck
		}
		checks[i] = raw
	}
	return workflow.SelectChecks(metas, o.topics, checks)
}
