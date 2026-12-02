package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

// Device failure codes are safe for operator reports.
const (
	CodeRead        = "read_failed"
	CodeUnsupported = "unsupported_vendor"
	CodeParse       = "parse_failed"
	CodeExtract     = "extract_failed"
	CodeCancelled   = "cancelled"
	CodePolicy      = "policy_failed"
	CodeCheck       = "check_failed"
)

// ErrNoTargets means the selector matched no inventory rows.
var ErrNoTargets = errors.New("workflow: no targets matched")

// Target holds one inventory row. Read is bound to the immutable scan which
// produced the row and returns provenance even on an integrity failure.
type Target struct {
	Device device.Device
	Source report.Source
	Read   func(context.Context) (string, report.Source, error)
	// ReadArchived supplies peer evidence without accessing an unselected device.
	ReadArchived func(context.Context) (string, report.Source, error)
}

// Source indexes the inventory once per operation, including unavailable targets.
type Source interface {
	Scan(ctx context.Context) ([]Target, error)
}

// Vendors picks the extractor by inventory identity or configuration.
type Vendors interface {
	For(d device.Device, text string) (baseline.Extractor, bool)
}

// Options configure a Runner.
type Options struct {
	WiredAccess    func(*baseline.Posture, evidence.Coverage, assess.Policy, map[assess.RuleID]map[string]string) *baseline.PortAssessment
	Observed       func(*baseline.Posture, evidence.Coverage) map[assess.RuleID][]string
	Workers        int
	Classify       func(device.Device) device.Device
	Now            func() time.Time
	Logger         *slog.Logger
	ValidateParams func(string, map[string]any) error
	SensitiveParam func(string, string) bool
}

// Runner runs checks and extractions safely across concurrent invocations.
type Runner struct {
	src      Source
	vendors  Vendors
	policy   *policy.Policy
	catalog  *assess.Catalog[*baseline.Posture]
	o        Options
	checks   []report.Check
	dialects []evidence.Dimension
	mu       sync.Mutex
	profiles map[string]*profile
}

type profile struct {
	engine    *assess.Engine[*baseline.Posture]
	overrides map[assess.RuleID]assess.RulePolicy
}

// New builds a runner from its ports and validates the catalog and options.
func New(src Source, vendors Vendors, pol *policy.Policy, catalog *assess.Catalog[*baseline.Posture], o Options) (*Runner, error) {
	if err := pol.Validate(catalog.IDs()); err != nil {
		return nil, err
	}
	if o.Workers < 0 || o.Workers > batch.MaxWorkers {
		return nil, fmt.Errorf("%w: workers must be between 0 and %d", policy.ErrInvalid, batch.MaxWorkers)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.SensitiveParam == nil {
		// Without a classifier, an injected catalog may declare secret-valued parameters.
		o.SensitiveParam = func(string, string) bool { return true }
	}
	r := &Runner{src: src, vendors: vendors, policy: pol, catalog: catalog, o: o, profiles: map[string]*profile{}}
	for rule := range catalog.Rules() {
		m := rule.Meta()
		c := report.Declaration(m, o.SensitiveParam)
		if text, ok := rule.(interface{ DefinitionDigest() evidence.Digest }); ok {
			c.Definition = text.DefinitionDigest()
		}
		r.checks = append(r.checks, c)
		for _, dim := range m.Requires {
			if strings.HasPrefix(string(dim), "dialect.") && !slices.Contains(r.dialects, dim) {
				r.dialects = append(r.dialects, dim)
			}
		}
	}
	return r, nil
}

// Extracted binds the model and coverage to the exact selected backup.
type Extracted struct {
	Device     device.Device
	Vendor     string
	Source     report.Source
	Extraction baseline.Extraction
	Error      string
}

// DeviceResult projects extraction evidence into a report without retaining the configuration.
func (x Extracted) DeviceResult() report.Device {
	d := report.Device{Device: x.Device, Vendor: x.Vendor, Source: x.Source, Coverage: x.Extraction.Coverage,
		Issues: x.Extraction.Issues, Error: x.Error, Reason: x.Source.Reason, Results: []report.Result{}}
	if p := x.Extraction.Posture; p != nil && d.Coverage.Complete(baseline.FacetSNMP) {
		d.SNMPVersions = p.SNMP.ActiveVersions()
	}
	return d
}

// Extract loads each selected target once and retains unavailable rows with their coverage.
func (r *Runner) Extract(ctx context.Context, sel device.Selector) ([]Extracted, error) {
	selection, err := r.Select(ctx, sel)
	if err != nil {
		return nil, err
	}
	ts := selection.targets
	return runTargets(ctx, ts, r.o, batch.Events[Extracted]{}, func(ctx context.Context, i int) Extracted { return r.extract(ctx, ts[i]) },
		func(i int, code string) Extracted { return r.unavailable(ts[i], code) })
}

// Selection binds the classified targets and the peer inventory to one source scan.
type Selection struct{ all, targets []Target }

// Devices lists the selected identities, including rows with unavailable configurations.
func (s Selection) Devices() []device.Device {
	out := make([]device.Device, len(s.targets))
	for i, t := range s.targets {
		out[i] = t.Device.Clone()
	}
	return out
}

// ForDevice narrows the captured selection while retaining its peer inventory.
func (s Selection) ForDevice(d device.Device) (Selection, error) {
	var match *Target
	for i := range s.targets {
		t := &s.targets[i]
		if device.Compare(t.Device, d) != 0 || t.Device.Name != d.Name {
			continue
		}
		if match != nil {
			return Selection{}, fmt.Errorf("workflow: ambiguous target %q", d.ID)
		}
		match = t
	}
	if match == nil {
		return Selection{}, ErrNoTargets
	}
	return Selection{all: s.all, targets: []Target{*match}}, nil
}

// Select captures the source once. Later checks use the read functions from that scan.
func (r *Runner) Select(ctx context.Context, sel device.Selector) (Selection, error) {
	all, err := r.allTargets(ctx)
	if err != nil {
		return Selection{}, err
	}
	ts, err := selectedTargets(all, sel)
	return Selection{all: all, targets: ts}, err
}

// Devices returns the matching, classified inventory identities.
func (r *Runner) Devices(ctx context.Context, sel device.Selector) ([]device.Device, error) {
	selected, err := r.Select(ctx, sel)
	return selected.Devices(), err
}

type applied struct {
	resolved policy.Resolved
	profile  *profile
}

// Check checks every rule for the selected targets.
func (r *Runner) Check(ctx context.Context, sel device.Selector) (report.Report, error) {
	return r.CheckRules(ctx, sel, nil, batch.Events[report.Device]{})
}

// CheckDevice constrains acquisition to exactly one inventory identity.
func (r *Runner) CheckDevice(ctx context.Context, sel device.Selector, name string) (report.Report, error) {
	if name == "" {
		return report.Report{}, ErrNoTargets
	}
	s, err := r.Select(ctx, sel)
	if err != nil {
		return report.Report{}, err
	}
	var matches []Target
	for _, t := range s.targets {
		if MatchesDevice(t.Device, name) {
			matches = append(matches, t)
		}
	}
	if len(matches) == 0 {
		return report.Report{}, ErrNoTargets
	}
	if len(matches) != 1 {
		return report.Report{}, fmt.Errorf("workflow: multiple devices match %q", name)
	}
	s.targets = matches
	return r.CheckSelection(ctx, s, nil, batch.Events[report.Device]{})
}

// MatchesDevice recognizes exact management addresses, IDs and inventory names.
func MatchesDevice(d device.Device, name string) bool {
	return strings.EqualFold(d.Name, name) || d.ID == name || (d.Mgmt.IsValid() && d.Mgmt.String() == name)
}

// CheckWithEvents reports per-device progress for the full rule catalog.
func (r *Runner) CheckWithEvents(ctx context.Context, sel device.Selector, events batch.Events[report.Device]) (report.Report, error) {
	return r.CheckRules(ctx, sel, nil, events)
}

// CheckRules validates rule selection before inspecting the source.
func (r *Runner) CheckRules(ctx context.Context, sel device.Selector, ids []assess.RuleID, events batch.Events[report.Device]) (report.Report, error) {
	scope, err := r.ruleScope(ids)
	if err != nil {
		return report.Report{}, err
	}
	selection, err := r.Select(ctx, sel)
	if err != nil {
		return report.Report{}, err
	}
	return r.checkSelection(ctx, selection, scope, events, nil)
}

// CheckSelection evaluates an already selected inventory without rescanning it.
func (r *Runner) CheckSelection(ctx context.Context, selection Selection, ids []assess.RuleID, events batch.Events[report.Device]) (report.Report, error) {
	scope, err := r.ruleScope(ids)
	if err != nil {
		return report.Report{}, err
	}
	return r.checkSelection(ctx, selection, scope, events, nil)
}

func (r *Runner) checkSelection(ctx context.Context, selection Selection, scope ruleScope, events batch.Events[report.Device], emit assessmentOutput) (report.Report, error) {
	ts := selection.targets
	if len(ts) == 0 {
		return report.Report{}, ErrNoTargets
	}
	now := r.o.Now()
	checks := slices.DeleteFunc(slices.Clone(r.checks), func(c report.Check) bool { return scope.excluded[c.ID] })
	policies := make([]applied, len(ts))
	for i, t := range ts {
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}
		resolved, err := r.policy.ResolveFor(t.Device, now, scope.known, scope.selected)
		if err == nil {
			// The engine validates all rule parameters, including those disabled by the filter.
			for id := range scope.excluded {
				rp := resolved.Policy.Rules[id]
				rp.Enabled = new(false)
				resolved.Policy.Rules[id] = rp
			}
			policies[i].resolved = resolved
			policies[i].profile, err = r.profile(resolved.Policy)
		}
		if err != nil {
			invalid := report.Device{Device: t.Device, Source: t.Source, Error: CodePolicy}
			return report.NewWithChecks(now, checks, []report.Device{invalid}), fmt.Errorf("%w: %w", policy.ErrInvalid, err)
		}
	}
	evaluate := func(ctx context.Context, i int, x Extracted) report.Device {
		d := r.evaluate(ctx, x, policies[i], checks, scope)
		if emit != nil {
			return emit(d, x.Extraction.Posture, checks)
		}
		return d
	}
	var results []report.Device
	var err error
	if scope.topology() {
		peers := selection.all
		if scope.excluded["nac.ports"] {
			peers = ts
		}
		results, err = r.checkTargets(ctx, peers, ts, events, evaluate)
	} else {
		results, err = runTargets(ctx, ts, r.o, events, func(ctx context.Context, i int) report.Device {
			return evaluate(ctx, i, r.extract(ctx, ts[i]))
		}, func(i int, code string) report.Device { return evaluate(ctx, i, r.unavailable(ts[i], code)) })
	}
	return report.NewWithChecks(now, checks, results), err
}

func (r *Runner) allTargets(ctx context.Context) ([]Target, error) {
	all, err := r.src.Scan(ctx)
	if err != nil || r.o.Classify == nil {
		return all, err
	}
	all = slices.Clone(all)
	for i := range all {
		all[i].Device = r.o.Classify(all[i].Device)
	}
	return all, nil
}

func selectedTargets(all []Target, sel device.Selector) ([]Target, error) {
	out := make([]Target, 0, len(all))
	for _, t := range all {
		if sel.Match(t.Device) {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	return out, nil
}

// runTargets parallelizes readable devices. Invalid addresses and duplicate
// inventory rows still receive individual results without becoming batch jobs.
func runTargets[T any](ctx context.Context, ts []Target, o Options, events batch.Events[T], run func(context.Context, int) T, unavailable func(int, string) T) ([]T, error) {
	out := make([]T, len(ts))
	var devices []device.Device
	indices := make(map[string]int)
	for i, t := range ts {
		if t.Source.Status != backup.StatusAvailable {
			if events.Started != nil {
				events.Started(t.Device)
			}
			out[i] = unavailable(i, CodeRead)
			if events.Finished != nil {
				events.Finished(batch.Result[T]{Device: t.Device, Value: out[i], State: batch.StateSucceeded})
			}
			continue
		}
		indices[t.Device.ID] = i
		devices = append(devices, t.Device)
	}
	rep, err := batch.Run(ctx, devices, batch.Options[T]{Workers: o.Workers, Now: o.Now, Events: events,
		Task: func(ctx context.Context, d device.Device) (T, error) { return run(ctx, indices[d.ID]), nil },
	})
	for _, res := range rep.Results {
		i := indices[res.Device.ID]
		if res.State == batch.StateSucceeded {
			out[i] = res.Value
		} else {
			out[i] = unavailable(i, CodeCancelled)
		}
	}
	return out, err
}

func (r *Runner) unavailable(t Target, code string) Extracted {
	adapter, ok := r.vendors.For(t.Device, "")
	if !ok {
		adapter = nil
	}
	return r.failed(t, code, adapter)
}

func (r *Runner) failed(t Target, code string, adapter baseline.Extractor) Extracted {
	x := Extracted{Device: t.Device, Source: t.Source, Error: code}
	if adapter != nil {
		x.Vendor = adapter.Vendor()
		supported := adapter.Facets()
		entries := map[evidence.Dimension]evidence.Status{}
		for _, f := range baseline.Facets() {
			entries[f] = evidence.StatusUnsupported
			if slices.Contains(supported, f) {
				entries[f] = evidence.StatusFailed
			}
		}
		for _, d := range r.dialects {
			entries[d] = evidence.StatusUnsupported
		}
		entries[baseline.DialectFacet(x.Vendor)] = evidence.StatusFailed
		x.Extraction.Coverage, _ = evidence.NewCoverage(entries)
	}
	return x
}

func (r *Runner) extract(ctx context.Context, t Target) Extracted {
	text, src, err := t.Read(ctx)
	t.Source = src
	if err != nil {
		var coded interface{ SourceReason() string }
		if t.Source.Reason == "" && errors.As(err, &coded) {
			t.Source.Reason = coded.SourceReason()
		}
		return r.unavailable(t, CodeRead)
	}
	adapter, ok := r.vendors.For(t.Device, text)
	if !ok {
		return r.unavailable(t, CodeUnsupported)
	}
	doc, err := config.Parse(ctx, text, adapter.Dialect(), parse.Limits{})
	if err != nil {
		return r.failed(t, CodeParse, adapter)
	}
	t.Source.Digest = doc.RawDigest()
	ex, err := adapter.Extract(ctx, t.Device, doc)
	if err != nil {
		return r.failed(t, CodeExtract, adapter)
	}
	for i, issue := range ex.Issues {
		if issue.Source != nil {
			ref := *issue.Source
			ref.Digest = t.Source.Digest
			ex.Issues[i].Source = &ref
		}
	}
	for _, dim := range r.dialects {
		if dim != baseline.DialectFacet(adapter.Vendor()) {
			ex.Coverage = ex.Coverage.With(dim, evidence.StatusUnsupported)
		}
	}
	return Extracted{Device: t.Device, Source: t.Source, Vendor: adapter.Vendor(), Extraction: ex}
}

func (r *Runner) evaluate(ctx context.Context, x Extracted, p applied, checks []report.Check, scope ruleScope) report.Device {
	d := x.DeviceResult()
	d.EnabledBy = p.resolved.EnabledBy
	d.SiteParameters = p.resolved.SiteParameters
	d.Layers, d.ExpiredWaivers, d.Policy = p.resolved.Layers, p.resolved.Expired, p.profile.overrides
	if len(scope.excluded) > 0 {
		d.Policy = maps.Clone(d.Policy)
		d.EnabledBy = maps.Clone(d.EnabledBy)
		d.SiteParameters = maps.Clone(d.SiteParameters)
		for id := range scope.excluded {
			delete(d.Policy, id)
			delete(d.EnabledBy, id)
			delete(d.SiteParameters, id)
		}
	}
	if x.Error != "" {
		for _, c := range checks {
			o := assess.RuleOutcome{Rule: c.ID, State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence, Missing: d.Coverage.Missing(c.Requires...)}
			if rp := d.Policy[c.ID]; rp.Enabled != nil && !*rp.Enabled {
				o = assess.RuleOutcome{Rule: c.ID, State: assess.RuleDisabled}
			}
			d.Rules = append(d.Rules, o)
		}
		return d
	}
	model := *x.Extraction.Posture
	d.Wired = model.NAC.Wired
	if scope.wired() && r.o.WiredAccess != nil {
		model.PortAccess = r.o.WiredAccess(&model, d.Coverage, p.resolved.Policy, p.resolved.ParamLayers)
	}
	if model.PortAccess != nil {
		d.WiredDeployment = &model.PortAccess.Deployment
	}
	a, err := p.profile.engine.Run(ctx, &model, x.Extraction.Coverage)
	a.Rules = slices.DeleteFunc(a.Rules, func(o assess.RuleOutcome) bool { return scope.excluded[o.Rule] })
	if slices.ContainsFunc(a.Rules, func(o assess.RuleOutcome) bool {
		return o.Rule == "nac.ports" && o.State == assess.RuleRan
	}) {
		d.PortAccess = model.PortAccess
	}
	if err != nil {
		d.Error = CodeCheck
		if ctx.Err() != nil {
			d.Error = CodeCancelled
		}
	}
	if r.o.Observed != nil {
		d.Observed = r.o.Observed(x.Extraction.Posture, x.Extraction.Coverage)
		for id := range scope.excluded {
			delete(d.Observed, id)
		}
		for _, o := range a.Rules {
			if o.State != assess.RuleRan {
				delete(d.Observed, o.Rule)
			}
		}
	}
	d.Rules = a.Rules
	for _, f := range a.Findings {
		res := report.Result{Finding: f}
		if w, ok := r.waiver(p.resolved, &model, f); ok {
			res.Waiver = &report.Waiver{ID: w.ID, Reason: w.Reason, Owner: w.Owner, Expires: w.Expires}
		}
		d.Results = append(d.Results, res)
	}
	return d
}

func (r *Runner) profile(p assess.Policy) (*profile, error) {
	key, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("workflow: policy key: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v := r.profiles[string(key)]; v != nil {
		return v, nil
	}
	engine, err := assess.NewEngine(r.catalog, p, assess.Options{Logger: r.o.Logger})
	if err != nil {
		return nil, err
	}
	if r.o.ValidateParams != nil {
		for _, id := range slices.Sorted(maps.Keys(p.Rules)) {
			if err := r.o.ValidateParams(string(id), p.Rules[id].Params); err != nil {
				return nil, err
			}
		}
	}
	v := &profile{engine: engine, overrides: report.SafePolicy(p, r.o.SensitiveParam)}
	r.profiles[string(key)] = v
	return v, nil
}

// waiver preserves name-based policy subjects for rules that migrated to a
// safe public locator. Neither report results nor logs receive the old value.
func (r *Runner) waiver(resolved policy.Resolved, posture *baseline.Posture, f assess.Finding) (policy.Waiver, bool) {
	rule, _ := r.catalog.Lookup(f.Rule)
	if migrated, ok := rule.(interface {
		PreviousWaiverSubject(p *baseline.Posture, f assess.Finding) (kind string, path secret.Secret)
	}); ok {
		return resolved.WaiverWithPreviousSubject(f, func() (string, secret.Secret) { return migrated.PreviousWaiverSubject(posture, f) })
	}
	return resolved.Waiver(f)
}
