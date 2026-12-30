package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/backup"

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
	CodeCancelled   = string(failure.CodeCancelled)
	CodeTimeout     = string(failure.CodeTimeout)
	CodeInternal    = string(failure.CodeInternal)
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
	// PeerOnly is inventory context. Its Read is nil and it cannot be selected.
	PeerOnly bool
	// ReadArchived supplies peer evidence without accessing an unselected device.
	ReadArchived func(context.Context) (string, report.Source, error)
}

// Source indexes the inventory once per operation, including unavailable targets.
type Source interface {
	Scan(ctx context.Context) (Scan, error)
}

// Vendors picks the extractor by inventory identity or configuration.
type Vendors interface {
	For(d device.Device, text string) (baseline.Extractor, bool)
}

// Options configure a Runner.
type Options struct {
	WiredAccess    func(*baseline.Posture, evidence.Coverage, assess.Policy, map[assess.RuleID]map[string]string) *baseline.PortAssessment
	ObservedRules  func(*baseline.Posture, evidence.Coverage, []assess.RuleOutcome) map[assess.RuleID][]string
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
}

// New builds a runner from its ports and validates the catalog and options.
func New(src Source, vendors Vendors, pol *policy.Policy, catalog *assess.Catalog[*baseline.Posture], o Options) (*Runner, error) {
	if err := pol.ValidateParameters(catalog.Metas()); err != nil {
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
	r := &Runner{src: src, vendors: vendors, policy: pol, catalog: catalog, o: o}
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
	AssessedAt time.Time // clock sampled after a successful read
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
	return Project(ctx, r, sel, func(x Extracted) Extracted { return x })
}

// Project reduces each result within its worker, so a fleet survey or
// coverage query need not retain every parsed device. The projection must
// be pure and safe for concurrent use, including unavailable results.
func Project[T any](ctx context.Context, r *Runner, sel device.Selector, project func(Extracted) T) ([]T, error) {
	selection, err := r.Select(ctx, sel)
	if err != nil {
		return nil, err
	}
	ts := selection.targets
	devices := selection.Devices()
	if err := collection.ValidateTargets(ctx, devices); err != nil {
		return nil, err
	}
	if err := r.ValidateDevices(ctx, devices); err != nil {
		return nil, err
	}
	return withReadView(ctx, selection.scan.WithReadView, devices, func(ctx context.Context) ([]T, error) {
		return runTargets(ctx, ts, r.o, batch.Events[T]{}, func(ctx context.Context, i int) T { return project(r.extract(ctx, ts[i])) },
			func(i int, code string) T { return project(r.unavailable(ts[i], code)) })
	})
}

type applied struct {
	resolved policy.Resolved
	engine   *assess.Engine[*baseline.Posture]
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
	// Authorize the final selection, after single-device narrowing and before
	// any worker can read configuration. Archived peers stay outside this set.
	devices := selection.Devices()
	if err := collection.ValidateTargets(ctx, devices); err != nil {
		return report.Report{}, err
	}
	now := r.o.Now()
	prepared, err := r.prepare(ctx, ts, scope, now)
	if err != nil {
		if prepared.invalid != nil {
			return report.NewWithChecks(now, prepared.checks, []report.Device{*prepared.invalid}), err
		}
		return report.Report{}, err
	}
	checks, policies := prepared.checks, prepared.policies
	evaluate := func(ctx context.Context, i int, x Extracted) report.Device {
		// A deadline can expire after the visitor ran but before batch.Run
		// classified its result. Never visit the same device twice.
		if policies[i].engine == nil {
			return x.DeviceResult()
		}
		d := r.evaluate(ctx, x, policies[i], checks, scope)
		policies[i] = applied{}
		if emit != nil {
			return emit(d, x.Extraction.Posture, checks)
		}
		return d
	}
	work := selectionBatch{selection: selection, devices: devices, events: events, topology: scope.topology()}
	results, err := r.walkSelection(ctx, work, evaluate)
	if err != nil && results == nil {
		return report.Report{}, err
	}
	rep := report.NewWithChecks(now, checks, results)
	rep.StandardDigest = r.policy.Digest()
	return rep, err
}

type preparedChecks struct {
	checks   []report.Check
	policies []applied
	invalid  *report.Device
}

// Resolve both policy and engine before opening any evidence.
func (r *Runner) prepare(
	ctx context.Context,
	ts []Target,
	scope ruleScope,
	now time.Time,
) (preparedChecks, error) {
	checks := slices.DeleteFunc(slices.Clone(r.checks), func(c report.Check) bool { return scope.excluded[c.ID] })
	policies := make([]applied, len(ts))
	profiles := make(profileCache)
	for i, t := range ts {
		if err := ctx.Err(); err != nil {
			return preparedChecks{}, err
		}
		resolved, err := r.policy.ResolveFor(t.Device, now, scope.known, scope.selected)
		if err == nil {
			policies[i].resolved = resolved
			policies[i].engine, err = r.engine(profiles, resolved.Policy, scope.excluded)
		}
		if err != nil {
			invalid := report.Device{Device: t.Device, Source: t.Source, Error: CodePolicy}
			return preparedChecks{checks: checks, invalid: &invalid}, fmt.Errorf("%w: %w", policy.ErrInvalid, err)
		}
	}

	return preparedChecks{checks: checks, policies: policies}, nil
}

type selectionBatch struct {
	selection Selection
	devices   []device.Device
	events    batch.Events[report.Device]
	topology  bool
}

func (r *Runner) walkSelection(
	ctx context.Context,
	b selectionBatch,
	evaluate func(context.Context, int, Extracted) report.Device,
) ([]report.Device, error) {
	selection, events := b.selection, b.events
	ts := selection.targets
	return withReadView(ctx, selection.scan.WithReadView, b.devices, func(ctx context.Context) ([]report.Device, error) {
		if b.topology {
			return r.checkTargets(ctx, selection.scan.Targets, ts, events, evaluate)
		}
		return runTargets(ctx, ts, r.o, events, func(ctx context.Context, i int) report.Device {
			return evaluate(ctx, i, r.extract(ctx, ts[i]))
		}, func(i int, code string) report.Device { return evaluate(ctx, i, r.unavailable(ts[i], code)) })
	})
}

// runTargets parallelizes readable devices. Invalid addresses and duplicate
// inventory rows still receive individual results without becoming batch jobs.
func runTargets[T any](ctx context.Context, ts []Target, o Options, events batch.Events[T], run func(context.Context, int) T, unavailable func(int, string) T) ([]T, error) {
	out := make([]T, len(ts))
	devices := make([]device.Device, 0, len(ts))
	indices := make(map[string]int, len(ts))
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
	// Worker failures and skipped jobs need the same final row in both
	// progress and the report. Fill them after the batch has joined.
	workerEvents := events
	if events.Finished != nil {
		workerEvents.Finished = func(res batch.Result[T]) {
			if res.State == batch.StateSucceeded {
				events.Finished(res)
			}
		}
	}
	rep, err := batch.Run(ctx, devices, batch.Options[T]{Workers: o.Workers, Now: o.Now, Events: workerEvents,
		Task: func(ctx context.Context, d device.Device) (T, error) {
			value := run(ctx, indices[d.ID])
			return value, ctx.Err()
		},
	})
	for _, res := range rep.Results {
		i := indices[res.Device.ID]
		if res.State != batch.StateSucceeded {
			if res.Err == nil {
				res.Err = ctx.Err()
				res.Codes = failure.Classify(res.Err)
			}
			code := failure.Primary(res.Err)
			if code == failure.CodeUnset {
				code = failure.CodeInternal
			}
			res.Value = unavailable(i, string(code))
			if events.Finished != nil {
				events.Finished(res)
			}
		}
		out[i] = res.Value
	}

	return out, err
}

func (r *Runner) unavailable(t Target, code string) Extracted {
	if code == CodeInternal {
		// The adapter itself may have panicked. Do not call it again.
		return r.failed(t, code, nil)
	}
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
		return r.unavailable(t, cmp.Or(string(capture.ParseFailure(err)), CodeRead))
	}
	// A live read can finish after the policy resolution clock.
	at := r.o.Now()
	t.Source = src.ForAssessment(at)
	if registry, ok := r.vendors.(interface{ ConflictingDialect(d device.Device) bool }); ok && registry.ConflictingDialect(t.Device) {
		t.Source.Reason = "conflicting_dialect"
		return r.failed(t, CodeUnsupported, nil)
	}
	adapter, ok := r.vendors.For(t.Device, text)
	if !ok {
		return r.unavailable(t, CodeUnsupported)
	}
	doc, err := config.Parse(ctx, text, adapter.Dialect(), parse.Limits{})
	if err != nil {
		return r.failed(t, cmp.Or(string(capture.ParseFailure(err)), CodeParse), adapter)
	}
	t.Source.Digest = doc.RawDigest()
	ex, err := adapter.Extract(ctx, t.Device, doc)
	if err != nil || ex.Posture == nil {
		return r.failed(t, cmp.Or(string(capture.ParseFailure(err)), CodeExtract), adapter)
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
	return Extracted{Device: t.Device, Source: t.Source, Vendor: adapter.Vendor(), Extraction: ex, AssessedAt: at}
}

// Select from sparse overrides, leaving the full resolved policy available
// for cross-rule dependencies. Only visible parameters need redaction.
func selectedValues[T any](values map[assess.RuleID]T, scope ruleScope) map[assess.RuleID]T {
	if len(scope.excluded) == 0 || len(values) == 0 {
		return values
	}
	selected := make(map[assess.RuleID]T, min(len(scope.selected), len(values)))
	for id, v := range values {
		if !scope.excluded[id] {
			selected[id] = v
		}
	}
	return selected
}

func (r *Runner) evaluate(ctx context.Context, x Extracted, p applied, checks []report.Check, scope ruleScope) report.Device {
	d := x.DeviceResult()
	d.EnabledBy = selectedValues(p.resolved.EnabledBy, scope)
	d.SeverityBy = selectedValues(p.resolved.SeverityBy, scope)
	d.ParamLayers = selectedValues(p.resolved.ParamLayers, scope)
	d.ParamSources = selectedValues(p.resolved.ParamSources, scope)
	d.SiteParameters = selectedValues(p.resolved.SiteParameters, scope)
	d.Layers, d.ExpiredWaivers = p.resolved.Layers, p.resolved.Expired
	visible := p.resolved.Policy
	visible.Rules = selectedValues(visible.Rules, scope)
	d.Policy = report.SafePolicy(visible, r.o.SensitiveParam)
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
	d.PeerCollections = peerCollections(model.Interfaces)
	if scope.wired() && r.o.WiredAccess != nil {
		// Keep the deployment parameters from nac.dot1x even if only
		// nac.ports ran. Conversely, a deployment-only query does not
		// enable port enforcement.
		wired := p.resolved.Policy
		if scope.excluded["nac.ports"] {
			wired.Rules = maps.Clone(wired.Rules)
			rp := wired.Rules["nac.ports"]
			rp.Enabled = new(false)
			wired.Rules["nac.ports"] = rp
		}
		model.PortAccess = r.o.WiredAccess(&model, d.Coverage, wired, p.resolved.ParamLayers)
	}
	if model.PortAccess != nil {
		d.WiredDeployment = &model.PortAccess.Deployment
	}
	a, err := p.engine.Run(ctx, &model, x.Extraction.Coverage)
	if slices.ContainsFunc(a.Rules, func(o assess.RuleOutcome) bool {
		return o.Rule == "nac.ports" && o.State == assess.RuleRan
	}) {
		d.PortAccess = model.PortAccess
	}
	if err != nil {
		d.Error = cmp.Or(string(capture.ParseFailure(cmp.Or(ctx.Err(), err))), CodeCheck)
	}
	if r.o.ObservedRules != nil {
		d.Observed = r.o.ObservedRules(x.Extraction.Posture, x.Extraction.Coverage, a.Rules)
	}
	d.Rules = a.Rules
	for _, f := range a.Findings {
		r.recordFinding(&d, p.resolved, &model, f)
	}
	r.recordObjects(&d, &model, p.resolved.Policy)
	return d
}

func (r *Runner) recordFinding(d *report.Device, resolved policy.Resolved, p *baseline.Posture, f assess.Finding) {
	var group *report.Waiver
	if w, ok := r.waiver(resolved, p, f); ok {
		group = accepted(w)
	}
	rule, _ := r.catalog.Lookup(f.Rule)
	split, ok := rule.(interface {
		SplitMembers(p *baseline.Posture, f assess.Finding, selected func(assess.Subject) bool) []assess.Finding
	})
	if !ok || !resolved.HasSubjectWaiver(f.Rule) {
		d.Results = append(d.Results, report.Result{Finding: f, Waiver: group})
		return
	}
	waivers := map[string]*report.Waiver{f.Subject.String(): group}
	parts := split.SplitMembers(p, f, func(member assess.Subject) bool {
		w, selected := resolved.MemberWaiver(f, member)
		if selected {
			waivers[member.String()] = accepted(w)
		}
		return selected
	})
	for _, part := range parts {
		d.Results = append(d.Results, report.Result{Finding: part, Waiver: waivers[part.Subject.String()]})
	}
	if i := slices.IndexFunc(d.Rules, func(o assess.RuleOutcome) bool { return o.Rule == f.Rule }); i >= 0 {
		d.Rules[i].Findings += len(parts) - 1
	}
}

func accepted(w policy.Waiver) *report.Waiver {
	return &report.Waiver{ID: w.ID, Reason: w.Reason, Owner: w.Owner, Expires: w.Expires}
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

func peerCollections(ports []baseline.Interface) []string {
	var ids []string
	for _, port := range ports {
		if id := port.Link.PeerBatchID; id != "" && port.Link.Confirmed() {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	return ids
}
