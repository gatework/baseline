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
)

// ErrNoTargets means the selector matched no inventory rows.
var ErrNoTargets = errors.New("workflow: no targets matched")

// Target holds one inventory row. Read is bound to the immutable scan which
// produced the row and returns provenance even on an integrity failure.
type Target struct {
	Device device.Device
	Source report.Source
	Read   func(context.Context) (string, report.Source, error)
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
	WiredPorts     func(*baseline.Posture, assess.RulePolicy, map[string]string) *baseline.PortAssessment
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
	r := &Runner{src: src, vendors: vendors, policy: pol, catalog: catalog, o: o, profiles: map[string]*profile{}}
	for _, m := range catalog.Metas() {
		r.checks = append(r.checks, report.Declaration(m, o.SensitiveParam))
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
		Issues: x.Extraction.Issues, Error: x.Error, Results: []report.Result{}}
	if p := x.Extraction.Posture; p != nil && d.Coverage.Complete(baseline.FacetSNMP) {
		d.SNMPVersions = p.SNMP.ActiveVersions()
	}
	return d
}

// Extract loads each selected target once and retains unavailable rows with their coverage.
func (r *Runner) Extract(ctx context.Context, sel device.Selector) ([]Extracted, error) {
	ts, err := r.targets(ctx, sel)
	if err != nil {
		return nil, err
	}
	return runTargets(ctx, ts, r.o, func(ctx context.Context, i int) Extracted { return r.extract(ctx, ts[i]) },
		func(i int, code string) Extracted { return r.unavailable(ts[i], code) })
}

type applied struct {
	resolved policy.Resolved
	profile  *profile
}

// Check resolves and validates every selected policy before opening a configuration.
func (r *Runner) Check(ctx context.Context, sel device.Selector) (report.Report, error) {
	return r.check(ctx, sel, "")
}

// CheckDevice constrains an explanation to one exact inventory identity before
// performing any acquisition. Duplicate names must be disambiguated by selector.
func (r *Runner) CheckDevice(ctx context.Context, sel device.Selector, name string) (report.Report, error) {
	if name == "" {
		return report.Report{}, ErrNoTargets
	}
	return r.check(ctx, sel, name)
}

// MatchesDevice accepts an exact inventory name, ID or management address.
func MatchesDevice(d device.Device, name string) bool {
	return strings.EqualFold(d.Name, name) || d.ID == name || (d.Mgmt.IsValid() && d.Mgmt.String() == name)
}

func (r *Runner) check(ctx context.Context, sel device.Selector, name string) (report.Report, error) {
	all, err := r.allTargets(ctx)
	if err != nil {
		return report.Report{}, err
	}
	ts, err := selectedTargets(all, sel)
	if err != nil {
		return report.Report{}, err
	}
	if name != "" {
		ts = slices.DeleteFunc(ts, func(t Target) bool { return !MatchesDevice(t.Device, name) })
		if len(ts) == 0 {
			return report.Report{}, ErrNoTargets
		}
		if len(ts) > 1 {
			return report.Report{}, fmt.Errorf("workflow: multiple devices match %q", name)
		}
	}
	now := r.o.Now()
	policies := make([]applied, len(ts))
	ids := r.catalog.IDs()
	for i, t := range ts {
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}
		resolved, err := r.policy.Resolve(t.Device, now, ids)
		if err != nil {
			return report.Report{}, fmt.Errorf("%w: %w", policy.ErrInvalid, err)
		}
		p, err := r.profile(resolved.Policy)
		if err != nil {
			return report.Report{}, fmt.Errorf("%w: %w", policy.ErrInvalid, err)
		}
		policies[i] = applied{resolved, p}
	}
	results, err := r.checkTargets(ctx, all, ts, policies)
	if err != nil && ctx.Err() == nil {
		return report.Report{}, err
	}
	return report.New(now, r.checks, results), err
}

func (r *Runner) targets(ctx context.Context, sel device.Selector) ([]Target, error) {
	all, err := r.allTargets(ctx)
	if err != nil {
		return nil, err
	}
	return selectedTargets(all, sel)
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
func runTargets[T any](ctx context.Context, ts []Target, o Options, run func(context.Context, int) T, unavailable func(int, string) T) ([]T, error) {
	out := make([]T, len(ts))
	var devices []device.Device
	indices := make(map[string]int)
	for i, t := range ts {
		if t.Source.Status != backup.StatusAvailable {
			out[i] = unavailable(i, CodeRead)
			continue
		}
		indices[t.Device.ID] = i
		devices = append(devices, t.Device)
	}
	rep, err := batch.Run(ctx, devices, batch.Options[T]{Workers: o.Workers, Now: o.Now,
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

func (r *Runner) evaluate(ctx context.Context, x Extracted, p applied) report.Device {
	d := x.DeviceResult()
	d.EnabledBy = p.resolved.EnabledBy
	d.Layers, d.ExpiredWaivers, d.Policy = p.resolved.Layers, p.resolved.Expired, p.profile.overrides
	if x.Error != "" {
		for _, c := range r.checks {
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
	model.PortAccess = r.wiredPorts(&model, d.Coverage, p.resolved)
	if model.PortAccess != nil {
		d.WiredDeployment = &model.PortAccess.Deployment
	}
	a, err := p.profile.engine.Run(ctx, &model, x.Extraction.Coverage)
	for _, o := range a.Rules {
		if o.Rule == "nac.ports" && o.State == assess.RuleRan {
			d.PortAccess = model.PortAccess
			break
		}
	}
	if err != nil {
		d.Error = CodeCancelled
	}
	if r.o.Observed != nil {
		d.Observed = r.o.Observed(x.Extraction.Posture, x.Extraction.Coverage)
		for _, o := range a.Rules {
			if o.State != assess.RuleRan {
				delete(d.Observed, o.Rule)
			}
		}
	}
	d.Rules = a.Rules
	for _, f := range a.Findings {
		res := report.Result{Finding: f}
		if w, ok := p.resolved.Waiver(f); ok {
			res.Waiver = &report.Waiver{ID: w.ID, Reason: w.Reason, Owner: w.Owner, Expires: w.Expires}
		}
		d.Results = append(d.Results, res)
	}
	return d
}

func (r *Runner) wiredPorts(p *baseline.Posture, cov evidence.Coverage, resolved policy.Resolved) *baseline.PortAssessment {
	rp := resolved.Policy.Rules["nac.ports"]
	if r.o.WiredPorts == nil || !cov.Complete(baseline.FacetWiredPorts) {
		return nil
	}
	a := r.o.WiredPorts(p, rp, resolved.ParamLayers["nac.ports"])
	// Unreadable commands can leave gaps in the inventory. Known ports
	// retain their own findings, even on an otherwise incomplete device.
	if a != nil && p.NAC.Wired == baseline.WiredSwitch &&
		(cov.Status(baseline.FacetInterface) == evidence.StatusPartial || cov.Status(baseline.FacetNAC) == evidence.StatusPartial) {
		if len(a.Deployment.Interfaces) == 0 {
			a.Deployment.Status, a.Deployment.Reason = baseline.PortsUnknown, "partial_config"
		}
		if a.Status == baseline.PortsNotApplicable {
			a.Status = baseline.PortsUnknown
		}
		a.Reason = "partial_config"
	}
	return a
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
