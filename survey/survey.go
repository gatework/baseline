package survey

import (
	"cmp"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/drift"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

// Sample is one selected device, with its declared capabilities and the
// evidence available for this run. Posture is nil when capture failed.
type Sample struct {
	Device   device.Device
	Vendor   string
	Posture  *baseline.Posture
	Coverage evidence.Coverage
	// RecommendationEligible is established from source provenance at the
	// observation boundary. Its zero value permits display only.
	RecommendationEligible bool
}

// Value is one observed policy value and a sample of its devices.
type Value struct {
	Value   string   `json:"value"`
	Count   int      `json:"count"`
	Devices []string `json:"devices"`
}

// MixedDevice illustrates distinct values across one device's effective
// paths. An empty member is a path without a configured value.
type MixedDevice struct {
	Device string   `json:"device"`
	Values []string `json:"values"`
}

// Distribution measures a setting in one scope. Eligible is the consensus
// denominator: Observed + Absent + Unknown. Mixed is the subset of Observed
// with different values on different paths; each device casts at most one vote.
type Distribution struct {
	Check string `json:"check"`
	Param string `json:"param"`
	Scope string `json:"scope"`
	// Region identifies a site's parent if all its inventory records agree.
	Region        string        `json:"region,omitempty"`
	Eligible      int           `json:"eligible"`
	Observed      int           `json:"observed"`
	Absent        int           `json:"absent"`
	Unknown       int           `json:"unknown"`
	Unsupported   int           `json:"unsupported"`
	NotApplicable int           `json:"not_applicable"`
	Mixed         int           `json:"mixed"`
	MixedExamples []MixedDevice `json:"mixed_examples,omitempty"`
	Values        []Value       `json:"values"`
	// ReferenceValues shows single settings from readable but ineligible
	// observations. Their devices count in Unknown, never in Values.
	ReferenceValues []Value `json:"reference_values,omitempty"`
	Consensus       string  `json:"consensus,omitempty"`
	Share           float64 `json:"share"`
	Tied            bool    `json:"tied"`
	Reached         bool    `json:"reached"`
	Support         int     `json:"support"`
	Reason          string  `json:"reason,omitempty"`
}

// DefaultMinSamples is the least number of distinct devices that must
// agree in a single scope. Small sites may opt into a lower requirement.
const DefaultMinSamples = 3

// Options controls sampling and endpoint identity. Zero uses the defaults.
type Options struct {
	MinSamples     int
	ExactEndpoints bool
}

// Survey is the result of surveying a fleet.
type Survey struct {
	Devices        int            `json:"devices"`
	Quorum         float64        `json:"quorum"`
	MinSamples     int            `json:"min_samples"`
	ExactEndpoints bool           `json:"exact_endpoints,omitempty"`
	Distributions  []Distribution `json:"distributions"`
}

const maxSample = 5

// ErrInvalidQuorum indicates a threshold outside (0, 1].
var ErrInvalidQuorum = errors.New("survey: quorum must be greater than zero and at most one")

// ErrDuplicateDevice prevents counting multiple observations of one device, including renamed inventory entries.
var ErrDuplicateDevice = errors.New("survey: duplicate device ID or management address")

// ValidateQuorum checks the minimum fraction of eligible devices that must agree.
func ValidateQuorum(quorum float64) error {
	if quorum > 0 && quorum <= 1 {
		return nil
	}
	return ErrInvalidQuorum
}

// Observation retains only the survey dimensions and effective settings.
// It owns its values so workers can release the parsed configuration promptly.
type Observation struct {
	id, name, region, site string
	address                netip.Addr
	eligible, exact        bool
	settings               []setting
}

type setting struct {
	status        evidence.Status
	notApplicable bool
	values        []string
}

// Measure projects one sample once for reuse across all survey scopes.
func Measure(s Sample) Observation { return Options{}.Measure(s) }

// Measure projects one sample in the same identity mode used for tallying.
func (opts Options) Measure(s Sample) Observation {
	keys := surveyKeys(opts.ExactEndpoints)
	o := Observation{
		exact: opts.ExactEndpoints, id: s.Device.ID, name: cmp.Or(s.Device.Name, s.Device.ID),
		region: s.Device.Labels["region"], site: s.Device.Site, address: s.Device.Mgmt.Unmap(),
		eligible: s.RecommendationEligible, settings: make([]setting, len(keys)),
	}
	if o.id == "" {
		if o.address.IsValid() {
			o.id = "ip=" + o.address.String()
		} else {
			o.eligible = false
		}
	}
	for i, k := range keys {
		f := &o.settings[i]
		f.status = k.status(s)
		if !f.status.Complete() {
			continue
		}
		f.notApplicable = !k.applies(s.Posture)
		if f.notApplicable {
			continue
		}
		if k.Param == "endpoints" {
			var ok bool
			f.values, ok = endpointValues(s.Posture, k.facet == baseline.FacetNTP)
			if !ok {
				f.status = evidence.StatusPartial
				continue
			}
		} else {
			f.values = k.values(s.Posture)
		}
		for j, v := range f.values {
			f.values[j] = strings.Clone(v)
		}
	}
	return o
}

// Build surveys selected devices globally, per region and per site.
func Build(samples []Sample, quorum float64) (Survey, error) {
	return Options{}.Build(samples, quorum)
}

// Build measures and tallies samples using these options.
func (opts Options) Build(samples []Sample, quorum float64) (Survey, error) {
	if err := ValidateQuorum(quorum); err != nil {
		return Survey{}, err
	}
	observations := make([]Observation, len(samples))
	for i, s := range samples {
		observations[i] = opts.Measure(s)
	}
	return opts.BuildObservations(observations, quorum)
}

// BuildObservations computes distributions without requiring callers to keep
// per-device posture models in memory. A zero observation counts as unknown.
func BuildObservations(rows []Observation, quorum float64) (Survey, error) {
	return Options{}.BuildObservations(rows, quorum)
}

// BuildObservations combines measurements without keeping full device models.
func (opts Options) BuildObservations(rows []Observation, quorum float64) (Survey, error) {
	opts.MinSamples = cmp.Or(opts.MinSamples, DefaultMinSamples)
	if opts.MinSamples < 1 {
		return Survey{}, errors.New("survey: min_samples must be positive")
	}
	if err := ValidateQuorum(quorum); err != nil {
		return Survey{}, err
	}
	ordered := make([]*Observation, len(rows))
	seen := make(map[string]bool, len(rows))
	var addresses map[netip.Addr]bool
	for i := range rows {
		if len(rows[i].settings) > 0 && rows[i].exact != opts.ExactEndpoints {
			return Survey{}, errors.New("survey: mixed endpoint identity modes")
		}
		if id := rows[i].id; id != "" {
			if seen[id] {
				return Survey{}, ErrDuplicateDevice
			}
			seen[id] = true
		}
		if addr := rows[i].address; addr.IsValid() {
			if addresses == nil {
				addresses = make(map[netip.Addr]bool, len(rows))
			}
			if addresses[addr] {
				return Survey{}, ErrDuplicateDevice
			}
			addresses[addr] = true
		}
		ordered[i] = &rows[i]
	}
	slices.SortStableFunc(ordered, func(a, b *Observation) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.id, b.id))
	})
	groups := map[string][]*Observation{"global": ordered}
	for _, o := range ordered {
		if o.region != "" {
			groups["region="+o.region] = append(groups["region="+o.region], o)
		}
		if o.site != "" {
			groups["site="+o.site] = append(groups["site="+o.site], o)
		}
	}
	scopes := slices.Sorted(maps.Keys(groups))
	keys := surveyKeys(opts.ExactEndpoints)
	s := Survey{
		Devices: len(rows), Quorum: quorum, MinSamples: opts.MinSamples, ExactEndpoints: opts.ExactEndpoints,
		Distributions: make([]Distribution, 0, len(keys)*len(scopes)),
	}
	for i, k := range keys {
		for _, scope := range scopes {
			s.Distributions = append(s.Distributions, s.distribution(i, k, scope, groups[scope]))
		}
	}
	return s, nil
}

// Lookup returns the distribution of check in scope.
func (s Survey) Lookup(check, scope string) (Distribution, bool) {
	i := slices.IndexFunc(s.Distributions, func(d Distribution) bool { return d.Check == check && d.Scope == scope })
	if i < 0 {
		return Distribution{}, false
	}
	return s.Distributions[i], true
}

type counts map[string]*Value

func (c counts) add(value, name string) {
	v := c[value]
	if v == nil {
		v = &Value{Value: value}
		c[value] = v
	}
	v.Count++
	if len(v.Devices) < maxSample {
		v.Devices = append(v.Devices, name)
	}
}

func (c counts) sorted() []Value {
	values := make([]Value, 0, len(c))
	for _, v := range c {
		values = append(values, *v)
	}
	slices.SortFunc(values, func(a, b Value) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Value, b.Value))
	})
	return values
}

func (s Survey) distribution(i int, k Key, scope string, rows []*Observation) Distribution {
	d := Distribution{Check: k.Check, Param: k.Param, Scope: scope}
	if strings.HasPrefix(scope, "site=") {
		d.Region = rows[0].region
	}
	byValue, refs := counts{}, counts{}
	var votes []drift.Member[string]
	for _, o := range rows {
		if d.Region != o.region {
			d.Region = ""
		}
		var f setting
		if i < len(o.settings) {
			f = o.settings[i]
		}
		if f.status == evidence.StatusUnsupported {
			d.Unsupported++
			continue
		}
		if o.eligible && f.notApplicable {
			d.NotApplicable++
			continue
		}
		d.Eligible++
		switch {
		case !o.eligible || !f.status.Complete():
			d.Unknown++
			if len(f.values) == 1 {
				refs.add(f.values[0], o.name)
			}
		case len(f.values) == 0:
			d.Absent++
		case len(f.values) == 1:
			d.Observed++
			votes = append(votes, drift.Member[string]{ID: o.id, Value: f.values[0]})
			byValue.add(f.values[0], o.name)
		default:
			d.Observed++
			d.Mixed++
			if len(d.MixedExamples) < maxSample {
				d.MixedExamples = append(d.MixedExamples, MixedDevice{Device: o.name, Values: slices.Clone(f.values)})
			}
		}
	}
	d.Values = byValue.sorted()
	if len(refs) > 0 {
		d.ReferenceValues = refs.sorted()
	}
	d.decide(votes, s.Quorum, s.MinSamples)
	return d
}

func (d *Distribution) decide(votes []drift.Member[string], quorum float64, minimum int) {
	if len(votes) == 0 {
		d.Reason = "no_votes"
		return
	}
	a := drift.Consensus(votes, func(v string) string { return v }, quorum)
	d.Share = float64(a.Count) / float64(d.Eligible)
	d.Tied, d.Support = a.Tied, a.Count
	switch {
	case d.Tied:
		d.Reason = "tied"
	case d.Support < minimum:
		d.Reason = "insufficient_samples"
	case d.Share < quorum:
		d.Reason = "below_quorum"
	default:
		d.Reached, d.Consensus = true, a.Value
	}
}
