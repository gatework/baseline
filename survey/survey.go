package survey

import (
	"cmp"
	"errors"
	"maps"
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
	Consensus     string        `json:"consensus,omitempty"`
	Share         float64       `json:"share"`
	Tied          bool          `json:"tied"`
	Reached       bool          `json:"reached"`
}

// Survey is the result of surveying a fleet.
type Survey struct {
	Devices       int            `json:"devices"`
	Quorum        float64        `json:"quorum"`
	Distributions []Distribution `json:"distributions"`
}

const maxSample = 5

// ErrInvalidQuorum indicates a threshold outside (0, 1].
var ErrInvalidQuorum = errors.New("survey: quorum must be greater than zero and at most one")

// ValidateQuorum checks the minimum fraction of eligible devices that must agree.
func ValidateQuorum(quorum float64) error {
	if quorum > 0 && quorum <= 1 {
		return nil
	}
	return ErrInvalidQuorum
}

// Build surveys all selected devices globally, per region and per site. Only
// complete evidence for one effective value can support a recommendation.
func Build(samples []Sample, quorum float64) (Survey, error) {
	if err := ValidateQuorum(quorum); err != nil {
		return Survey{}, err
	}
	s := Survey{Devices: len(samples), Quorum: quorum}
	groups := groupSamples(samples)
	// Scope prefixes sort in policy order: global, region, site.
	scopes := slices.Sorted(maps.Keys(groups))
	for _, k := range Keys() {
		for _, scope := range scopes {
			s.Distributions = append(s.Distributions, distribution(k, scope, groups[scope], quorum))
		}
	}
	return s, nil
}

func groupSamples(samples []Sample) map[string][]Sample {
	ordered := slices.Clone(samples)
	slices.SortStableFunc(ordered, func(a, b Sample) int {
		return cmp.Or(cmp.Compare(sampleName(a), sampleName(b)), cmp.Compare(a.Device.ID, b.Device.ID))
	})
	groups := map[string][]Sample{"global": ordered}
	for _, smp := range ordered {
		if region := smp.Device.Labels["region"]; region != "" {
			groups["region="+region] = append(groups["region="+region], smp)
		}
		if site := smp.Device.Site; site != "" {
			groups["site="+site] = append(groups["site="+site], smp)
		}
	}
	return groups
}

func sampleName(s Sample) string { return cmp.Or(s.Device.Name, s.Device.ID) }

// Lookup returns the distribution of check in scope.
func (s Survey) Lookup(check, scope string) (Distribution, bool) {
	i := slices.IndexFunc(s.Distributions, func(d Distribution) bool { return d.Check == check && d.Scope == scope })
	if i < 0 {
		return Distribution{}, false
	}
	return s.Distributions[i], true
}

func distribution(k Key, scope string, samples []Sample, quorum float64) Distribution {
	d := Distribution{Check: k.Check, Param: k.Param, Scope: scope, Values: []Value{}}
	if strings.HasPrefix(scope, "site=") {
		d.Region = samples[0].Device.Labels["region"]
	}
	var votes []drift.Member[string]
	byValue := map[string]*Value{}
	for _, smp := range samples {
		if d.Region != smp.Device.Labels["region"] {
			d.Region = ""
		}
		vote := d.observe(k, smp)
		if vote == "" {
			continue
		}
		name := sampleName(smp)
		votes = append(votes, drift.Member[string]{ID: name, Value: vote})
		v := byValue[vote]
		if v == nil {
			v = &Value{Value: vote}
			byValue[vote] = v
		}
		v.Count++
		if len(v.Devices) < maxSample {
			v.Devices = append(v.Devices, name)
		}
	}
	for _, v := range byValue {
		d.Values = append(d.Values, *v)
	}
	slices.SortFunc(d.Values, func(a, b Value) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Value, b.Value))
	})
	if len(votes) > 0 {
		a := drift.Consensus(votes, func(v string) string { return v }, quorum)
		d.Share = float64(a.Count) / float64(d.Eligible)
		d.Tied = a.Tied
		d.Reached = !a.Tied && d.Share >= quorum
		if d.Reached {
			d.Consensus = a.Value
		}
	}
	return d
}

func (d *Distribution) observe(k Key, smp Sample) string {
	status := k.status(smp)
	if status == evidence.StatusUnsupported {
		d.Unsupported++
		return ""
	}
	if status.Complete() && !k.applies(smp.Posture) {
		d.NotApplicable++
		return ""
	}
	d.Eligible++
	if !status.Complete() {
		d.Unknown++
		return ""
	}
	// Each entry describes a full policy value. In particular, an ordered
	// server list stays together while path values may be sorted and deduplicated.
	values := k.values(smp.Posture)
	if len(values) == 0 {
		d.Absent++
		return ""
	}
	d.Observed++
	if len(values) == 1 {
		return values[0]
	}
	d.Mixed++
	if len(d.MixedExamples) < maxSample {
		d.MixedExamples = append(d.MixedExamples, MixedDevice{Device: sampleName(smp), Values: values})
	}
	return ""
}
