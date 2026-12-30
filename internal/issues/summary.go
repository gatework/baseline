package issues

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

// Coverage counts device × rule outcomes. Incomplete includes partial
// failures, so it can overlap with assessed. Source counts are per device.
type Coverage struct {
	Assessed      int `json:"assessed"`
	Passed        int `json:"passed"`
	Incomplete    int `json:"incomplete"`
	Unsupported   int `json:"unsupported"`
	Disabled      int `json:"disabled"`
	NotApplicable int `json:"not_applicable"`
	WaivedChecks  int `json:"waived_checks"`
	GapDevices    int `json:"gap_devices"`
	ReferenceOnly int `json:"reference_only_devices"`
	Unchecked     int `json:"original_unchecked_devices"`
	Verified      int `json:"source_verified_devices"`
	Unavailable   int `json:"source_unavailable_devices"`
}

// Count adds one immutable device projection. A report can declare an
// observation without the original having been checked by this request.
func (c *Coverage) Count(d *report.Device, v Projection, at time.Time, reportOnly bool) string {
	for _, s := range v.States {
		if !s.Complete && s.Status != report.StatusUnsupported && s.Status != report.StatusDisabled && s.Status != report.StatusNotApplicable {
			c.Incomplete++
		}
		switch s.Status {
		case report.StatusError, report.StatusIncomplete:
		// Already counted above.
		case report.StatusPass:
			if s.Complete {
				c.Passed++
				c.Assessed++
			}
		case report.StatusFail:
			c.Assessed++
		case report.StatusWaived:
			c.WaivedChecks++
		case report.StatusUnsupported:
			c.Unsupported++
		case report.StatusDisabled:
			c.Disabled++
		case report.StatusNotApplicable:
			c.NotApplicable++
		}
	}
	if len(v.Gaps) > 0 {
		c.GapDevices++
	}
	if d.Source.Incomplete() || d.Error != "" {
		c.Unavailable++
		return ""
	}
	reason := ClosureLimit(d.Source, at)
	switch {
	case reason != "":
		c.ReferenceOnly++
	case reportOnly:
		c.Unchecked++
	default:
		c.Verified++
	}
	return reason
}

// Group represents a whole-scope aggregate, never a subtotal of the page.
type Group struct {
	Ref      string `json:"group_ref,omitempty"`
	By       string `json:"group_by"`
	Key      string `json:"group_key"`
	Severity string `json:"severity,omitempty"`
	Affected int    `json:"affected_devices"`
	Assessed int    `json:"assessed_devices"`
	Open     int    `json:"open"`
	Objects  int    `json:"open_objects"`
	Waived   int    `json:"waived"`
	Gaps     int    `json:"gaps"`
	Device   string `json:"device_key,omitempty"`
	Finding  string `json:"finding_id,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Evidence string `json:"evidence_ref,omitempty"`
}

type aggregate struct {
	Group
	first                      Risk
	lastAffected, lastAssessed string
}

// Breakdown receives each device once. Only per-group counters and one
// representative survive a call to Add, even for large port reports.
type Breakdown struct {
	by     string
	opaque bool
	groups map[string]*aggregate
}

// NewBreakdown obscures site and platform labels for remote readers when opaque is true.
func NewBreakdown(by string, opaque bool) *Breakdown {
	return &Breakdown{by: by, opaque: opaque, groups: make(map[string]*aggregate)}
}

// Add accounts for all matching rules, gaps and findings of a single device.
func (b *Breakdown) Add(env string, d *report.Device, v Projection, rows []Risk) {
	key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
	label := DeviceGroup(b.by, b.opaque, env, key, d)
	group := func(rule string) *aggregate {
		name := cmp.Or(label, rule, "unattributed")
		g := b.groups[name]
		if g == nil {
			g = new(aggregate)
			g.By, g.Key = b.by, name
			b.groups[name] = g
		}
		return g
	}
	for _, s := range v.States {
		g := group(s.Rule)
		if (s.Status == report.StatusPass && s.Complete || s.Status == report.StatusFail) && g.lastAssessed != key {
			g.Assessed++
			g.lastAssessed = key
		}
	}
	for _, gap := range v.Gaps {
		group(gap.Rule).Gaps++
	}
	type object struct {
		group *aggregate
		id    string
	}
	seen := make(map[object]bool)
	for _, r := range rows {
		g := group(r.Rule)
		if g.Finding == "" || r.Open && !g.first.Open || r.Open == g.first.Open && CompareRisk(r, g.first) < 0 {
			g.first = r
			g.Device, g.Finding, g.Rule, g.Severity, g.Evidence = r.Device, r.Finding, r.Rule, r.Severity, r.Evidence
		}
		if !r.Open {
			g.Waived++
			continue
		}
		g.Open++
		if g.lastAffected != key {
			g.Affected++
			g.lastAffected = key
		}
		obj := object{g, r.Object}
		if !seen[obj] {
			seen[obj] = true
			g.Objects++
		}

	}
}

// Rows returns actionable groups only. Passing devices remain in denominators.
func (b *Breakdown) Rows() []Group {
	groups := slices.SortedFunc(maps.Values(b.groups), func(a, c *aggregate) int {
		rank := func(g *aggregate) assess.Severity {
			if g.Open == 0 {
				return -1
			}
			return g.first.Rank
		}
		return cmp.Or(cmp.Compare(rank(c), rank(a)), cmp.Compare(c.Affected, a.Affected), cmp.Compare(c.Objects, a.Objects), cmp.Compare(a.Key, c.Key))
	})
	out := make([]Group, 0, len(groups))
	for _, g := range groups {
		if g.Open+g.Waived+g.Gaps != 0 {
			out = append(out, g.Group)
		}
	}
	return out
}

// DeviceGroup projects the same label for aggregation and group drill-down.
func DeviceGroup(by string, opaque bool, env, key string, d *report.Device) string {
	switch by {
	case "device":
		return key
	case "site", "platform":
		value := d.Device.Site
		if by == "platform" {
			value = d.Device.Platform
		}
		if value == "" {
			return "unknown"
		}
		if opaque {
			return string(evidence.NewHasher("baseline/group/v1").String("environment", env).String(by, value).Sum())
		}
		return value
	}
	return ""
}
