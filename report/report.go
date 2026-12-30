package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
)

// SchemaVersion is the version of the Report JSON document.
const SchemaVersion = 6

// Status is the outcome of one check on one device.
type Status string

// Statuses.
const (
	StatusPass          Status = "pass"
	StatusFail          Status = "fail"
	StatusWaived        Status = "waived"
	StatusUnsupported   Status = "unsupported"
	StatusDisabled      Status = "disabled"
	StatusNotApplicable Status = "not_applicable"
	StatusError         Status = "error"
	StatusIncomplete    Status = "incomplete"
)

// Statuses returns every status in matrix legend order.
func Statuses() []Status {
	return []Status{StatusFail, StatusWaived, StatusPass, StatusUnsupported, StatusDisabled, StatusNotApplicable, StatusIncomplete, StatusError}
}

// Waiver is the waiver that accepted a finding.
type Waiver struct {
	ID      string `json:"id"`
	Reason  string `json:"reason"`
	Owner   string `json:"owner"`
	Expires string `json:"expires"`
}

// Result is one finding, open or waived.
type Result struct {
	Finding assess.Finding `json:"finding"`
	Waiver  *Waiver        `json:"waiver,omitempty"`
}

// Open reports whether the finding is not waived.
func (r Result) Open() bool { return r.Waiver == nil }

// Device is the result of one device.
type Device struct {
	ParamLayers     map[assess.RuleID]map[string]string `json:"param_layers,omitempty"`
	ParamSources    map[assess.RuleID]map[string]string `json:"param_sources,omitempty"`
	SeverityBy      map[assess.RuleID]string            `json:"severity_by,omitempty"`
	PeerCollections []string                            `json:"peer_collections,omitempty"`
	// Objects records the scope actually assessed, including successful and excluded members.
	Objects map[assess.RuleID][]Object `json:"objects,omitempty"`

	// SNMPVersions are observed on an enabled agent, even if the version rule is disabled.
	SNMPVersions    []baseline.SNMPVersion              `json:"snmp_versions,omitempty"`
	SiteParameters  map[assess.RuleID][]string          `json:"site_parameters,omitempty"`
	EnabledBy       map[assess.RuleID]string            `json:"enabled_by,omitempty"`
	Wired           baseline.WiredRole                  `json:"wired,omitempty"`
	WiredDeployment *baseline.WiredDeployment           `json:"wired_deployment,omitempty"`
	PortAccess      *baseline.PortAssessment            `json:"port_access,omitempty"`
	Observed        map[assess.RuleID][]string          `json:"observed,omitempty"`
	Source          Source                              `json:"source"`
	Verification    Verification                        `json:"verification"`
	Policy          map[assess.RuleID]assess.RulePolicy `json:"policy,omitempty"`
	Device          device.Device                       `json:"device"`
	Vendor          string                              `json:"vendor,omitempty"` // extractor name
	Layers          []string                            `json:"layers,omitempty"`
	Coverage        evidence.Coverage                   `json:"coverage"`
	Issues          []evidence.Issue                    `json:"issues,omitempty"`
	Results         []Result                            `json:"results"`
	Rules           []assess.RuleOutcome                `json:"rules"`
	// ExpiredWaivers are waivers that match the device but have expired.
	ExpiredWaivers []string `json:"expired_waivers,omitempty"`
	// Error is the failure code when the device could not be checked.
	Error string `json:"error,omitempty"`
	// Reason is the validated backup receipt or integrity failure code.
	Reason string `json:"reason,omitempty"`
}

// FailureReason returns the most specific failure code available.
func (d Device) FailureReason() string { return cmp.Or(d.Reason, d.Error) }

// Status returns the status of rule on the device.
func (d Device) Status(rule assess.RuleID) Status {
	i := slices.IndexFunc(d.Rules, func(o assess.RuleOutcome) bool { return o.Rule == rule })
	if i < 0 {
		return StatusError
	}
	status := d.outcome(d.Rules[i])
	for _, r := range d.Results {
		if r.Finding.Rule == rule {
			status = withFinding(status, r)
		}
	}
	return status
}

func withFinding(status Status, r Result) Status {
	switch status {
	case StatusPass, StatusWaived:
		if r.Open() {
			return StatusFail
		}
		return StatusWaived
	case StatusIncomplete:
		if r.Open() {
			return StatusFail
		}
	case StatusFail, StatusUnsupported, StatusDisabled, StatusNotApplicable, StatusError:
	}
	return status
}

// CheckStatuses evaluates a device's status for all requested checks in one pass.
func (d Device) CheckStatuses(checks []Check) map[assess.RuleID]Status {
	statuses := make(map[assess.RuleID]Status, len(checks))
	for _, c := range checks {
		statuses[c.ID] = StatusError
	}
	for _, o := range d.Rules {
		if _, ok := statuses[o.Rule]; ok {
			statuses[o.Rule] = d.outcome(o)
		}
	}
	for _, r := range d.Results {
		if s, ok := statuses[r.Finding.Rule]; ok {
			statuses[r.Finding.Rule] = withFinding(s, r)
		}
	}
	return statuses
}

// Open returns the open findings.
func (d Device) Open() []Result {
	var out []Result
	for _, r := range d.Results {
		if r.Open() {
			out = append(out, r)
		}
	}
	return out
}

// Report is the result of one baseline run.
type Report struct {
	// ReportID is the retention owner of a formally published report.
	ReportID evidence.Digest `json:"report_id,omitempty"`
	// Environment and policy basis identify linked-service assessments, including offline policy trials.
	Environment    string          `json:"environment,omitempty"`
	StandardDigest evidence.Digest `json:"standard_sha256,omitempty"`
	PolicyBasis    string          `json:"policy_basis,omitempty"`
	PolicyDigest   evidence.Digest `json:"policy_sha256,omitempty"`
	Source         backup.Counts   `json:"source"`
	SchemaVersion  int             `json:"schema_version"`
	GeneratedAt    time.Time       `json:"generated_at"`
	// Checks are the declarations of every check in catalog order.
	Checks  []Check  `json:"checks"`
	Devices []Device `json:"devices"`
}

// Check is the declaration of one check, for report legends.
type Check struct {
	Definition evidence.Digest      `json:"definition_sha256,omitempty"`
	Requires   []evidence.Dimension `json:"requires,omitempty"`
	Params     map[string]Parameter `json:"params,omitempty"`
	ID         assess.RuleID        `json:"id"`
	Title      string               `json:"title"`
	Severity   assess.Severity      `json:"severity"`
	Category   assess.Category      `json:"category"`
}

// New returns a report of devices, ordered by device.
func New(at time.Time, metas []assess.Meta, devices []Device) Report {
	checks := make([]Check, 0, len(metas))
	for _, m := range metas {
		checks = append(checks, Check{ID: m.ID, Title: m.Title, Severity: m.Severity, Category: m.Category, Requires: m.Requires})
	}
	return NewWithChecks(at, checks, devices)
}

// NewWithChecks assembles a report with the resolved, redacted check declarations.
func NewWithChecks(at time.Time, checks []Check, devices []Device) Report {
	r := Report{SchemaVersion: SchemaVersion, GeneratedAt: at, Checks: checks, Devices: slices.Clone(devices)}
	for i := range r.Devices {
		r.Devices[i].Verification = r.Devices[i].verification(checks)
		r.Source.Add(r.Devices[i].Source.Status)
	}
	slices.SortStableFunc(r.Devices, func(a, b Device) int { return device.Compare(a.Device, b.Device) })
	return r
}

// Highest returns the most severe open finding, or SeverityUnset.
func (r Report) Highest() assess.Severity {
	h := assess.SeverityUnset
	for _, d := range r.Devices {
		for _, res := range d.Open() {
			h = max(h, res.Finding.Severity)
		}
	}
	return h
}

// Failed returns the devices that could not be checked.
func (r Report) Failed() []Device {
	var out []Device
	for _, d := range r.Devices {
		if d.Error != "" {
			out = append(out, d)
		}
	}
	return out
}

// CheckSummary counts the statuses of one check across devices.
type CheckSummary struct {
	Check           Check          `json:"check"`
	Counts          map[Status]int `json:"counts"`
	PartialFailures int            `json:"partial_failures"`
}

// ByCheck summarizes every check, most failing first, then catalog
// order.
func (r Report) ByCheck() []CheckSummary {
	out := make([]CheckSummary, len(r.Checks))
	for i, c := range r.Checks {
		out[i] = CheckSummary{Check: c, Counts: map[Status]int{}}
	}
	for _, d := range r.Devices {
		statuses := d.CheckStatuses(r.Checks)
		for i, c := range r.Checks {
			status := statuses[c.ID]
			out[i].Counts[status]++
			if status == StatusFail && d.RuleIncomplete(c.ID) {
				out[i].PartialFailures++
			}
		}
	}
	slices.SortStableFunc(out, func(a, b CheckSummary) int {
		return cmp.Compare(b.Counts[StatusFail], a.Counts[StatusFail])
	})
	return out
}

// Compliant counts devices with an assessed pass and no outstanding problem.
func (r Report) Compliant() int {
	n := 0
	for _, d := range r.Devices {
		if d.Health(r.Checks).Status() == HealthCompliant {
			n++
		}
	}
	return n
}

// Incomplete counts targets with a failed source, extraction or applicable check.
func (r Report) Incomplete() int {
	n := 0
	for _, d := range r.Devices {
		if !d.Verification.Complete {
			n++
		}
	}
	return n
}

// CoverageRow is the facet coverage of one vendor.
type CoverageRow struct {
	Vendor  string                                         `json:"vendor"`
	Devices int                                            `json:"devices"`
	Facets  map[evidence.Dimension]map[evidence.Status]int `json:"facets"`
	Issues  map[string]int                                 `json:"issues,omitempty"` // by "facet keyword"
}

// Coverage returns the facet coverage by vendor, sorted by vendor.
func (r Report) Coverage(facets []evidence.Dimension) []CoverageRow {
	rows := map[string]*CoverageRow{}
	for _, d := range r.Devices {
		v := cmp.Or(d.Vendor, "unknown")
		row, ok := rows[v]
		if !ok {
			row = &CoverageRow{Vendor: v, Facets: map[evidence.Dimension]map[evidence.Status]int{}, Issues: map[string]int{}}
			rows[v] = row
		}
		row.Devices++
		for _, f := range facets {
			if row.Facets[f] == nil {
				row.Facets[f] = map[evidence.Status]int{}
			}
			row.Facets[f][d.Coverage.Status(f)]++
		}
		for _, is := range d.Issues {
			values := make([]string, len(is.Fields))
			for i, fl := range is.Fields {
				values[i] = fl.Value
			}
			row.Issues[strings.Join(values, " ")]++
		}
	}
	out := make([]CoverageRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, *row)
	}
	slices.SortFunc(out, func(a, b CoverageRow) int { return cmp.Compare(a.Vendor, b.Vendor) })
	return out
}
