package baseline

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// Extraction is the result of extracting one configuration.
type Extraction struct {
	Posture  *Posture
	Coverage evidence.Coverage
	// Issues report invalid extractor inputs or management lines that
	// could not be decoded. A bad line degrades its facet to partial.
	Issues []evidence.Issue
}

// Tally accumulates an extractor's coverage: the facets it supports, the
// dialect, and the lines it could not decode. The zero value records
// issues but has no dialect or supported facets.
type Tally struct {
	device    string
	supported map[evidence.Dimension]bool
	issues    map[evidence.Dimension][]evidence.Issue
	dialect   evidence.Dimension
}

// NewTally starts a tally for device, whose configuration is in dialect,
// supporting facets. The dialect must be nonempty and DialectFacet(dialect)
// must be a valid evidence dimension.
func NewTally(deviceID, dialect string, facets ...evidence.Dimension) *Tally {
	t := &Tally{
		device: deviceID, supported: make(map[evidence.Dimension]bool, len(facets)),
		dialect: DialectFacet(dialect),
	}
	for _, f := range facets {
		t.supported[f] = true
	}
	return t
}

// Unrecognized records that line of facet could not be decoded. The line
// text is not recorded, so no configuration content leaks into issues.
func (t *Tally) Unrecognized(facet evidence.Dimension, line int, keyword string) {
	if t.issues == nil {
		t.issues = make(map[evidence.Dimension][]evidence.Issue)
	}
	ref := evidence.SourceRef{Device: t.device, Command: "configuration", Line: line}
	t.issues[facet] = append(t.issues[facet], evidence.Issue{
		Code: "unrecognized", Source: &ref,
		Fields: []evidence.Field{{Key: "facet", Value: string(facet)}, {Key: "keyword", Value: keyword}},
	})
}

// Result returns the extraction for posture: every facet of Facets is
// complete, partial (supported with issues) or unsupported, and the
// dialect facet is complete. An invalid dialect or missing posture fails
// all supported facets without exposing the supplied dialect in diagnostics.
func (t *Tally) Result(p *Posture) Extraction {
	facets := Facets()
	entries := make(map[evidence.Dimension]evidence.Status, len(facets)+1)
	var problem string
	switch {
	case t.dialect == DialectFacet("") || !t.dialect.Valid():
		problem = "invalid_dialect"
	case p == nil:
		problem = "missing_posture"
		entries[t.dialect] = evidence.StatusFailed
	default:
		entries[t.dialect] = evidence.StatusComplete
	}
	for _, f := range facets {
		switch {
		case !t.supported[f]:
			entries[f] = evidence.StatusUnsupported
		case problem != "":
			entries[f] = evidence.StatusFailed
		case len(t.issues[f]) > 0:
			entries[f] = evidence.StatusPartial
		default:
			entries[f] = evidence.StatusComplete
		}
	}
	var issues []evidence.Issue
	if problem == "" {
		issues = t.postureIssues(p, entries)
	} else {
		ref := evidence.SourceRef{Device: t.device, Command: "configuration"}
		issues = append(issues, evidence.Issue{Code: problem, Source: &ref})
	}
	for _, f := range slices.Sorted(maps.Keys(t.issues)) {
		issues = append(issues, t.issues[f]...)
	}
	slices.SortStableFunc(issues, func(a, b evidence.Issue) int { return cmp.Compare(a.Source.Line, b.Source.Line) })
	cov, err := evidence.NewCoverage(entries)
	if err != nil {
		// Only validated dialects and package-defined facets reach here.
		panic(err)
	}
	return Extraction{Posture: p, Coverage: cov, Issues: issues}
}

func (t *Tally) postureIssues(p *Posture, entries map[evidence.Dimension]evidence.Status) []evidence.Issue {
	var issues []evidence.Issue
	if t.supported[FacetTelnet] && p.Services.Telnet.State == StateUnset {
		entries[FacetTelnet] = evidence.StatusPartial
		ref := evidence.SourceRef{Device: t.device, Command: "configuration", Line: p.Services.Telnet.Line}
		issues = append(issues, evidence.Issue{Code: "unknown_listener", Source: &ref, Fields: []evidence.Field{{Key: "facet", Value: string(FacetTelnet)}}})
	}
	if t.supported[FacetVTYTransports] {
		issues = append(issues, vtyObservationIssues(p, entries)...)
	}
	issues = append(issues, t.aaaIssues(p, entries)...)
	if entries[FacetLine] == evidence.StatusPartial {
		for _, dim := range []evidence.Dimension{FacetManagementPaths, FacetAAACommandAuthorization, FacetAAAAccounting} {
			if t.supported[dim] {
				entries[dim] = evidence.StatusPartial
			}
		}
		if t.supported[FacetSSHAccess] && p.Services.SSH.State.Enabled() && p.Services.SSH.Access == AccessUnknown && p.Services.SSH.ACL == "" {
			entries[FacetSSHAccess] = evidence.StatusPartial
		}
	}
	if t.supported[FacetSSHAccess] && p.Services.SSH.State.Enabled() && p.SSHAccess() == AccessUnknown {
		entries[FacetSSHAccess] = evidence.StatusPartial
		ref := evidence.SourceRef{Device: t.device, Command: "configuration", Line: cmp.Or(p.Services.SSH.AccessLine, p.Services.SSH.Line)}
		issues = append(issues, evidence.Issue{Code: "ssh_access_unknown", Source: &ref,
			Fields: []evidence.Field{{Key: "facet", Value: string(FacetSSHAccess)}}})
	}
	return issues
}

// A method naming a remote group proves neither that the group resolves nor
// that it has a usable server for the requested function. Only effective
// paths contribute, so a broken accounting reference cannot hide login facts.
func (t *Tally) aaaIssues(p *Posture, entries map[evidence.Dimension]evidence.Status) []evidence.Issue {
	var issues []evidence.Issue
	verify := func(dim evidence.Dimension, path ManagementPath, methods MethodList, function string) {
		if !t.supported[dim] {
			return
		}
		if _, ok := p.AAA.servers(methods, function); ok && (path.Found || path.Name == "") {
			return
		}
		entries[dim] = evidence.StatusPartial
		ref := evidence.SourceRef{Device: t.device, Command: "configuration", Line: path.Set.Line}
		issues = append(issues, evidence.Issue{Code: "unresolved_aaa_path", Source: &ref,
			Fields: []evidence.Field{{Key: "facet", Value: string(dim)}, {Key: "function", Value: function}}})
	}
	for _, path := range p.ManagementPaths() {
		verify(FacetManagementPaths, path, path.Set.Login, "authentication")
		if len(path.Set.Authorization) != 0 {
			verify(FacetManagementPaths, path, path.Set.Authorization, "authorization")
		}
		verify(FacetAAAAccounting, path, path.Set.Accounting, "accounting")
	}
	if t.supported[FacetAAACommandAuthorization] {
		for _, path := range p.CommandAuthorizationPaths() {
			verify(FacetAAACommandAuthorization, path, path.Set.Commands, "authorization")
		}
	}
	if t.supported[FacetAAAAccounting] {
		for _, path := range p.CommandAccountingPaths() {
			verify(FacetAAAAccounting, path, path.Set.CommandAccounting, "accounting")
		}
	}
	return issues
}

// VTY ranges can be inspected independently. Unknown transports affect line
// coverage, while observed ranges can still prove a violation on the same device.
func vtyObservationIssues(p *Posture, entries map[evidence.Dimension]evidence.Status) []evidence.Issue {
	var issues []evidence.Issue
	var known, telnetAllowed bool
	for _, l := range p.LinesOf(LineVTY) {
		known = known || !l.ProtocolUnknown
		telnetAllowed = telnetAllowed || l.Usable() && l.Allows("telnet")
		if l.ProtocolUnknown {
			ref := evidence.SourceRef{Device: p.Device.ID, Command: "configuration", Line: cmp.Or(l.ProtocolLine, l.Line)}
			issues = append(issues, evidence.Issue{Code: "vty_transport_unknown", Source: &ref, Fields: []evidence.Field{
				{Key: "facet", Value: string(FacetLine)}, {Key: "range", Value: l.Range},
			}})
		}
	}
	if len(issues) > 0 {
		entries[FacetLine] = evidence.StatusPartial
	}
	if !telnetAllowed && (entries[FacetLine] == evidence.StatusPartial || !known && p.Services.Telnet.State == StateUnset) {
		entries[FacetVTYTransports] = evidence.StatusPartial
	}
	return issues
}

// Extractor is a vendor's decoder of configurations into postures: the
// port through which vendor syntax enters the model. Implementations are
// stateless and safe for concurrent use.
//
//nolint:iface // the port vendors implement and the workflow consumes; the model package owns it
type Extractor interface {
	// Vendor returns the extractor name, also its dialect facet name.
	Vendor() string
	// Facets returns the management dimensions this extractor can observe.
	Facets() []evidence.Dimension
	// Dialect returns the configuration dialect to parse with.
	Dialect() config.Dialect
	// Extract builds the posture of d from doc.
	Extract(ctx context.Context, d device.Device, doc *config.Document) (Extraction, error)
}
