package operator

import (
	"regexp"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

type evidenceLink struct {
	ReportOnly bool                    `json:"report_only,omitempty"`
	TimeBasis  report.TimeBasis        `json:"time_basis,omitempty"`
	Role       string                  `json:"role"`
	Ref        string                  `json:"ref"`
	Device     string                  `json:"device_key"`
	Observed   time.Time               `json:"observed_at,omitzero"`
	Verified   bool                    `json:"source_verified"`
	Origin     cache.Source            `json:"source"`
	Identity   evidence.IdentityStatus `json:"identity"`
	Snapshot   evidence.Digest         `json:"snapshot_id,omitempty"`
	Digest     evidence.Digest         `json:"sha256,omitempty"`
	Batch      string                  `json:"collection_id,omitempty"`
}

// Imported metadata is untrusted. Only IDs in the format issued by
// environment.NewCollection are copied from a report into an assistant link.
var issuedBatch = regexp.MustCompile("^baseline-[A-Z2-7]{26,64}$")

func (r *assessmentRun) decisionTime() time.Time {
	if r.at.IsZero() {
		return time.Now()
	}
	return r.at
}

func configurationLink(role string, d *report.Device, at time.Time) evidenceLink {
	src, key := d.Source, deviceKey(d.Device)
	out := evidenceLink{TimeBasis: report.ParseTimeBasis(string(src.TimeBasis)), Role: role, Device: key, Ref: issues.EvidenceID(src, key), Observed: src.CapturedAt, Verified: src.VerifiedForClosureAt(at), Origin: cache.SourceUnavailable, Identity: evidence.IdentityUnavailable}
	if src.Origin.Available() {
		out.Origin = src.Origin
	}
	if src.Identity.Valid() {
		out.Identity = src.Identity
	}
	if src.Snapshot.Valid() {
		out.Snapshot = src.Snapshot
	}
	if src.Digest.Valid() {
		out.Digest = src.Digest
	}
	if issuedBatch.MatchString(src.BatchID) {
		out.Batch = src.BatchID
	}
	return out
}

// Report browsing never opens arbitrary original bodies. Distinguish a
// recorded time basis from a source actually checked by this request.
func reportLink(d *report.Device, at time.Time) evidenceLink {
	link := configurationLink("configuration", d, at)
	link.ReportOnly, link.Verified = true, false
	return link
}

func (r *assessmentRun) refs() []evidenceLink {
	refs := []evidenceLink{}
	if len(r.saved.Devices) == 1 && (r.Snapshot != "" || r.Batch != "") {
		refs = append(refs, configurationLink("before", &r.saved.Devices[0], r.decisionTime()))
	}
	if len(r.current.Devices) == 1 {
		if r.Report != "" && r.Batch == "" && r.Snapshot == "" {
			return append(refs, reportLink(&r.current.Devices[0], r.decisionTime()))
		}
		link := configurationLink("configuration", &r.current.Devices[0], r.decisionTime())
		if r.Batch != "" && r.Batch == r.current.Devices[0].Source.BatchID {
			link.Batch = r.Batch
		}
		refs = append(refs, link)
	}
	return refs
}

func pageLinks[T any](p *fleetPage, rows []T) []evidenceLink {
	links := []evidenceLink{}
	seen := make(map[string]bool)
	for _, row := range rows {
		var key string
		switch x := any(row).(type) {
		case issues.Group:
			key = x.Device
		case riskRow:
			key = x.Device
		case gapRow:
			key = x.Device
		}
		if link, ok := p.links[key]; ok && !seen[key] {
			links = append(links, link)
			seen[key] = true
		}
	}
	return links
}
