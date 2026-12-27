package operator

import (
	"regexp"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

type evidenceLink struct {
	Role     string                  `json:"role"`
	Ref      string                  `json:"ref"`
	Device   string                  `json:"device_key"`
	Observed time.Time               `json:"observed_at,omitzero"`
	Verified bool                    `json:"source_verified"`
	Origin   cache.Source            `json:"source"`
	Identity evidence.IdentityStatus `json:"identity"`
	Snapshot evidence.Digest         `json:"snapshot_id,omitempty"`
	Digest   evidence.Digest         `json:"sha256,omitempty"`
	Batch    string                  `json:"collection_id,omitempty"`
}

// Imported metadata is untrusted. Only IDs in the format issued by
// environment.NewCollection are copied from a report into an assistant link.
var issuedBatch = regexp.MustCompile("^baseline-[A-Z2-7]{26,64}$")

func configurationLink(role string, d *report.Device) evidenceLink {
	src, key := d.Source, deviceKey(d.Device)
	out := evidenceLink{Role: role, Device: key, Ref: evidenceID(src, key), Observed: src.CapturedAt, Verified: src.VerifiedForClosure(), Origin: cache.SourceUnavailable, Identity: evidence.IdentityUnavailable}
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

func (r *assessmentRun) refs() []evidenceLink {
	refs := []evidenceLink{}
	if len(r.saved.Devices) == 1 && (r.Snapshot != "" || r.Batch != "") {
		refs = append(refs, configurationLink("before", &r.saved.Devices[0]))
	}
	if len(r.current.Devices) == 1 {
		link := configurationLink("configuration", &r.current.Devices[0])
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
