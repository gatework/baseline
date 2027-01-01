package cli

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/cache"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
)

// Keep the original observation with the local receipt. It must not become a
// separate attestation, even when a report is later archived off this host.
type storedFieldAcceptance struct {
	fieldAcceptance
	Original *fieldObservation `json:"original,omitempty"`
}

type fieldObservation struct {
	Snapshot   string `json:"snapshot,omitempty"`
	Collection string `json:"collection,omitempty"`
	Reference  string `json:"reference,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

func fieldSource(d *report.Device) *fieldObservation {
	key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
	return &fieldObservation{Snapshot: string(d.Source.Snapshot), Collection: d.Source.BatchID, Reference: issues.EvidenceID(d.Source, key), Digest: string(d.Source.Digest)}
}

// A field reference may be external and opaque. Reject reuse of identifiers
// known to this registration, including the short forms accepted by issues.
func (r fieldRegistration) independent(ref string, receipt storedFieldAcceptance) bool {
	if !fieldReference.MatchString(ref) || strings.EqualFold(ref, "TICKET_ID") || strings.EqualFold(ref, "EVIDENCE_REF") || strings.EqualFold(ref, r.Ticket) || receipt.Original == nil {
		return false
	}
	short := validIssueID(ref)
	same := func(id string) bool {
		return strings.EqualFold(ref, id) || short && len(id) > len(ref) && strings.EqualFold(ref, id[:len(ref)])
	}
	before, after := receipt.Original, receipt.Configuration
	refs := []string{r.ID, string(r.Digest), string(r.Standard), before.Snapshot, before.Reference, before.Digest,
		receipt.Proof, string(after.Snapshot), string(after.PolicyDigest)}
	return !slices.ContainsFunc(refs, same) && !slices.ContainsFunc(r.Findings, same) &&
		!strings.EqualFold(ref, before.Collection) && !strings.EqualFold(ref, after.CollectionID)
}

// Older receipts did not retain the original observation. Read only the
// immutable named report bound to the registration, never a current snapshot.
func (a *app) originalFieldSource(ctx context.Context, r fieldRegistration) *fieldObservation {
	dir, ref, err := a.namedReport(r.Environment, r.Report)
	if err != nil {
		return nil
	}
	var source *fieldObservation
	v, err := visitReport(func(d report.Device, _ []report.Check) error {
		if matchesReviewedDevice(d.Device, r.Device) {
			source = fieldSource(&d)
		}
		return nil
	}, func(p *reportProjection) (Assessment, error) {
		f, err := artifactReport(ctx, dir, ref)
		if err != nil {
			return Assessment{}, err
		}
		defer f.Close()
		return decodeAssessment(ctx, f, &reportBinding{environment: r.Environment, historical: true}, p)
	})
	if err != nil || v.Digest != r.Digest || v.Report.PolicyBasis != policyFormal {
		return nil
	}
	return source
}
