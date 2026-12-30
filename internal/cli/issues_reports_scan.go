package cli

import (
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

// Only directories using the Baseline bundle format can be named reports.
// A missing or torn manifest is recognizable by its first report part.
// Never expose unrelated artifacts, report contents, or filesystem errors.
func catalogManifest(root *os.Root) (evidence.Digest, bool) {
	r := bundleReader{root: root}
	raw, err := r.readFile("manifest.json", indexLimit)
	var header struct {
		Schema string `json:"schema"`
	}
	if err == nil && jsonv2.Unmarshal(raw, &header) == nil && header.Schema != "" {
		return evidence.DigestOf(raw), header.Schema == bundleSchema
	}
	_, err = root.Lstat(partName(0))
	return "", err == nil
}

func inspectCatalogEntry(ctx context.Context, root *os.Root, name, env string, members *device.Inventory, at time.Time) (catalogEntry, bool) {
	sub, err := root.OpenRoot(name)
	if err != nil {
		return catalogEntry{}, false
	}
	defer sub.Close()
	digest, ok := catalogManifest(sub)
	if !ok {
		return catalogEntry{}, false
	}
	bad := catalogEntry{Name: name, Manifest: digest, Integrity: "invalid", Reason: "invalid_report"}
	if digest == "" {
		return bad, true
	}
	scan := catalogScan{history: bootstrap.History{Environment: env, Members: members}, at: at}
	assessment, err := scan.read(ctx, sub)
	if err != nil {
		if issue, found := term.IssueOf(err); found {
			switch issue.Code {
			case "report_environment_mismatch", "trial_report_read_only":
				return catalogEntry{}, false
			case "invalid_report_part", "invalid_bundle":
				bad.Reason = issue.Code
			}
		}
		return bad, true
	}
	meta := assessment.Report
	if meta.PolicyBasis != policyFormal || meta.Environment != env {
		return catalogEntry{}, false
	}
	if latest, _ := catalogManifest(sub); latest != digest || meta.SchemaVersion != report.SchemaVersion || scan.summary.Devices == 0 || meta.GeneratedAt.IsZero() {
		return bad, true
	}
	scan.summary.Checks = len(meta.Checks)
	scan.summary.Partial = assessment.Partial || scan.summary.Gaps > 0
	return catalogEntry{
		Name: name, Integrity: "verified", Digest: assessment.Digest, Manifest: digest, Generated: meta.GeneratedAt,
		Scope:   evidence.NewHasher("baseline/report-scope/v1").String("environment", env).Set("policies", scan.policies).Sum(),
		Summary: &scan.summary,
	}, true
}

type catalogScan struct {
	history  bootstrap.History
	at       time.Time
	summary  catalogSummary
	policies []string
}

func (s *catalogScan) read(ctx context.Context, root *os.Root) (Assessment, error) {
	visit := func(d report.Device, checks []report.Check) error {
		projection, err := (issues.Query{}).Project(ctx, s.history.Environment, &d, checks, s.at)
		if err != nil {
			return err
		}
		fp, err := remediate.PolicyFingerprint(d, checks)
		if err != nil {
			return err
		}
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		s.policies = append(s.policies, key+":"+string(fp))
		s.summary.Devices++
		s.summary.Open += projection.Open
		s.summary.Waived += projection.Waived
		s.summary.Gaps += len(projection.Gaps)
		if d.Source.Environment != s.history.Environment || !s.history.Matches(d.Device) {
			s.summary.Unverified++
		}
		return nil
	}
	return visitReport(visit, func(p *reportProjection) (Assessment, error) {
		// openBundle takes ownership. Retain the same pinned directory across
		// decoder retries, even if another process renames the artifact.
		sub, err := root.OpenRoot(".")
		if err != nil {
			return Assessment{}, err
		}
		input, err := openBundle(ctx, sub)
		if err != nil {
			return Assessment{}, err
		}
		defer input.Close()
		binding := reportBinding{environment: s.history.Environment, historical: true}
		return decodeAssessment(ctx, input, &binding, p)
	})
}
