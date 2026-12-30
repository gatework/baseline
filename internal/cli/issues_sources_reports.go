package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// report_ref identifies a validated bundle manifest. Neither an artifact name
// nor a retention owner ID is an assistant-visible handle.
type reportRef struct {
	name   string
	digest evidence.Digest
}

func openArtifactRoot(dir string) (*os.Root, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, rejectedReport("invalid_report", errReport)
	}
	return os.OpenRoot(dir)
}

func manifestRef(root *os.Root, name string) evidence.Digest {
	if !validReportName(name) {
		return ""
	}
	if info, err := root.Lstat(name); err != nil || !info.IsDir() {
		return ""
	}
	sub, err := root.OpenRoot(name)
	if err != nil {
		return ""
	}
	defer sub.Close()
	digest, ok := catalogManifest(sub)
	if !ok {
		return ""
	}
	return digest
}

func namedBundles(ctx context.Context, root *os.Root) ([]reportRef, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var refs []reportRef
	for {
		page, err := f.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, e := range page {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !e.IsDir() {
				continue
			}
			if hash := manifestRef(root, e.Name()); hash != "" {
				refs = append(refs, reportRef{e.Name(), hash})
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	slices.SortFunc(refs, func(a, b reportRef) int { return cmp.Compare(a.name, b.name) })
	return refs, ctx.Err()
}

func (r reportRef) open(ctx context.Context, root *os.Root) (*bundleReader, error) {
	if info, err := root.Lstat(r.name); err != nil || !info.IsDir() {
		return nil, rejectedReport("invalid_report", errReport)
	}
	sub, err := root.OpenRoot(r.name)
	if err != nil {
		return nil, err
	}
	return openBundleRef(ctx, sub, r.digest)
}

func (r reportRef) verify(ctx context.Context, root *os.Root) (evidence.Digest, error) {
	input, err := r.open(ctx, root)
	if err != nil {
		return "", err
	}
	defer input.Close()
	// Authentication does not require buffering an entire 8 MiB part.
	h, partHash := sha256.New(), sha256.New()
	body := io.MultiWriter(h, partHash)
	buf := make([]byte, 64<<10)
	for i, part := range input.parts {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		f, err := input.openFile(partName(i), part.Bytes)
		if err != nil {
			return "", rejectedReport("invalid_report_part", errReport)
		}
		partHash.Reset()
		n, copyErr := io.CopyBuffer(body, io.LimitReader(f, int64(part.Bytes)+1), buf)
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil || n != int64(part.Bytes) || evidence.Digest(hex.EncodeToString(partHash.Sum(nil))) != part.Digest {
			return "", rejectedReport("invalid_report_part", errReport)
		}
	}
	return evidence.Digest(hex.EncodeToString(h.Sum(nil))), ctx.Err()
}

// ResolveReportRef checks the manifest and each part under the authorized
// root. The caller must validate the formal report against its inventory,
// compare its byte digest and call VerifyReportRef before exposing results.
func ResolveReportRef(ctx context.Context, dir, ref string) (string, evidence.Digest, error) {
	if !evidence.Digest(ref).Valid() {
		return "", "", rejectedReport("invalid_report", errReport)
	}
	root, err := openArtifactRoot(dir)
	if err != nil {
		return "", "", rejectedReport("invalid_report", errReport)
	}
	defer root.Close()
	refs, err := namedBundles(ctx, root)
	if err != nil {
		return "", "", err
	}
	for _, r := range refs {
		if string(r.digest) != ref {
			continue
		}
		if digest, err := r.verify(ctx, root); err == nil && manifestRef(root, r.name) == r.digest {
			return r.name, digest, nil
		}
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
	}
	return "", "", rejectedReport("invalid_report", errReport)
}

// VerifyReportRef rejects renames and replacements between lookup and use.
func VerifyReportRef(ctx context.Context, dir, name, ref string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := openArtifactRoot(dir)
	if err != nil {
		return rejectedReport("invalid_report", errReport)
	}
	defer root.Close()
	if !evidence.Digest(ref).Valid() || string(manifestRef(root, name)) != ref {
		return rejectedReport("invalid_report", errReport)
	}
	return ctx.Err()
}

// ReportIndex is owned by one operator catalog. It retains only bounded
// metadata from validated formal bundles. Every hit still authenticates the
// current files. The immutable inventory changes with each file revision.
type ReportIndex struct {
	mu      sync.Mutex
	members *device.Inventory
	env     string
	entries []reportMetadata
}

type reportMetadata struct {
	manifest, digest evidence.Digest
	generated        time.Time
	byKey            map[string]declaredTime
}

type declaredTime struct {
	at    time.Time
	basis report.TimeBasis
}

func (r reportRef) metadata(ctx context.Context, root *os.Root, h bootstrap.History) (reportMetadata, error) {
	result := reportMetadata{manifest: r.digest, byKey: make(map[string]declaredTime)}
	doc, err := visitReport(func(d report.Device, _ []report.Check) error {
		key := shiftDeviceKey(d.Device)
		result.byKey[key] = declaredTime{d.Source.CapturedAt, report.ParseTimeBasis(string(d.Source.TimeBasis))}
		return ctx.Err()
	}, func(p *reportProjection) (Assessment, error) {
		input, err := r.open(ctx, root)
		if err != nil {
			return Assessment{}, err
		}
		defer input.Close()
		binding := reportBinding{environment: h.Environment, members: h.Members}
		return decodeAssessment(ctx, input, &binding, p)
	})
	if err != nil {
		return reportMetadata{}, err
	}
	m := doc.Report
	if m.Environment != h.Environment || m.PolicyBasis != policyFormal || m.SchemaVersion != report.SchemaVersion || m.GeneratedAt.IsZero() || len(result.byKey) == 0 {
		return reportMetadata{}, rejectedReport("formal_report_required", errReport)
	}
	result.generated, result.digest = m.GeneratedAt, doc.Digest
	return result, ctx.Err()
}

// DiscoverSources enumerates candidates without choosing an implicit latest.
// Generation times are only for report display, never for closing findings.
func (idx *ReportIndex) DiscoverSources(ctx context.Context, dir string, h bootstrap.History, key string, at time.Time) ([]bootstrap.SourceCandidate, error) {
	rows, err := h.ConfigSources(ctx, key, at)
	if err != nil {
		return nil, err
	}
	rows, err = idx.reports(ctx, dir, h, key, rows)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(rows, func(a, b bootstrap.SourceCandidate) int {
		return cmp.Or(sourceTime(b).Compare(sourceTime(a)), cmp.Compare(a.Kind, b.Kind), cmp.Compare(sourceID(a), sourceID(b)))
	})
	return rows, ctx.Err()
}

func (idx *ReportIndex) lookup(ctx context.Context, root *os.Root, h bootstrap.History, ref reportRef) (reportMetadata, error) {
	const maxMembers = 4096
	if h.Members.Len() > maxMembers {
		return ref.metadata(ctx, root, h)
	}
	idx.mu.Lock()
	if idx.members != h.Members || idx.env != h.Environment {
		idx.entries, idx.members, idx.env = nil, h.Members, h.Environment
	}
	for _, m := range idx.entries {
		if m.manifest != ref.digest {
			continue
		}
		idx.mu.Unlock()
		if digest, err := ref.verify(ctx, root); err != nil || digest != m.digest {
			return reportMetadata{}, rejectedReport("invalid_report_part", errReport)
		}
		return m, ctx.Err()
	}
	// Coalesce concurrent first requests. Never retain the decoded report,
	// policy results, configuration strings or authorization decisions.
	defer idx.mu.Unlock()
	m, err := ref.metadata(ctx, root, h)
	if err == nil && len(m.byKey) <= maxMembers {
		if len(idx.entries) == 8 {
			idx.entries = slices.Delete(idx.entries, 0, 1)
		}
		idx.entries = append(idx.entries, m)
	}
	return m, err
}

func (idx *ReportIndex) reports(ctx context.Context, dir string, h bootstrap.History, key string, rows []bootstrap.SourceCandidate) ([]bootstrap.SourceCandidate, error) {
	root, err := openArtifactRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return rows, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	refs, err := namedBundles(ctx, root)
	if err != nil {
		return nil, err
	}
	seen := make(map[evidence.Digest]bool)
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[ref.digest] {
			continue
		}
		m, err := idx.lookup(ctx, root, h, ref)
		if err != nil || manifestRef(root, ref.name) != ref.digest {
			continue
		}
		seen[ref.digest] = true
		if t, ok := m.byKey[key]; ok {
			rows = append(rows, bootstrap.SourceCandidate{
				Kind: "report", ReportRef: string(ref.digest), DeviceKey: key, Status: "available", Reason: "report_only",
				GeneratedAt: m.generated, ObservedAt: t.at, TimeBasis: t.basis,
			})
		}
	}
	return rows, ctx.Err()
}

func sourceID(r bootstrap.SourceCandidate) string {
	return cmp.Or(r.ReportRef, r.SnapshotID, r.CollectionID)
}

func sourceTime(r bootstrap.SourceCandidate) time.Time {
	if r.Kind == "report" {
		return r.GeneratedAt
	}
	return r.ObservedAt
}

// DiscoverSources provides a one-shot source inventory for the native CLI.
func DiscoverSources(ctx context.Context, dir string, h bootstrap.History, key string, at time.Time) ([]bootstrap.SourceCandidate, error) {
	return new(ReportIndex).DiscoverSources(ctx, dir, h, key, at)
}
