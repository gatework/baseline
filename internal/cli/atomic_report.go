package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"os"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/artifact"
)

// Assessment is the selected projection of one validated formal report.
// Digest covers the entire input, including rows outside the current page.
type Assessment struct {
	Report  report.Report
	Digest  evidence.Digest
	Partial bool
}

func artifactReport(ctx context.Context, dir, ref string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !artifact.ValidRef(ref) {
		return nil, rejectedReport("invalid_report", errReport)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(ref)
	if err != nil {
		return nil, err
	}
	switch {
	case info.IsDir():
		sub, err := root.OpenRoot(ref)
		if err != nil {
			return nil, err
		}
		return openBundle(ctx, sub)
	case info.Mode().IsRegular():
		return root.Open(ref)
	default:
		return nil, rejectedReport("invalid_report", errReport)
	}
}

// ReadAssessment never follows references in an imported report. Both files
// and bundles are confined to the environment's artifact root.
func ReadAssessment(ctx context.Context, dir, ref, env, key string, members *device.Inventory) (Assessment, error) {
	keep := func(d device.Device) bool { return key == "" || cache.DeviceKey(d, d.Labels["view"]) == key }
	projection := reportProjection{keep: keep}
	out, err := readAssessment(ctx, dir, ref, env, members, &projection)
	if err == nil && (len(out.Report.Devices) == 0 || key != "" && len(out.Report.Devices) != 1) {
		return Assessment{}, rejectedReport("formal_report_required", errReport)
	}
	return out, err
}

// VisitAssessment projects one device at a time in report order. The callback
// must treat the checks as immutable and keep its work private until the full
// document, inventory bindings and every referenced rule have been validated.
// The returned report contains metadata and checks but no devices.
func VisitAssessment(ctx context.Context, dir, ref, env string, members *device.Inventory, visit func(report.Device, []report.Check) error) (Assessment, error) {
	return visitReport(visit, func(p *reportProjection) (Assessment, error) {
		return readAssessment(ctx, dir, ref, env, members, p)
	})
}

// Path-based reads stay local to the native CLI. The operator always uses
// artifactReport and its environment-bound root, including on the second pass.
func visitLocalReport(ctx context.Context, path string, binding reportBinding, visit issueVisitor) (Assessment, error) {
	return visitReport(visit, func(p *reportProjection) (Assessment, error) {
		f, err := reportInput(ctx, path)
		if err != nil {
			return Assessment{}, err
		}
		defer f.Close()
		b := binding
		return decodeAssessment(ctx, f, &b, p)
	})
}

func visitReport(visit issueVisitor, read func(*reportProjection) (Assessment, error)) (Assessment, error) {
	if visit == nil {
		return Assessment{}, rejectedReport("invalid_report", errReport)
	}
	p := reportProjection{visit: visit}
	out, err := read(&p)
	if err != nil || !p.deferred {
		return out, err
	}
	// JSON does not require checks to precede devices. Only this uncommon
	// order needs a second streaming pass. Bind both passes to identical bytes.
	p = reportProjection{visit: visit, checks: out.Report.Checks}
	replay, err := read(&p)
	if err != nil {
		return Assessment{}, err
	}
	if replay.Digest != out.Digest {
		return Assessment{}, rejectedReport("invalid_report", errReport)
	}
	return replay, nil
}

func readAssessment(ctx context.Context, dir, ref, env string, members *device.Inventory, p *reportProjection) (Assessment, error) {
	if env == "" || members == nil {
		return Assessment{}, rejectedReport("invalid_report", errReport)
	}
	f, err := artifactReport(ctx, dir, ref)
	if err != nil {
		return Assessment{}, err
	}
	defer f.Close()
	b := reportBinding{environment: env, members: members}
	out, err := decodeAssessment(ctx, f, &b, p)
	if err != nil {
		return Assessment{}, err
	}
	if out.Report.PolicyBasis != policyFormal || out.Report.Environment != env || p.count == 0 {
		return Assessment{}, rejectedReport("formal_report_required", errReport)
	}
	return out, nil
}

func decodeAssessment(ctx context.Context, f io.Reader, b *reportBinding, p *reportProjection) (Assessment, error) {
	digest := sha256.New()
	r, err := p.decode(ctx, io.TeeReader(f, digest), reportLimit(f), b)
	if err != nil {
		return Assessment{}, err
	}
	return Assessment{Report: r, Partial: b.partial, Digest: evidence.Digest(hex.EncodeToString(digest.Sum(nil)))}, nil
}

type reportProjection struct {
	keep     func(device.Device) bool
	visit    func(report.Device, []report.Check) error
	checks   []report.Check
	deferred bool
	count    int
}

func decodeSelected(ctx context.Context, input io.Reader, limit int64, b *reportBinding, keep func(device.Device) bool) (report.Report, error) {
	p := reportProjection{keep: keep}
	return p.decode(ctx, input, limit, b)
}

// Read and validate all rows, including duplicate identities and references to
// undeclared checks. Retain only selected devices during single-object queries.
func (p *reportProjection) decode(ctx context.Context, input io.Reader, limit int64, b *reportBinding) (report.Report, error) {
	refs := newReportReferences()
	var meta report.Report
	var visitErr error
	selectRows := deviceRows(ctx, func(dec *jsontext.Decoder, ds *[]report.Device) error {
		var d report.Device
		if err := jsonv2.UnmarshalDecode(dec, &d); err != nil {
			return err
		}
		if err := refs.device(d.Device.ID, d.Rules); err != nil {
			return err
		}
		if err := b.check(d.Device, d.Source.Environment); err != nil {
			return err
		}
		for _, result := range d.Results {
			refs.rules[result.Finding.Rule] = true
		}
		p.count++
		if p.visit != nil {
			if visitErr = p.consume(d, meta.Checks); visitErr != nil {
				return visitErr
			}
		} else if p.keep(d.Device) {
			*ds = append(*ds, d)
		}
		return nil
	})
	r, err := decodeInto(ctx, input, limit, b, &meta, jsonv2.WithUnmarshalers(selectRows))
	if visitErr != nil {
		return report.Report{}, visitErr
	}
	if err != nil {
		return report.Report{}, err
	}
	if err := refs.verify(r.Checks); err != nil {
		return report.Report{}, err
	}
	return r, b.validate(&r)
}

func (p *reportProjection) consume(d report.Device, checks []report.Check) error {
	if len(checks) == 0 {
		checks = p.checks
	}
	if len(checks) == 0 {
		p.deferred = true
		return nil
	}
	return p.visit(d, checks)
}

func (a *app) explanationReport(ctx context.Context, path string, sel device.Selector, name string) (report.Report, error) {
	return a.selectedReport(ctx, path, true, func(d device.Device) bool { return sel.Match(d) && matchesName(d, name) })
}
