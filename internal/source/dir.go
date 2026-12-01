package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// Dir describes an offline backup directory.
type Dir struct{ root string }

// NewDir describes a backup directory without reading it.
func NewDir(root string) *Dir { return &Dir{root: root} }

// Scan binds every selected row to its own index so concurrent runs cannot
// replace one another's source or lose selected rows with no readable file.
func (d *Dir) Scan(ctx context.Context) ([]workflow.Target, error) {
	index, err := backup.Open(ctx, d.root)
	if err != nil {
		return nil, err
	}
	records := index.Records()
	out := make([]workflow.Target, 0, len(records))
	for i, r := range records {
		dev := device.Device{Name: r.Name, Mgmt: r.Host, Vendor: r.Vendor}
		if !r.Host.IsValid() {
			dev.ID = fmt.Sprintf("row-%d", i+1)
		}
		target := workflow.Target{Device: dev.Normalize(), Source: report.Source{
			Status: r.Status, Reason: r.Reason, File: r.File, CapturedAt: r.CapturedAt, Bytes: r.Bytes, Digest: evidence.Digest(r.Digest),
		}}
		if r.Status == backup.StatusAvailable {
			src := target.Source
			target.Read = func(ctx context.Context) (string, report.Source, error) {
				result := src
				text, at, ok, err := index.Read(ctx, r.Host, 64<<20)
				if err != nil || !ok {
					if err == nil {
						err = fs.ErrNotExist
					}
					switch {
					case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
						return "", result, err
					case errors.Is(err, fs.ErrNotExist):
						result.Status, result.Reason = backup.StatusMissing, "file_missing"
					case errors.Is(err, backup.ErrIntegrity):
						result.Status, result.Reason = backup.StatusInvalid, "integrity_mismatch"
					default:
						result.Status, result.Reason = backup.StatusInvalid, workflow.CodeRead
					}
					return "", result, err
				}
				if result.Digest == "" {
					result.Digest = evidence.DigestString(text)
					result.CapturedAt = at
				}
				result.Bytes = int64(len(text))
				return text, result, nil
			}
		}
		out = append(out, target)
	}
	return out, nil
}
