package cli

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

const (
	bundleSchema = "baseline.bundle.v1"
	partLimit    = 8 << 20
	bundleLimit  = 512 << 20
	indexLimit   = 1 << 20
)

type bundlePart struct {
	Bytes  int             `json:"bytes"`
	Digest evidence.Digest `json:"sha256"`
}
type bundleIndex struct {
	Schema string       `json:"schema"`
	Parts  []bundlePart `json:"parts"`
}
type bundleReceipt struct {
	Directory string          `json:"directory"`
	Manifest  evidence.Digest `json:"manifest_sha256"`
	ReportID  evidence.Digest `json:"report_id,omitempty"`
	Parts     int             `json:"parts"`
	Devices   int             `json:"devices"`
	Summary   report.Summary  `json:"summary"`
}

func partName(n int) string { return fmt.Sprintf("report-%05d.part", n) }

// The parts concatenate to one ordinary operation document. Keep devices
// together whenever possible and prefer rule boundaries for oversized rows.
type bundleWriter struct {
	dir   string
	index bundleIndex
	buf   bytes.Buffer
	total int
}

func (w *bundleWriter) flush(ctx context.Context) error {
	if w.buf.Len() == 0 {
		return nil
	}
	if _, err := disk.WriteFile(ctx, filepath.Join(w.dir, partName(len(w.index.Parts))), w.buf.Bytes()); err != nil {
		return err
	}
	w.index.Parts = append(w.index.Parts, bundlePart{w.buf.Len(), evidence.DigestOf(w.buf.Bytes())})
	w.buf.Reset()
	return nil
}
func (w *bundleWriter) add(ctx context.Context, row []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(row) > bundleLimit-w.total {
		return term.ErrResultLimit
	}
	w.total += len(row)
	if w.buf.Len()+len(row) > partLimit {
		if err := w.flush(ctx); err != nil {
			return err
		}
	}
	for len(row) > partLimit {
		end := partLimit
		if i := bytes.LastIndex(row[partLimit/2:partLimit], []byte(`,{"rule":`)); i >= 0 {
			end = partLimit/2 + i
		}
		w.buf.Write(row[:end])
		if err := w.flush(ctx); err != nil {
			return err
		}
		row = row[end:]
	}
	w.buf.Write(row)
	return nil
}

func (w *bundleWriter) write(ctx context.Context, r report.Report, status string) error {
	rows := r.Devices

	r.Devices = nil
	doc := term.OperationDocument("baseline.report", term.RequestID(ctx), map[string]any{
		"schema": "baseline.report.v1", "status": status, "evidence": []any{}, "next_actions": []any{}, "issues": []any{},
	})
	// Append result last. No decoding/re-encoding of policy numbers or device IDs.
	header, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	// Shadow the slice while encoding metadata, independently of struct field order.
	meta, err := json.Marshal(struct {
		report.Report
		Devices []report.Device `json:"devices,omitempty"`
	}{Report: r})
	if err != nil {
		return err
	}
	header = append(header[:len(header)-1], `,"result":`...)
	header = append(header, meta[:len(meta)-1]...)
	if err := w.add(ctx, append(header, `,"devices":[`...)); err != nil {
		return err
	}
	for i := range rows {
		b, err := json.Marshal(&rows[i])
		if err != nil {
			return err
		}
		if i+1 < len(rows) {
			b = append(b, ',')
		}
		if err := w.add(ctx, b); err != nil {
			return err
		}
	}
	if err := w.add(ctx, []byte("]}}\n")); err != nil {
		return err
	}
	if err := w.flush(ctx); err != nil {
		return err
	}
	return nil
}

func publishBundle(ctx context.Context, dir string, r report.Report, status string) (bundleReceipt, error) {
	var receipt bundleReceipt
	dir = filepath.Clean(dir)
	err := publishDirectory(ctx, dir, func(tmp string) error {
		w := bundleWriter{dir: tmp, index: bundleIndex{Schema: bundleSchema}}
		receipt = bundleReceipt{Directory: dir, ReportID: r.ReportID, Devices: len(r.Devices), Summary: r.Summary()}
		if err := w.write(ctx, r, status); err != nil {
			return err
		}
		index, err := json.Marshal(w.index)
		if err != nil {
			return err
		}
		if len(index) > indexLimit {
			return term.ErrResultLimit
		}
		if _, err := disk.WriteFile(ctx, filepath.Join(tmp, "manifest.json"), index); err != nil {
			return err
		}
		receipt.Parts = len(w.index.Parts)
		receipt.Manifest = evidence.DigestOf(index)
		return nil
	})
	return receipt, err
}

// Publish only completed, privately staged bundles. All writes have been
// synchronized before the final directory rename.
func publishDirectory(ctx context.Context, dir string, stage func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir = filepath.Clean(dir)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return errors.New("报告目录已存在或不可访问")
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".baseline-report-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := stage(tmp); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	return disk.SyncDir(parent)
}

type bundleReader struct {
	check   func() error
	root    *os.Root
	parts   []bundlePart
	next    int
	current *bytes.Reader
}

func (r *bundleReader) Close() error { return r.root.Close() }
func (r *bundleReader) Read(p []byte) (int, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	if r.current == nil || r.current.Len() == 0 {
		if r.next == len(r.parts) {
			return 0, io.EOF
		}
		part := r.parts[r.next]
		data, err := r.readFile(partName(r.next), part.Bytes)
		if err != nil || len(data) != part.Bytes || evidence.DigestOf(data) != part.Digest {
			return 0, rejectedReport("invalid_report_part", errReport)
		}
		r.next++
		r.current = bytes.NewReader(data)
	}
	return r.current.Read(p)
}

func (r *bundleReader) readFile(name string, limit int) ([]byte, error) {
	info, err := r.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, term.ErrResultEncoding
	}
	f, err := r.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}

func reportInput(ctx context.Context, path string) (io.ReadCloser, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, term.ErrResultEncoding
		}
		return os.Open(path)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return openBundle(ctx, root)
}

func openBundle(ctx context.Context, root *os.Root) (io.ReadCloser, error) {
	r := &bundleReader{check: ctx.Err, root: root}
	defer func() {
		if r.parts == nil {
			_ = root.Close()
		}
	}()
	raw, err := r.readFile("manifest.json", indexLimit)
	var index bundleIndex
	if err != nil || len(raw) > indexLimit || jsonv2.Unmarshal(raw, &index, jsonv2.RejectUnknownMembers(true)) != nil || index.Schema != bundleSchema || len(index.Parts) == 0 {
		return nil, rejectedReport("invalid_bundle", errReport)
	}
	total := 0
	for _, part := range index.Parts {
		if part.Bytes <= 0 || part.Bytes > partLimit || !part.Digest.Valid() || part.Bytes > bundleLimit-total {
			return nil, rejectedReport("invalid_bundle", errReport)
		}
		total += part.Bytes
	}
	r.parts = index.Parts
	return r, nil
}
