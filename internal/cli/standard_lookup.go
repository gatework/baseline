package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

// A short digest is a naming suggestion only. Match the full review, including
// its recorded intent, under the same source and impact as the current trial.
func (a *app) sameDraft(ctx context.Context, base, name string, trial *standardTrial) bool {
	var r standardRecord
	if err := a.readStandardRecord(ctx, base+".json", &r); err != nil {
		return false
	}
	p := &trial.preview
	if r.Name != name || r.Edit.Environment != p.Environment || r.PreviewVersion != standardPreviewVersion ||
		r.EvaluatedOn != trial.evaluatedOn || r.Preview != p.PreviewDigest || r.Formal != p.StandardDigest ||
		r.Candidate != p.CandidateDigest || r.Saved == nil || r.Saved.At.IsZero() || r.Saved.By == "" {
		return false
	}
	intent := r.Edit
	if intent.Recommendation != "" {
		// Recommendations persist the reference only. Reuse the value freshly
		// resolved for this same reference, never the saved display text.
		if intent.Params != "" || intent.Recommendation != trial.edit.Recommendation {
			return false
		}
		intent.Params = trial.change
	}
	digest, err := intent.previewDigest(r.PreviewVersion, trial.document.identity(), p.Impact.Revision)
	if err != nil || digest != p.PreviewDigest {
		return false
	}
	v, err := a.standardVersion(ctx, base, r)
	return err == nil && v.State == "draft"
}

// Only the local text preview looks up other drafts. Reads are advisory:
// save still validates its original confirmation and creates exclusively.
func (a *app) writeDraftStep(ctx context.Context, w io.Writer, trial *standardTrial) error {
	p := &trial.preview
	dir, files, err := a.standardEntries(p.Environment)
	if err != nil {
		_, err = fmt.Fprintln(w, textStandardUnavailable)
		return runError(err)
	}
	occupied := make(map[string]bool, len(files))
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Reserve even broken records and orphan publication files. Names are
		// case insensitive on some hosts; only the actual name is used to read.
		name, suffix, _ := strings.Cut(file.Name(), ".")
		if !validReportName(name) {
			continue
		}
		occupied[strings.ToLower(name)] = true
		if suffix == "json" && file.Type().IsRegular() && a.sameDraft(ctx, filepath.Join(dir, name), name, trial) {
			_, err = fmt.Fprintf(w, textStandardAlreadySaved, name, standardStep(p.Environment, "show", "--name", name))
			return runError(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	base := "draft-" + p.PreviewDigest.Short()
	name := base
	for i := 2; occupied[name] || name == trial.edit.From; i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	if name != base {
		fmt.Fprintf(w, textStandardOccupied, base, name)
	}
	trial.edit.writeSaveStep(w, *p, name)
	return nil
}
