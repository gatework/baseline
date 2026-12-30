package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
)

// comparisonWindow bounds retained rows by the requested prefix, never
// allocating memory for an untrusted offset. A full handoff export still
// uses the complete local result. Counters and the revision cover every row.
type comparisonWindow struct {
	opt           handoffOptions
	enc           *json.Encoder
	kept          []shiftRow
	seen, matches int
}

// trim amortizes ranking over two windows. It drops references into the
// discarded rows as well as the rows themselves.
func (w *comparisonWindow) trim() {
	slices.SortFunc(w.kept, compareShiftRow)
	end := min(len(w.kept), w.opt.offset+w.opt.limit)
	clear(w.kept[end:])
	w.kept = w.kept[:end]
}

func (w *comparisonWindow) consume(ctx context.Context, s *shiftResult) error {
	s.countRows(nil, false)
	// Findings are emitted by a map join. Canonicalize each device before
	// appending it to the digest in stable traversal order.
	slices.SortFunc(s.all, compareShiftRow)
	for i := range s.all {
		if err := ctx.Err(); err != nil {
			return err
		}
		r := &s.all[i]
		if err := w.enc.Encode(r); err != nil {
			return err
		}
		w.seen++
		if w.opt.match(r) {
			w.matches++
			w.kept = append(w.kept, *r)
			if len(w.kept) >= 2*(w.opt.offset+w.opt.limit) {
				w.trim()
			}
		}
	}
	clear(s.all)
	s.all = s.all[:0]
	return ctx.Err()
}

func comparePage(ctx context.Context, at time.Time, before, after *shiftSource, s *shiftResult, q ComparisonRequest, o handoffOptions) error {
	digest := sha256.New()
	w := comparisonWindow{opt: o, enc: json.NewEncoder(digest)}
	if err := w.enc.Encode([]string{"baseline/risk/compare/v1", before.history.Environment, q.Before, q.After, q.Device, q.Rule, o.state, q.Severity}); err != nil {
		return err
	}
	if err := joinShifts(ctx, at, before, after, s, nil, func(result *shiftResult) error { return w.consume(ctx, result) }); err != nil {
		return err
	}
	if w.seen == 0 && s.Scope.Coverage.Comparable == 0 {
		s.note("", "scope", "no_comparable_checks", "review_scope")
		if err := w.consume(ctx, s); err != nil {
			return err
		}
	}
	s.updateStatus(false)
	if err := w.enc.Encode([]any{s.Scope, s.Counts, s.Partial}); err != nil {
		return err
	}
	s.Revision = hex.EncodeToString(digest.Sum(nil))
	if o.offset > w.matches {
		return usageError("offset 超过交接记录总数")
	}
	w.trim()
	s.Offset, s.Total = o.offset, w.matches
	s.Rows = w.kept[o.offset:]
	if len(w.kept) < w.matches {
		s.Next = len(w.kept)
	}
	return ctx.Err()
}
