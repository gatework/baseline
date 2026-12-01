package workbook

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/google/renameio/v2"
	"github.com/xuri/excelize/v2"

	"github.com/gatework/baseline/report"
)

// Write atomically replaces path with a private Excel workbook for the supplied
// report. A failure or cancellation before publication preserves the old file.
func Write(ctx context.Context, path string, rep report.Report) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := renameio.NewPendingFile(path, renameio.WithTempDir(filepath.Dir(path)), renameio.WithStaticPermissions(0o600))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Cleanup()) }()
	if err := encode(ctx, out, rep); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return out.CloseAtomicallyReplace()
}

func encode(ctx context.Context, out io.Writer, rep report.Report) (err error) {
	book := excelize.NewFile()
	defer func() { err = errors.Join(err, book.Close()) }()
	format, err := newStyles(book)
	if err != nil {
		return err
	}
	if !rep.GeneratedAt.IsZero() {
		if err := book.SetDocProps(&excelize.DocProperties{Created: rep.GeneratedAt.UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
	}
	for _, view := range []struct {
		layout layout
		fill   func(context.Context, *sheet, report.Report) error
	}{
		{overviewLayout, writeOverview}, {summaryLayout, writeSummary},
		{checksLayout, writeChecks}, {findingsLayout, writeFindings},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		tab, err := newSheet(book, view.layout, format, excelize.TotalRows)
		if err != nil {
			return err
		}
		if err := view.fill(ctx, tab, rep); err != nil {
			return fmt.Errorf("write %s: %w", view.layout.name, err)
		}
		if err := tab.flush(); err != nil {
			return err
		}
	}
	if err := book.DeleteSheet("Sheet1"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return book.Write(out)
}
