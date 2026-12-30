package workbook

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/renameio/v2"
	"github.com/xuri/excelize/v2"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/store/disk"
)

// ErrPublicationUncertain signals that a replacement may be visible despite
// a rename or directory synchronization error. Keep its retention references.
var ErrPublicationUncertain = errors.New("workbook publication durability uncertain")

// Write atomically replaces path with a private Excel workbook for the supplied
// report. A failure or cancellation before publication preserves the old file.
func Write(ctx context.Context, path string, rep report.Report) error {
	return WriteWithTempDir(ctx, path, "", rep)
}

// WriteWithTempDir places large worksheet buffers in the caller's private
// staging directory. The pending export stays next to its atomic destination.
func WriteWithTempDir(ctx context.Context, path, tempDir string, rep report.Report) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := renameio.NewPendingFile(path, renameio.WithTempDir(filepath.Dir(path)), renameio.WithStaticPermissions(0o600))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Cleanup()) }()
	if err := encode(ctx, out, tempDir, rep); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.CloseAtomicallyReplace(); err != nil {
		if _, statErr := os.Lstat(out.Name()); statErr != nil {
			return errors.Join(ErrPublicationUncertain, err)
		}
		return err
	}
	if err := disk.SyncDir(filepath.Dir(path)); err != nil {
		return errors.Join(ErrPublicationUncertain, err)
	}
	return nil
}

func encode(ctx context.Context, out io.Writer, tempDir string, rep report.Report) (err error) {
	book := excelize.NewFile(excelize.Options{TmpDir: tempDir})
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
	if err := labelTrial(book, rep); err != nil {
		return err
	}
	if err := book.DeleteSheet("Sheet1"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return book.Write(out)
}

// A downloaded workbook must retain the policy basis when separated from its receipt.
func labelTrial(book *excelize.File, rep report.Report) error {
	if rep.PolicyBasis != "trial" {
		return nil
	}
	const sheet = "候选策略试算"
	index, err := book.NewSheet(sheet)
	if err != nil {
		return err
	}
	rows := [][]any{{"用途", "候选策略离线试算"}, {"环境", rep.Environment}, {"策略 SHA256", string(rep.PolicyDigest)}}
	for i, row := range rows {
		cell, err := excelize.CoordinatesToCellName(1, i+1)
		if err != nil {
			return err
		}
		if err := book.SetSheetRow(sheet, cell, &row); err != nil {
			return err
		}
	}
	book.SetActiveSheet(index)
	return book.SetColWidth(sheet, "B", "B", 72)
}
