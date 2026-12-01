package workbook

import (
	"context"
	"fmt"
	"strconv"
	"unicode/utf16"

	"github.com/xuri/excelize/v2"

	"github.com/gatework/baseline/report"
)

type column struct {
	title string
	width float64
}

type layout struct {
	name    string
	columns []column
}

type styles struct {
	header, percent int
}

func newStyles(book *excelize.File) (styles, error) {
	header, err := book.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Color: "FFFFFF"},
		Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"21554C"}},
	})
	if err != nil {
		return styles{}, err
	}
	percent, err := book.NewStyle(&excelize.Style{NumFmt: 10}) // 0.00%
	return styles{header: header, percent: percent}, err
}

type sheet struct {
	book   *excelize.File
	layout layout
	styles styles
	stream *excelize.StreamWriter
	// maxRows includes the repeated header on every physical worksheet.
	maxRows, page, row int
}

func newSheet(book *excelize.File, l layout, format styles, maxRows int) (*sheet, error) {
	s := &sheet{book: book, layout: l, styles: format, maxRows: maxRows}
	if err := s.startPage(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *sheet) startPage() error {
	s.page++
	name := s.layout.name
	if s.page > 1 {
		name = fmt.Sprintf("%s (%d)", name, s.page)
	}
	if _, err := s.book.NewSheet(name); err != nil {
		return err
	}
	stream, err := s.book.NewStreamWriter(name)
	if err != nil {
		return err
	}
	s.stream = stream
	if err := stream.SetPanes(&excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"}); err != nil {
		return err
	}
	header := make([]any, len(s.layout.columns))
	for i, col := range s.layout.columns {
		if err := stream.SetColWidth(i+1, i+1, col.width); err != nil {
			return err
		}
		header[i] = col.title
	}
	s.row = 1
	return stream.SetRow("A1", header, excelize.RowOpts{Height: 24, StyleID: s.styles.header})
}

func (s *sheet) appendRow(ctx context.Context, values []any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(values) != len(s.layout.columns) {
		return fmt.Errorf("%s: row has %d values for %d columns", s.layout.name, len(values), len(s.layout.columns))
	}
	if s.row == s.maxRows {
		if err := s.flush(); err != nil {
			return err
		}
		if err := s.startPage(); err != nil {
			return err
		}
	}
	s.row++
	for i, value := range values {
		if str, ok := value.(string); ok && tooLong(str) {
			return fmt.Errorf("%s row %d column %s exceeds Excel's %d UTF-16 unit cell limit",
				s.stream.Sheet, s.row, s.layout.columns[i].title, excelize.TotalCellChars)
		}
	}
	// A string is always an inline string in the stream API. Only numeric
	// values have styles; no report text is assigned to a formula or hyperlink.
	return s.stream.SetRow("A"+strconv.Itoa(s.row), values)
}

func (s *sheet) flush() error {
	if s.row > 1 {
		end, err := excelize.CoordinatesToCellName(len(s.layout.columns), s.row)
		if err != nil {
			return err
		}
		if err := s.stream.AddTable(&excelize.Table{Range: "A1:" + end, StyleName: "TableStyleMedium4"}); err != nil {
			return err
		}
	}
	return s.stream.Flush()
}

func (s *sheet) rate(health report.Health) any {
	if fraction, ok := health.Rate(); ok {
		return excelize.Cell{StyleID: s.styles.percent, Value: fraction}
	}
	return nil
}

func tooLong(text string) bool {
	if len(text) <= excelize.TotalCellChars {
		return false
	}
	units := 0
	for _, r := range text {
		units += utf16.RuneLen(r)
		if units > excelize.TotalCellChars {
			return true
		}
	}
	return false
}
