package workbook

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/xuri/excelize/v2"
)

func TestSheetContinuesAtRowLimit(t *testing.T) {
	t.Parallel()
	book := excelize.NewFile()
	defer book.Close()
	s, err := newSheet(book, layout{name: "检查", columns: []column{{"值", 16}}}, styles{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"a", "b", "c", "d", "e"} {
		if err := s.appendRow(t.Context(), []any{value}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "split.xlsx")
	if err := book.SaveAs(path); err != nil {
		t.Fatal(err)
	}
	result, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	for _, tc := range []struct {
		sheet, ref string
		values     []string
	}{{"检查", "A1:A3", []string{"值", "a", "b"}}, {"检查 (2)", "A1:A3", []string{"值", "c", "d"}}, {"检查 (3)", "A1:A2", []string{"值", "e"}}} {
		tables, err := result.GetTables(tc.sheet)
		if err != nil || len(tables) != 1 || tables[0].Range != tc.ref {
			t.Errorf("%s tables %v, error %v", tc.sheet, tables, err)
		}
		cols, err := result.GetCols(tc.sheet)
		if err != nil || len(cols) != 1 || !slices.Equal(cols[0], tc.values) {
			t.Errorf("%s data %v, error %v", tc.sheet, cols, err)
		}
	}
}
