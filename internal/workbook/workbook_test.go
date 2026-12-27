package workbook_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/workbook"
	"github.com/gatework/baseline/report"
)

func TestWrite(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "baseline.xlsx")
	if err := os.WriteFile(path, []byte("old report"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := sampleReport()
	if err := workbook.Write(t.Context(), path, rep); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file info %v, error %v", info, err)
	}
	book, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	names := []string{"设备总览", "检查项汇总", "设备检查明细", "问题明细"}
	if !slices.Equal(book.GetSheetList(), names) {
		t.Fatalf("sheets %v", book.GetSheetList())
	}
	for _, table := range []struct {
		name string
		rows int
	}{{names[0], 2}, {names[1], 6}, {names[2], 12}, {names[3], 3}} {
		rows, err := book.GetRows(table.name)
		if err != nil || len(rows) != table.rows+1 {
			t.Fatalf("%s has %d rows, error %v", table.name, len(rows), err)
		}
		end, err := excelize.CoordinatesToCellName(len(rows[0]), len(rows))
		if err != nil {
			t.Fatal(err)
		}
		tables, err := book.GetTables(table.name)
		if err != nil || len(tables) != 1 || tables[0].Range != "A1:"+end {
			t.Errorf("%s table range should end at %s, got %v, error %v", table.name, end, tables, err)
		}
		panes, err := book.GetPanes(table.name)
		if err != nil || !panes.Freeze || panes.YSplit != 1 {
			t.Errorf("%s header panes %+v, error %v", table.name, panes, err)
		}
		width, err := book.GetColWidth(table.name, "A")
		if err != nil || width < 12 {
			t.Errorf("%s first column width %f, error %v", table.name, width, err)
		}
	}
	overview, summary, matrix, findings := names[0], names[1], names[2], names[3]
	checkCells(t, book, overview, 2, map[string]string{
		"主机名": "=1+1", "管理 IP": "192.0.2.10", "站点": "lab", "角色": "edge", "厂商": "nxos",
		"设备标签": "rack=B2", "通过": "1", "未通过": "1", "已豁免": "1", "不支持": "0", "停用": "1", "错误": "1",
		"证据不足":   "1",
		"未豁免问题数": "1", "已豁免问题数": "2", "过期豁免": "old-waiver", "策略层": "lab-policy",
		"通过率": "0.5", "健康状态": rep.Devices[0].Health(rep.Checks).Status(),
	})
	checkCells(t, book, overview, 3, map[string]string{
		"主机名": "offline", "管理 IP": "192.0.2.11", "厂商": "h3c", "错误": "6", "通过率": "", "失败阶段": "read_failed", "失败原因": "host_key",
	})
	rateCell := namedCell(t, book, overview, "通过率", 2)
	formattedRate, err := book.GetCellValue(overview, rateCell)
	if err != nil || !strings.Contains(formattedRate, "%") {
		t.Errorf("formatted rate %q, error %v", formattedRate, err)
	}
	for _, field := range []string{"通过", "未通过", "通过率"} {
		kind, err := book.GetCellType(overview, namedCell(t, book, overview, field, 2))
		// The default OOXML cell type is a number, with the type attribute absent.
		if err != nil || kind != excelize.CellTypeNumber && kind != excelize.CellTypeUnset {
			t.Errorf("%s should be numeric, got %v, error %v", field, kind, err)
		}
	}
	checkCells(t, book, summary, 2, map[string]string{
		"检查项 ID": "ntp.servers", "专项": "ntp", "检查项名称": "NTP 服务器", "默认严重级": "medium",
		"通过": "0", "未通过": "1", "错误": "1", "设备数": "2",
	})
	for i, code := range []string{"pass", "fail", "waived", "incomplete", "disabled", "error"} {
		checkCells(t, book, matrix, i+2, map[string]string{"主机名": "=1+1", "专项": "ntp", "状态码": code})
	}
	checkCells(t, book, matrix, 5, map[string]string{"原因": "insufficient_evidence", "缺失维度": "time"})
	checkCells(t, book, matrix, 8, map[string]string{"状态码": "error", "原因": "host_key"})
	checkCells(t, book, findings, 2, map[string]string{
		"检查项 ID": "ntp.servers", "专项": "ntp", "严重级": "high", "问题状态": "未豁免",
		"问题说明": "=1+2", "期望值": "192.0.2.123", "实际值": "192.0.2.124", "证据行号": "14",
		"检查对象": "device:nx01/interface:eth1", "处置建议": "配置时间服务器",
	})
	checkCells(t, book, findings, 3, map[string]string{
		"问题状态": "已豁免", "豁免 ID": "ntp-window", "豁免原因": "@change", "责任人": "值班", "到期日期": "2030-01-01",
	})
	for _, literal := range []struct{ name, header string }{{overview, "主机名"}, {findings, "问题说明"}} {
		cell := namedCell(t, book, literal.name, literal.header, 2)
		got, err := book.GetCellFormula(literal.name, cell)
		kind, kindErr := book.GetCellType(literal.name, cell)
		if err != nil || got != "" || kindErr != nil || kind != excelize.CellTypeInlineString {
			t.Errorf("cell %s %s formula %q type %v, errors %v, %v", literal.name, cell, got, kind, err, kindErr)
		}
	}
}

func TestPartialFailuresAndEffectiveSeverity(t *testing.T) {
	t.Parallel()
	const id = "service.ssh_acl"
	cov, err := evidence.NewCoverage(map[evidence.Dimension]evidence.Status{baseline.FacetSSHACLSources: evidence.StatusPartial})
	if err != nil {
		t.Fatal(err)
	}
	d := report.Device{
		Coverage: cov,
		Policy:   map[assess.RuleID]assess.RulePolicy{id: {Severity: assess.SeverityCritical}},
		Rules:    []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
	}
	rep := report.Report{Checks: []report.Check{{ID: id, Severity: assess.SeverityLow}}, Devices: []report.Device{d, d}}
	rep.Devices[0].Results = []report.Result{
		{Finding: assess.Finding{Rule: id, Severity: assess.SeverityCritical}},
		{Finding: assess.Finding{Rule: id, Severity: assess.SeverityCritical}},
	}
	path := filepath.Join(t.TempDir(), "partial.xlsx")
	if err := workbook.Write(t.Context(), path, rep); err != nil {
		t.Fatal(err)
	}
	book, err := excelize.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	checkCells(t, book, "设备总览", 2, map[string]string{
		"未通过": "1", "未通过且证据不足": "1", "未豁免问题数": "2", "证据不足": "0", "通过率": "0",
	})
	checkCells(t, book, "检查项汇总", 2, map[string]string{
		"未通过": "1", "未通过且证据不足": "1", "不支持": "0", "不适用": "0", "证据不足": "1", "通过率": "0",
	})
	checkCells(t, book, "设备检查明细", 2, map[string]string{
		"默认严重级": "low", "生效严重级": "critical", "状态码": "fail", "原因": "insufficient_evidence",
	})
	checkCells(t, book, "设备检查明细", 3, map[string]string{
		"状态码": "incomplete", "原因": "insufficient_evidence",
	})
}

func TestWriteKeepsPreviousFileOnError(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"cancelled", "oversized cell"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "report.xlsx")
			if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rep := sampleReport()
			if name == "cancelled" {
				cancel()
			} else {
				// Surrogate pairs count as two of Excel's 32,767 UTF-16 units.
				rep.Devices[0].Results[0].Finding.Detail = strings.Repeat("🔍", 16384)
			}
			err := workbook.Write(ctx, path, rep)
			if err == nil || name == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("write error %v", err)
			}
			body, err := os.ReadFile(path)
			if err != nil || string(body) != "previous" {
				t.Errorf("previous report %q, error %v", body, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Errorf("remaining files %v, error %v", entries, err)
			}
		})
	}
}

func namedCell(t *testing.T, book *excelize.File, sheet, header string, row int) string {
	t.Helper()
	rows, err := book.GetRows(sheet)
	if err != nil {
		t.Fatal(err)
	}
	col := slices.Index(rows[0], header)
	if col < 0 {
		t.Fatalf("%s has no column %q", sheet, header)
	}
	cell, err := excelize.CoordinatesToCellName(col+1, row)
	if err != nil {
		t.Fatal(err)
	}
	return cell
}

func checkCells(t *testing.T, book *excelize.File, sheet string, row int, want map[string]string) {
	t.Helper()
	for header, value := range want {
		cell := namedCell(t, book, sheet, header, row)
		got, err := book.GetCellValue(sheet, cell, excelize.Options{RawCellValue: true})
		if err != nil || got != value {
			t.Errorf("%s %s (%s) = %q, want %q, error %v", sheet, cell, header, got, value, err)
		}
	}
}

func sampleReport() report.Report {
	d := report.Device{
		Device: device.Device{ID: "nx01", Name: "=1+1", Mgmt: netip.MustParseAddr("192.0.2.10"),
			Site: "lab", Role: "edge", Labels: map[string]string{"rack": "B2"}},
		Vendor: "nxos", Layers: []string{"lab-policy"}, ExpiredWaivers: []string{"old-waiver"},
		Rules: []assess.RuleOutcome{
			{Rule: "ntp.enabled", State: assess.RuleRan}, {Rule: "ntp.servers", State: assess.RuleRan},
			{Rule: "ntp.source", State: assess.RuleRan},
			{Rule: "ntp.peer", State: assess.RuleSkipped, Reason: assess.ReasonInsufficientEvidence, Missing: []evidence.Dimension{"time"}},
			{Rule: "ntp.rate", State: assess.RuleDisabled}, {Rule: "ntp.sample", State: assess.RuleFailed, Reason: assess.ReasonError},
		},
	}
	rep := report.Report{}
	for _, r := range d.Rules {
		rep.Checks = append(rep.Checks, report.Check{
			ID: r.Rule, Title: string(r.Rule), Severity: assess.SeverityMedium, Category: assess.CategoryConfiguration,
		})
	}
	rep.Checks[1].Title = "NTP 服务器"
	finding := assess.Finding{
		Rule: "ntp.servers", Title: "NTP 服务器", Severity: assess.SeverityHigh, Category: assess.CategoryConfiguration,
		Subject: assess.NewSubject("device", "nx01").Child("interface", "eth1"),
		Detail:  "=1+2", Expected: "192.0.2.123", Actual: "192.0.2.124",
		Evidence: []evidence.SourceRef{{Command: "configuration", Line: 14}}, Remediation: &assess.Remediation{Summary: "配置时间服务器"},
	}
	waiver := &report.Waiver{ID: "ntp-window", Reason: "@change", Owner: "值班", Expires: "2030-01-01"}
	d.Results = []report.Result{{Finding: finding}, {Finding: finding, Waiver: waiver}}
	finding.Rule = "ntp.source"
	d.Results = append(d.Results, report.Result{Finding: finding, Waiver: waiver})
	rep.Devices = []report.Device{d, {Device: device.Device{Name: "offline", Vendor: "h3c",
		Mgmt: netip.MustParseAddr("192.0.2.11")}, Error: "read_failed", Reason: "host_key"}}
	return rep
}
