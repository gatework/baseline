package workbook

import "slices"

// Keep the operator-facing workbook labels and column widths together.
var (
	deviceColumns = []column{
		{"主机名", 28}, {"管理 IP", 27}, {"站点", 18}, {"角色", 18}, {"厂商", 20}, {"设备 ID", 24}, {"设备标签", 28},
	}
	statusColumns = []column{
		{"通过", 12}, {"未通过", 12}, {"已豁免", 12}, {"不支持", 12}, {"不适用", 12}, {"停用", 12}, {"错误", 12},
		{"证据不足", 18}, {"未通过且证据不足", 22},
	}
	checkColumns = []column{
		{"专项", 18}, {"检查项 ID", 34}, {"检查项名称", 44}, {"类别", 22}, {"默认严重级", 16},
	}
	overviewLayout = layout{"设备总览", slices.Concat(deviceColumns, []column{{"健康状态", 18}, {"通过率", 16}}, statusColumns, []column{
		{"未豁免问题数", 18}, {"已豁免问题数", 18}, {"失败阶段", 20}, {"失败原因", 32}, {"过期豁免", 32}, {"策略层", 28},
	})}
	summaryLayout = layout{"检查项汇总", slices.Concat(checkColumns, []column{{"设备数", 14}}, statusColumns, []column{{"通过率", 16}})}
	checksLayout  = layout{"设备检查明细", slices.Concat(deviceColumns, checkColumns, []column{
		{"生效严重级", 16}, {"状态", 14}, {"状态码", 18}, {"原因", 28}, {"缺失维度", 26},
	})}
	findingsLayout = layout{"问题明细", slices.Concat(deviceColumns, []column{
		{"专项", 18}, {"检查项 ID", 34}, {"检查项名称", 44}, {"类别", 22}, {"严重级", 14}, {"问题状态", 16},
		{"检查对象", 46}, {"问题说明", 64}, {"期望值", 36}, {"实际值", 36}, {"证据行号", 16}, {"处置建议", 52},
		{"豁免 ID", 24}, {"豁免原因", 42}, {"责任人", 20}, {"到期日期", 18}, {"问题字段", 32}, {"核验命令", 42}, {"参考", 44},
	})}
)

const (
	openFinding   = "未豁免"
	waivedFinding = "已豁免"
)
