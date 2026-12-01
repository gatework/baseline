package cli

import "github.com/gatework/netops/term"

// Operator-facing CLI text (STANDARD NAM-10).
const (
	shortRoot     = "多厂商网络设备配置基线检查"
	longRoot      = "使用 check --collect 采集并备份设备运行配置，或使用 check --source 分析已有备份。\n从配置中提取厂商无关的管理面模型，按可分层、可例外的策略检查 3A、syslog、NTP、SNMP、VTY/Console、SSH ACL、本地账户、802.1X、接口与厂商最佳实践。\n\n默认采集目录：~/.local/share/gatework/baseline/latest\n配置文件：~/.gatework/baseline.yml（可选）"
	shortCheck    = "检查设备合规与检查项通过率"
	shortCoverage = "输出各厂商对基线维度的覆盖能力"
	shortSurvey   = "分析现网配置分布并生成草案策略（自举）"
	shortExplain  = "说明检查项及其对某设备的生效参数"
	shortChecks   = "列出全部检查项"

	flagConfig    = "配置文件（默认 $BASELINE_CONFIG、./baseline.yml、~/.gatework/baseline.yml）"
	flagSource    = "配置备份目录（含 plan.json 或 <名称>-<IP>.txt）"
	flagPolicy    = "基线策略文件"
	flagSelect    = "选择纳入范围的设备，可重复"
	flagFormat    = "输出格式"
	flagFailOn    = "存在不低于该严重级的未豁免问题时以退出码 3 结束"
	flagWorkers   = "并发设备数"
	flagQuorum    = "形成共识所需的设备占比"
	flagDraft     = "草案策略输出文件（- 为标准输出）"
	flagTopic     = "仅执行指定专项，可重复或用逗号分隔（用 baseline checks --topics 查看）"
	checkExamples = `  baseline check --collect
  baseline check --topic snmp
  baseline check --select hostname=LAB1-10-SW01 --topic aaa
  baseline check --check service.ssh_acl --details
  baseline check --export 基线检查.xlsx`

	textCoverage    = "厂商\t设备\t%s\n"
	textIssues      = "\n%s 未识别的管理语句（按出现次数）：\n"
	textIssueRow    = "  %6d  %s\n"
	textDistTitle   = "\n%s（%s）：%d 台有配置，%d 台无；共识 %s（%.0f%%）\n"
	textDistRow     = "  %5d  %s  例：%s\n"
	textNoConsensus = "无"
	textDraftSaved  = "\n草案策略已写入 %s\n"
	textCheckMeta   = "%s\n  标题：%s\n  默认严重级：%s  类别：%s\n  依赖维度：%s\n"
	textParam       = "  参数 %s（%s）\n"
	textResolved    = "\n设备 %s 生效：启用=%t 严重级=%s 层=%s\n  参数：%s\n"

	errPrefix       = "错误："
	errUsageHint    = "（运行 baseline --help 查看用法）"
	errUnknownCheck = "未知检查项 %s"
	errFormat       = "未知输出格式 %q"
	errSeverity     = "--fail-on %q 不是 info、low、medium、high、critical 之一"
)

var sourceMessages = term.Messages{
	"rule_error": "规则执行出错", "rule_panic": "规则内部错误", "invalid_finding": "规则返回的问题无效", "undeclared_param": "规则使用了未声明的参数",

	"read_failed": "读取备份失败", "unsupported_vendor": "无法识别厂商", "parse_failed": "配置解析失败",
	"extract_failed": "提取配置失败", "policy_failed": "策略解析失败", "check_failed": "规则执行失败",
	"file_missing": "备份文件缺失", "integrity_mismatch": "备份完整性校验失败", "not_collected": "未取得备份",
	"file_unreadable": "备份文件不可读", "invalid_file": "备份文件无效", "receipt_missing": "缺少采集回执",
	"duplicate_receipt": "回执重复", "receipt_identity": "回执与设备身份冲突", "invalid_receipt": "采集回执无效",
	"invalid_summary": "采集摘要无效", "collection_skipped": "采集已跳过", "collection_failed": "采集失败",
}

var topicNames = map[string]string{
	"aaa": "管理登录、授权与计费", "account": "本地账户", "clock": "时区",
	"iface": "接口", "line": "VTY 与 Console", "logging": "Syslog",
	"nac": "802.1X 与 MAC 认证", "ntp": "时间同步", "service": "管理服务与 SSH ACL",
	"snmp": "SNMP 管理", "text.comware": "Comware 最佳实践", "text.nxos": "NX-OS 最佳实践",
}
