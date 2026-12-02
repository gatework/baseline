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
	flagNoSettings = "跳过自动发现的设置文件"
	flagJSON       = "输出版本化 JSON"

	textCoverage    = "厂商\t设备\t%s\n"
	textIssues      = "\n%s 未识别的管理语句（按出现次数）：\n"
	textIssueRow    = "  %6d  %s\n"
	textDistTitle   = "\n%s（%s） 适用 %d，有配置 %d（其中混合 %d），未配置 %d，未知 %d，不支持 %d，共识 %s（%.0f%%）\n"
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

const (
	textDevice              = "设备"
	textSubject             = "资源"
	textExpired             = "过期豁免"
	flagReport              = "读取已保存的 check JSON 报告"
	flagDevice              = "设备名称或 IP"
	flagInterface           = "按完整接口名或缩写查看 nac.ports 逐口判定，需要 --device"
	textVendor              = "厂商"
	textInspectedAt         = "巡检时间"
	textIssue               = "证据问题"
	textTied                = "并列，无共识"
	textObserved            = "实际配置"
	textBuiltinPolicy       = "内置基线"
	textParams              = "参数"
	textDefaultVLAN         = "VLAN 来源"
	textPlatformDefault     = "平台默认值"
	textNone                = "无"
	textReadFailure         = "设备 %s 已取得配置，本次采集部分失败（%s）\n"
	textFallback            = "设备 %s 使用 %s 的历史配置，刷新失败（%s）\n"
	errReportLive           = "--report 与 --live 不能同时使用"
	textSource              = "备份来源：选中 %d，可读 %d，缺失 %d，无效 %d，冲突 %d\n"
	textExplainStatus       = "  状态：%s  原因：%s\n"
	textSourceRef           = "  备份：%s  状态：%s  原因：%s  时间：%s  SHA-256：%s\n"
	textActual              = "  %s  期望：%s  实际：%s\n"
	textWaiver              = "  豁免：%s  原因：%s  负责人：%s  到期：%s\n"
	textEvidence            = "  证据：%s  第 %d 行  SHA-256：%s\n"
	textVersionLines        = "  %s 的配置行 %v\n"
	textControl             = "  %s：%s\n"
	textPortCounts          = "  二层物理口 %d 个，达标 %d，违反基线 %d，交换机互联 %d，策略排除 %d，待核实 %d\n"
	textPortChoice          = "  使用 --interface 接口名查看逐口证据\n"
	textPort                = "接口"
	textPortMode            = "链路模式"
	textAuth                = "认证配置"
	textPortAuth            = "802.1X=%t  MAC=%t  shutdown=%t"
	textWiredStates         = "有线 802.1X 设备部署　全局与接口均已配置 %d，仅全局 %d，仅接口 %d，均未配置 %d，待核实 %d，不适用 %d，无法检查 %d\n"
	textWiredReady          = "  全局开启且至少一个物理口具备本地认证条件的设备 %d 台，确认具备条件的物理口 %d 个\n"
	textWiredGlobal         = "  全局有线 802.1X　%s（%s）\n"
	textWiredOn             = "开启"
	textWiredPolicy         = "  设备部署期望　%s（%s）\n"
	textWiredOff            = "关闭"
	textWiredUnknown        = "待核实"
	textConfigLine          = "配置第 %d 行"
	textWiredObserved       = "  已确认二层物理口 %d 个，声明认证的物理或聚合接口 %d 个，本地具备认证条件的物理口 %d 个\n"
	textWiredTrigger        = "  首个接口认证声明　%s（配置第 %d 行）\n"
	textWiredPartial        = "  部分配置待核实，以上数量仅计入已确认的接口\n"
	textPortControl         = "端口授权模式"
	textEnableLayer         = "决定本项启停的策略层"
	textPortEnforcement     = "聚合认证生效位置"
	textPortGroup           = "所属聚合"
	textPortPeer            = "互联线索"
	textPortPolicy          = "排除策略"
	textPortBoth            = "  同时配置 802.1X 和 MAC 认证 %d 个\n"
	textPortReason          = "端口判定"
	textVerificationPartial = "  本项检查含待核实的证据\n"
	errInterfaceContext     = "--interface 需要 nac.ports 检查项及完整接口名或缩写"
	errUnknownInterface     = "设备 %s 的逐口判定中未找到接口 %s"
	errDuplicateInterface   = "设备 %s 的多个接口匹配 %s"
	errReport               = "报告格式或版本无效，需要 baseline.check.v1 或 baseline.report.v1"
	errNeedDevice           = "请使用 --select 或 --device 指定一台设备"
	errDuplicateDevice      = "多条记录匹配 %s，请核对清单中的设备身份"
	errUnknownDevice        = "未找到设备 %s"
	textInspectedPolicy     = "\n设备 %s 生效：启用=%t 严重级=%s 层=%s\n"
)

// portReasons describes the rules' stable reason codes to an operator.
var portReasons = map[string]string{
	"global_disabled":         "全局有线 802.1X 已关闭",
	"deployment_expected_off": "设备策略要求关闭有线 802.1X，逐口部署检查不适用",
	"no_dot1x_interface":      "备份中没有已配置有线 802.1X 认证的二层接口",
	"not_switch":              "设备不承担有线交换",
	"platform_unknown":        "平台的有线准入能力待核实",
	"no_l2_ports":             "备份未列出适用的二层物理口",
	"partial_config":          "部分配置证据待核实",
	"dot1x_enabled":           "有效启用 802.1X",
	"dot1x_missing":           "缺少端口 802.1X",
	"mac_only":                "仅启用 MAC 认证",
	"force_authorized":        "端口被强制放行",
	"force_unauthorized":      "端口被强制拒绝认证",
	"unknown_control":         "端口授权模式待核实",
	"unknown_mode":            "端口的二层模式待核实",
	"aggregate_unsupported":   "该平台的聚合端口无法落实要求的认证",
	"aggregate_unconfigured":  "物理成员及所属聚合均未配置 802.1X，具体生效位置需核实平台型号",
	"duplicate_aggregate":     "所属聚合存在重复声明，成员有效配置待核实",
	"duplicate_interface":     "接口在备份中有重复声明",
	"aggregate_unknown":       "聚合认证生效位置待核实",
	"aggregate_missing":       "缺少聚合接口配置",
	"exempt_interfaces":       "命中接口名称排除",
	"exempt_descriptions":     "命中接口描述排除",
	"exempt_vlans":            "命中 VLAN 排除",
	"irf":                     "IRF 堆叠绑定",
	"vpc_peer":                "vPC 对等链路绑定",
	"reciprocal":              "两端配置互相指明交换机及接口",
	"hint":                    "单侧互联线索",
	"no_required_ports":       "全部可见端口已排除",
	"interface_unobserved":    "备份证据不完整，未见此接口判定",
	"port_detail_unavailable": "报告未记录逐口判定",
}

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
var repairReasons = map[string]string{
	"absent_from_report":           "设备不在原报告中",
	"backup_unavailable":           "需补采并校验该设备的备份",
	"community_identity_missing":   "需定位原团体声明",
	"conflicting_repairs":          "多项修复将修改同一资源，需协调目标",
	"disabled":                     "生效策略已关闭检查",
	"finding_not_reproduced":       "原发现未能从本次检查重现",
	"incomplete":                   "检查所需证据不足",
	"incomplete_evidence":          "修复所需证据不足",
	"no_native_repair":             "当前平台尚无原生修复脚本",
	"not_applicable":               "当前设备不适用",
	"operator_hold":                "运维目标要求暂缓",
	"related_finding_waived":       "同一资源还涉及有效豁免",
	"report_check_scope_mismatch":  "原报告的检查范围与当前选择不一致",
	"report_policy_mismatch":       "生效策略已变化，需重新检查",
	"report_source_mismatch":       "当前备份或设备身份与原报告不一致",
	"site_target_unconfirmed":      "站点时间源待负责人确认",
	"source_model_mismatch":        "解析模型与备份摘要不一致",
	"unsupported":                  "该平台缺少检查所需能力",
	"waived":                       "当前存在有效豁免",
	"wired_deployment_unconfirmed": "需确认设备准入部署目标",
}

const (
	shortRecheck       = "用新备份逐对象复验原报告中的未结配置偏离"
	errRecheckReport   = "需要 --report 指定原检查报告"
	flagRecheckCollect = "从授权清单实时采集原报告范围内的设备"
	flagRecheckRules   = "仅复验指定规则"
	flagRecheckReport  = "原检查报告 JSON"
)
const errRecheckScope = "所选检查项超出已保存报告的范围"
