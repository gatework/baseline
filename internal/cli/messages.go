package cli

import "github.com/gatework/netops/v2/term"

// Operator-facing CLI text (STANDARD NAM-10).
const (
	shortRoot     = "多厂商网络设备配置基线检查"
	longRoot      = "检查设备管理面配置是否符合策略，按设备、厂商或检查项查看差异。可从设备环境读取配置，也可用 --snapshot ID 复核一次固定的备份。"
	shortCheck    = "检查设备合规与检查项通过率"
	shortCoverage = "输出各厂商对基线维度的覆盖能力"
	shortSurvey   = "分析现网配置分布并生成草案策略（自举）"
	shortExplain  = "说明检查项及其对某设备的生效参数"
	shortChecks   = "列出全部检查项"

	flagConfig    = "环境配置目录中的 baseline.yml"
	flagPolicy    = "离线试算策略文件，正式巡检请使用 --settings"
	flagSelect    = "选择纳入范围的设备，可重复"
	flagFormat    = "输出格式"
	flagFailOn    = "存在不低于该严重级的未豁免问题时以退出码 3 结束"
	flagWorkers   = "并发设备数"
	flagQuorum    = "形成共识所需的设备占比"
	flagDraft     = "独立试算草案文件（- 为标准输出），不继承正式策略的全部设置"
	flagTopic     = "仅执行指定专项，可重复或用逗号分隔（用 baseline checks --topics 查看）"
	checkExamples = `  baseline check --offline
  baseline check --topic snmp
  baseline check --select hostname=LAB1-10-SW01 --topic aaa
  baseline check --check service.ssh_acl --details
  baseline check --export 基线检查.xlsx`
	flagNoSettings = "仅跳过可选模块设置，保留环境配置与凭据"
	flagJSON       = "输出版本化 JSON"

	textCoverage        = "厂商\t设备\t%s\n"
	textIssues          = "\n%s 未识别的管理语句（按出现次数）：\n"
	textIssueRow        = "  %6d  %s\n"
	textReferenceValues = "  仅供参考（计入未知，不参与共识）"
	textDistTitle       = "\n%s（%s） 适用 %d，有配置 %d（其中混合 %d），未配置 %d，未知 %d，不支持 %d，共识 %s（%.0f%%）\n"
	textDistRow         = "  %5d  %s  例：%s\n"
	textNoConsensus     = "无"
	textDraftSaved      = "\n草案策略已写入 %s\n"
	textDraftScope      = "这是独立试算草案。仅为所选设备保留最低数量要求，不继承排他限制、豁免等其他设置。请用 check --impact 复核。若只改一个站点或设备，请用 standard preview。"
	textCheckMeta       = "%s\n  标题：%s\n  默认严重级：%s  类别：%s\n  依赖维度：%s\n"
	textParam           = "  参数 %s（%s）\n"
	textResolved        = "\n设备 %s 生效：启用=%t 严重级=%s 层=%s\n  参数：%s\n"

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
	errReport               = "报告格式或版本无效，需要 gatework.operation.v2 中的 baseline.check 或 baseline.report，结果版本 1"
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
	"write_not_qualified":          "此平台、型号、版本和动作尚未通过实机验收，仅供人工审阅",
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
	flagRecheckReport  = "原检查报告 JSON 或分片报告目录，回执过大可用 --check 缩小范围"
)
const msgUnboundSource = "密钥来源尚未绑定。可以导出模板，下发或复验前需指定密钥来源并重新生成计划。"

const errRecheckScope = "所选检查项超出已保存报告的范围"

const (
	shortStatus        = "离线查看优先问题、待验整改、证据缺口和到期豁免"
	shortWaivers       = "按当前清单核对正式豁免范围与到期日，包含未触发的豁免"
	textStandardStatus = "环境 %s  正式标准 %s  证据 %s\n"
	textStatusDates    = "观测时间 %s 至 %s  过期配置 %d 台  仅供参考 %d 台\n"
	textStatusWaivers  = "范围内豁免  已到期 %d 条  7 天内到期 %d 条\n"
	textWaivers        = "环境 %s  范围 %d 台  共 %d 条豁免（设备数为声明范围，含未触发项）\n"
)

var impactLabels = map[string]string{
	"cleared_by_policy": "仅因标准变化而通过", "introduced": "新增偏差", "requirement_changed": "要求改变",
	"scope_changed": "适用范围改变", "waiver_changed": "豁免改变", "definition_changed": "规则定义改变",
	"deviations_changed": "偏差对象改变", "severity_changed": "严重度改变", "persistent": "持续偏差",
	"incomparable": "不可比较", "waiver_added": "新增豁免", "deployment_relaxed": "降低部署要求",
	"exclusive_removed": "允许额外服务", "lower_severity": "降低严重度", "maximum_raised": "延长超时上限",
	"minimum_lowered": "降低最小值", "order_relaxed": "放宽顺序", "previous_failure_cleared": "原偏差被放过",
	"rule_removed": "移除检查", "scope_reduced": "缩小检查范围",
	"required_server_removed": "移除原必需服务器", "endpoint_constraints_removed": "移除原端点要求",
}

const (
	textStandardPlansUnchecked = "未核对已签发计划，不能据此判断已有计划不受影响。"
	textStandardRetry          = "可用 standard show --name %s --saved 查看保存记录，或用 standard preview --from %s 按原意图重新试算"
	textStandardFrom           = "沿用草案 %s 的快照和目标。复算不会覆盖原草案。"
	textStandardDifference     = "原试算 → 本次试算  受影响设备 %d → %d 台  放宽 %d → %d 项  豁免变化 %d → %d 条\n"
)

const (
	textClockReview              = "    离线核对时钟同步与来源，通过后保存本机回执  %s\n"
	textClockReceipt             = "    NTP 运行核验回执 %s，外部工单须人工关闭。\n"
	flagVerifyRuntime            = "在 netops baseline 中离线核对人工登记的 NTP 同步与来源，通过后保存本机回执"
	flagClockDevice              = "指定本次运行核验的设备键，登记涉及多台时必填"
	flagClockConfig              = "使用已复验设备的固定配置采集批次，与 --runtime-id 一起指定"
	flagClockRuntime             = "使用独立 SWTele 时钟批次，只有唯一合格配对时才可省略两批编号"
	textClockMissingAction       = "指定运行核验设备或批次请使用 --verify-runtime"
	textClockRegistrationID      = "--verify-runtime 需要原人工登记的 32 位小写十六进制编号"
	textClockDeviceKey           = "请使用完整的登记设备键 --device-key"
	textClockPairRequired        = "请同时指定独立的 --configuration-id 与 --runtime-id 批次"
	textClockHistory             = "请核对本环境的原登记号、设备键、NTP 动作和完整复验历史"
	textClockLocalOnly           = "运行核验仅限本机统一 CLI，请使用 netops baseline change --verify-runtime 登记号 --offline"
	textClockWrongOrigin         = "请使用原 NTP 人工登记号，不可使用计划摘要或复验编号"
	textClockVerified            = "NTP 同步与来源已核验。设备 %s 的运行回执 %s，外部工单仍须人工关闭。\n"
	textClockMultipleDevices     = "本次登记涉及多台设备，请选择一台。"
	textClockMultiplePairs       = "找到多组候选，尚未核验同步和来源。请按原工单核对并只选一组（最多显示 20 组）。"
	textClockSelectionIncomplete = "候选过多，无法确认唯一配对。请指定 --configuration-id 与 --runtime-id。"
	textClockMissingPair         = "请提供本次变更复验后的配置批次及其后五分钟内的 SWTele 时钟批次。"
	textClockUnsynced            = "运行观测未确认 NTP 已同步，请先核对时钟同步状态。"
	textClockNoSource            = "无法确认同步来源与配置中的时钟源一致，请核对两批观测。"
	textClockReviewFirst         = "%s。请先查看 %s\n"
	textClockNoReplacement       = "该次复验已有其他批次的运行回执，不可替换。请先核对原登记。"
)

const (
	textFieldPending    = "待现场人工验收"
	textFieldAccepted   = "现场人工已验收"
	textTrackingSummary = "整改登记 %d 次，已核验 %d 次，人工验收 %d 次（按登记日期 UTC）\n"
	textTrackingPending = "待验 %d 台设备，%d 次登记，%d 条明细\n"
	textTrackingExample = "    查看一条  %s\n"
)

const (
	shortFieldTrack            = "将需要现场设计的关联问题登记到外部工单，不执行变更"
	flagFieldTicket            = "已批准的外部工单编号"
	shortFieldAccept           = "从新配置重新复验后记录本机人工验收依据，不关闭外部工单"
	flagFieldEvidence          = "已人工核对的外部验收依据编号"
	flagFieldCollection        = "用于本次配置复验的固定采集批次，与 --snapshot 二选一"
	flagFieldReport            = "当前环境命名正式报告"
	textFieldLocalOnly         = "现场整改仅限本机，沿用正式标准、固定报告和原设备范围"
	textFieldTicketRequired    = "请使用 --ticket 指定实际工单编号"
	textFieldCompleteReport    = "请从完整正式报告中选择同一设备的一组人工设计问题"
	textFieldCompleteGroup     = "只能登记需现场设计的完整关联组，请先用 issues repair-preview 核对全部问题。已有脚本的计划请用 change --register-manual"
	textFieldCheckIdentity     = "设备身份或范围已变化，请重新检查"
	textFieldEnvironment       = "请指定登记所属环境"
	textFieldEvidenceRequired  = "请指定人工登记编号和实际验收依据 --evidence"
	textFieldSeparateEvidence  = "请单独填写现场核对后的验收依据编号"
	textFieldProofSource       = "配置复验需要新的 --snapshot 或 --collection-id，外部依据仅记录编号"
	textFieldOriginalEnv       = "请选择原登记所属环境"
	textFieldOriginalTicket    = "请核对原登记的工单编号"
	textFieldNoReplacement     = "该登记已有人工验收回执，不可覆盖"
	textFieldScopeChanged      = "设备身份、范围或正式标准已变化，请重新审阅"
	textFieldOriginalChanged   = "原报告、问题或设备身份已变化"
	textFieldRecheckRequired   = "请先用登记后的独立配置证据复验全部问题，通过后再记录人工验收"
	textFieldIndependentRecord = "验收依据请填写单独的现场核对记录编号，不能复用配置证据、问题或登记编号"
	textFieldReceiptInvalid    = "人工登记或验收依据不完整，请核对原工单"
	textFieldRegistration      = "现场人工整改  %s  工单 %s  设备 %s  规则 %s  %s\n"
	textFieldRestore           = "验收回执不完整，请按原工单核对并恢复回执。"
	textFieldAcceptance        = "人工验收依据 %s  操作人 %s  时间 %s。仅记录人工验收，外部工单仍由人工关闭。\n"
	textFieldAccept            = "人工核对业务和持久化后，将 EVIDENCE_REF 换成独立记录编号再登记验收  %s %s\n"
)

const (
	flagPendingReason     = "按待验原因筛选，配合 --pending 使用（"
	flagStatusGroup       = "展开原优先项或待验明细续页，范围、标准或观测变化后失效"
	flagStatusOffset      = "优先项或待验明细偏移量"
	flagStatusLimit       = "每页 1–100 条优先项或待验明细"
	textRemediationChoice = "请选择 --plan、--show REF、--show-ticket 工单号、--register-manual PLAN_ID、--apply PLAN_ID、--verify ATTEMPT 或 --verify-runtime 登记号"
	textFieldTrack        = "经人工设计后关联外部工单  %s %s\n"
)

const (
	textStandardSavedName       = "--saved 需要同时指定 --name 候选名"
	flagStandardSaved           = "配合 --name 查看保存当时的摘要，不重算也不确认可发布"
	flagRecalculateDraft        = "按原草案的快照、范围和目标重新试算，另存时使用新名称"
	flagStandardPlanReview      = "核对已签发的本机计划完整摘要，可重复，最多 20 项。默认未核对计划"
	textReviewedPlanImpact      = "  已签发计划 %s  可能受影响设备 %d  无法核验 %d\n"
	textOriginalDraft           = "  原草案 %s\n"
	textDraftDate               = "  评估日期 %s\n"
	textPlanDigestRequired      = "请指定要核对的计划完整摘要"
	textStandardTrialHeader     = "离线试算  环境 %s  范围 %s  检查项 %s\n"
	textStandardTrialTarget     = "目标 %s\n"
	textStandardTrialIncomplete = "证据不足，请核对快照后重新试算。"
	textWaiverReviewAgain       = "正式标准已变化，请用 waivers 重新核对原豁免的对象和范围，再试算续期"
	textConsensusReviewAgain    = "建议已变化或未达标，请核对快照、范围、样本条件后重新 standard suggest"
	textUnknownPreviewVersion   = "无法识别候选试算版本，请重新试算"
	textLocalDraftEnv           = "请在本机指定候选所属环境"
	textDraftBinding            = "候选名称、所属环境或记录摘要不符"
	textDraftNewDay             = "已跨评估日"
	textDraftPolicyChange       = "正式标准已变化"
	textDraftInsufficient       = "当前试算证据不足"
	textDraftTrialChanged       = "试算依据已变化"
	textFromDraftName           = "--from 需要本机草案名称，另存时请使用新名称"
	textFromDraftConflict       = "--from 沿用原草案，不能同时指定 --%s"
	textFromDraftOnly           = "仅支持按未发布草案重新试算，请先核对保存记录和工单"
	textDraftEvaluationDates    = "评估日 %s → %s\n"
	textDraftRecheckImpact      = "正式标准已变化，请重新核对影响。"
)

const (
	textPendingFilterRequired = "按工单、登记日期或待验原因筛选请加 --pending"
	textUnknownPendingReason  = "--reason 需要有效的待验原因，请查看 status --help"
	textPendingHeader         = "待验 %d 台设备，%d 次登记，%d 条明细（按登记日期 UTC）\n"
)

const (
	textStandardPreviewStep   = "  按本次建议试算，尚未保存\n  %s\n"
	textStandardSaveStep      = "核对全部页面、范围及目标，确认后执行以下命令保存草案。可将 --name 改为未使用的名称。\n  %s\n"
	textStandardManualSave    = "请在本机核对本次输入。确认后将 preview 改为 save，沿用原始参数，去掉分页选项，追加 --name %s --confirm %s。\n"
	textStandardSavedReview   = "已保存草案 %s，正式标准未变。请在本机审阅\n  %s\n"
	textStandardAudit         = "人工审批前请复核全部页面、放宽项和豁免变化。取得独立审批工单后，发布时 --confirm 使用候选摘要 %s。\n"
	textStandardRenewalTarget = "豁免续期至 %s。请在本机核对豁免对象、责任人和理由。"
	textStandardDraftHelp     = "草案名称须为 1–64 位，以英文字母或数字开头，其余还可用 - 和 _。--confirm 需要完整试算摘要"
)

const (
	textFieldConfigReview      = "现场处理后用独立配置复验  %s\n"
	textShowVerification       = "    查看复验  %s\n"
	textShowLinkedRegistration = "独立变更验收  %s  %s\n"
)

const (
	flagPendingList          = "按设备列出待验明细，核对登记与验收数量"
	flagPendingOperator      = "按设备列出尚未完成验收的人工登记"
	flagPendingTicket        = "仅本机，配合 --pending 精确查找原工单号"
	textPendingTicketInvalid = "请用 --ticket 指定完整的本机登记工单号"
	textPendingDates         = "--%s 需要 YYYY-MM-DD 格式的 UTC 登记日期"
	textPendingPageInvalid   = "请核对登记日期先后、每页 1–100 条和续页所需的 --group-ref"
	textPendingStale         = "待验登记、证据或范围已变化，请重新查看待验设备"
	textPendingFilter        = "工单 %s，外部关单状态请到原系统核对。"
	textPendingByReason      = "仅查看“%s”，不统计其他原因和已验收登记。"
	textPendingPartial       = "登记历史不完整，不能据此确认全部验收。请按原登记号复核。"
	textPendingEmpty         = "当前范围和筛选条件下未找到登记，请核对环境、设备和筛选条件。"
	textPendingTicketLabel   = "  工单 %s"
	textChangeEvidence       = "  %s  %s\n    配置 %s  运行 %s  业务 %s  持久化 %s\n"
	textEvidenceOK           = "已核验"
	textEvidencePending      = "待核实"
	textEvidenceOmitted      = "不适用"
	textPendingDetail        = "    查看登记  %s\n"
	textPendingNext          = "下一页  %s\n"
	textPendingOpen          = "查看待验明细  %s\n"
	textPendingOverview      = "查看配置概览  %s\n"
	textPendingContext       = "环境 %s  配置评估与整改验收分别统计。\n"
	textPendingAssessment    = "配置评估不完整，请核对证据缺口。"
	textSinglePlanReview     = "确认所列关联问题后，只生成审阅计划，不执行设备变更  %s\n"
	textBatchManualReview    = "    查看现场方案及工单登记步骤  %s\n"
)

const (
	flagShowTicket         = "仅本机，按完整工单号查看本环境的全部整改登记，包括已验收和已离开清单的设备"
	textTicketHistory      = "环境 %s  工单 %s  本机整改登记（UTC），外部关单状态请到原系统核对。\n"
	textTicketCount        = "共 %d 次登记，按登记时间从新到旧排列。\n"
	textTicketDevices      = "%d 台设备，待验 %d 台"
	textTicketEmpty        = "本环境未找到对应登记，请核对工单号、大小写和原环境。"
	textTicketMixed        = "各设备验收进度不同，请查看原登记"
	textTicketPartial      = "登记历史或当前审阅条件不完整，以下仅供核对原登记，不能据此确认全部通过。"
	textTicketHint         = "查看本工单在原环境的全部登记（含已验收和已离开清单的设备）  %s\n"
	textTicketScopeMissing = "当前设备清单或正式标准不可用，无法核对原登记的适用范围"
)

const (
	textStandardReviewHeader = "待发布草案 %s  环境 %s  范围 %s  检查项 %s\n"
	textStandardReviewPages  = "另有未显示的内容，可将上方续页参数加在审阅命令后。"
	textStandardAlreadySaved = "本次试算与已保存草案 %s 一致，无需重复保存。请在本机审阅\n  %s\n"
	textStandardOccupied     = "名称 %s 已占用，原记录不会被覆盖。建议改用 %s。\n"
	textStandardUnavailable  = "无法核对本机草案目录。请先检查当前环境的标准历史和目录权限，再确认是否需要保存。"
)

const (
	textClockRegistrationProgress = "查看原登记下全部设备的进度  %s\n"
	textClockCandidate            = "第 %d 组  配置 %s  时钟 %s\n"
	textClockInspectPair          = "    只读核对这组观测  %s\n"
	textClockSavePair             = "    选定后核验，通过才保存回执  %s\n"
	textClockMemberMissing        = "未找到该设备在指定批次中的完整证据，请核对设备和两批编号。"
	textClockEvidenceTime         = "复验完成于 %s。可查看本机最近的观测时间和批次编号，查询不会补采。\n"
	textClockInspectConfig        = "    配置证据  %s\n"
	textClockInspectRuntime       = "    时钟证据  %s\n"
	textClockKeepPair             = "已保留指定批次。如改用新证据，请同时核对并替换下面的两批编号。"
	textClockSelectPair           = "核对观测时间后填入两批编号，通过才保存回执  %s\n"
	textClockConfigSlot           = "<配置批次>"
	textClockRuntimeSlot          = "<时钟批次>"
	textClockRetry                = "补齐证据后重试，通过才保存回执  %s\n"
)
