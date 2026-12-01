package cli

// Operator-facing CLI text (STANDARD NAM-10).
const (
	shortRoot      = "多厂商网络设备配置基线检查"
	longRoot       = "从配置备份提取厂商无关的管理面模型，按可分层、可例外的策略检查 3A、syslog、NTP、SNMP、VTY/Console、SSH ACL、本地账户、802.1X、接口与厂商最佳实践。"
	shortCheck     = "按策略检查设备基线"
	shortCoverage  = "输出各厂商对基线维度的覆盖能力"
	shortSurvey    = "分析现网配置分布并生成草案策略（自举）"
	shortExplain   = "说明检查项及其对某设备的生效参数"
	shortChecks    = "列出全部检查项"
	textDevice     = "设备"
	textSubject    = "资源"
	textDetail     = "说明"
	textID         = "检查项"
	textTitle      = "标题"
	textDimensions = "依赖维度"
	textSeverity   = "严重级"
	textExpired    = "过期豁免"

	flagNoSettings = "跳过自动发现的设置文件"
	flagJSON       = "输出版本化 JSON"
	flagReport     = "读取已保存的 check JSON 报告"
	flagConfig     = "配置文件（默认 $BASELINE_CONFIG、./baseline.yml、~/.gatework/baseline.yml）"
	flagSource     = "固定读取配置备份目录或按设备保存的运行快照"
	flagPolicy     = "基线策略文件"
	flagSelect     = "设备选择器，可重复：名称通配、IP、网段、region=、site=、role=、vendor=、label:键=值"
	flagFormat     = "输出格式"
	flagFailOn     = "存在不低于该严重级的未豁免问题时以退出码 3 结束"
	flagWorkers    = "并发设备数"
	flagQuorum     = "形成共识所需的设备占比"
	flagDraft      = "草案策略输出文件（- 为标准输出）"
	flagDevice     = "设备名称或 IP"
	flagInterface  = "按完整接口名或缩写查看 nac.ports 逐口判定，需要 --device"
	flagLimit      = "最多列出的问题数（0 不限）"

	textSummary         = "选中 %d 台，合规 %d 台，有违规 %d 台，检查不完整 %d 台。最高严重级 %s\n"
	textByCheck         = "\n检查项\t严重级\t不合规\t豁免\t合规\t不支持\t停用\t不适用\t不完整\t错误\t标题\n"
	textFindings        = "\n未豁免问题（按严重级）：\n"
	textWaivedCount     = "\n已豁免 %d 项；过期豁免：%s\n"
	textFailed          = "\n无法检查的设备：\n"
	textFailedRow       = "  %s\t%s\n"
	textVendor          = "厂商"
	textIssues          = "\n%s 未识别的管理语句（按出现次数）：\n"
	textIssueRow        = "  %6d  %s\n"
	textDistTitle       = "\n%s（%s） 适用 %d，有配置 %d（其中混合 %d），未配置 %d，未知 %d，不支持 %d，共识 %s（%.0f%%）\n"
	textDistRow         = "  %5d  %s  例：%s\n"
	textInspectedAt     = "巡检时间"
	textIssue           = "证据问题"
	textTied            = "并列，无共识"
	textObserved        = "实际配置"
	textNoConsensus     = "无"
	textDraftSaved      = "\n草案策略已写入 %s\n"
	textMore            = "… 另有 %d 项，使用 --limit 0 或 --format json 查看全部\n"
	textCheckMeta       = "%s\n  标题：%s\n  默认严重级：%s  类别：%s\n  依赖维度：%s\n"
	textParam           = "  参数 %s（%s）\n"
	textResolved        = "\n设备 %s 生效：启用=%t 严重级=%s 层=%s\n"
	textBuiltinPolicy   = "内置基线"
	textParams          = "参数"
	textDefaultVLAN     = "VLAN 来源"
	textPlatformDefault = "平台默认值"
	textNone            = "无"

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
	textWiredDeployment     = "  已配置有线 802.1X 的接口 %d 个，首个 %s（行 %d），全局启用=%t\n"
	textPortControl         = "端口授权模式"
	textEnableLayer         = "决定本项启停的策略层"
	textPortEnforcement     = "聚合认证生效位置"
	textPortGroup           = "所属聚合"
	textPortPeer            = "互联线索"
	textPortPolicy          = "排除策略"
	textPortBoth            = "  同时配置 802.1X 和 MAC 认证 %d 个\n"
	textPortReason          = "端口判定"
	textVerificationPartial = "  本项检查含待核实的证据\n"
	errInterfaceContext     = "--interface 需要 nac.ports 检查项、--device 和完整接口名或缩写"
	errUnknownInterface     = "设备 %s 的逐口判定中未找到接口 %s"
	errDuplicateInterface   = "设备 %s 的多个接口匹配 %s"
	errReport               = "报告格式或版本无效，需要 baseline.check.v1"
	errNeedDevice           = "--report 需要 --device 指定设备"
	errDuplicateDevice      = "多条记录匹配 %s，请核对清单中的设备身份"
	errQuorumDraft          = "--draft - 与 JSON 输出不能同时使用"
	errNoTargets            = "所选范围没有匹配的设备"
	errLimit                = "--limit 必须大于或等于 0"
	errPrefix               = "错误："
	errUsageHint            = "（运行 baseline --help 查看用法）"
	errUnknownCheck         = "未知检查项 %s"
	errUnknownDevice        = "未找到设备 %s"
	errFormat               = "未知输出格式 %q"
	errSeverity             = "--fail-on %q 不是 info、low、medium、high、critical 之一"
)

// portReasons describes the rules' stable reason codes to an operator.
var portReasons = map[string]string{
	"global_disabled":         "全局有线 802.1X 已关闭",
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
