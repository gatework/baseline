# 基线巡检的三轮审查与 AI 接口

## 一、从完整运维流程确定边界

初次审查使用 Baseline v0.22.0、NetOps v2.5.0、net-connector v0.30.0 和两个 v0.13.0 入口。发布分支纳入了 NetOps 已合入主线的身份核验和变更边界。两个入口复用 v0.14.0 已发布的证据生命周期和受控采集任务，兼容旧命令。巡检状态来自固定报告和现有证据库，问题 ID 可以重复计算，不增加工单数据库或第二份设备清单。

先明确环境、设备和证据，再查规则与对象，分别收集确认的偏差与缺证。对选定问题取诊断和行号。人工设计、审批、执行后，用有独立来源且时间更晚的证据复验配置。服务、登录和持久化需要各自的检查记录。**自动下发资格为零**。MCP 不提供写设备的工具，访问者不能通过指定选择器扩大一次补采的范围。

按用途选择入口。日常问答用默认原子目录。导入、整网报告、审批及审阅原文可在本机 CLI 完成。默认与 compact stdio、HTTP 统一入口还可按权限检索能力、计划、导出与人工交接。独立基线目录保持精简。批量在线任务由已有受控队列承担。若要复现旧工具目录，stdio 显式传 `--catalog full`，HTTP 启动时传 `serve --baseline-catalog full`，切换后重新拉取工具定义。只需要基线的个人客户端可运行 `GATEWORK_ENVIRONMENT=lab net-mcp --catalog baseline-ai`。

## 二、逐模块改动与数据契约

### 审查发现及修正

| 层次与代码位置 | 发现 | 落地行为与验证 |
| --- | --- | --- |
| `net-connector/profiles`、`internal/bootstrap` | 方言匹配重复准备，运行时退出和取消时有资源滞留风险 | 复用预编译规则，隔离调用方数据。清理运行时，传递取消信号，固定批次按成员构建设备输入 |
| `netops/store`、`collection`、`cli/cachecmd` | 旧归档、最新采集尝试和当前可读配置可能混淆，并发复用有时间窗口 | 区分本次失败与历史正文，按相同的可读性与冲突判定报告状态。锁内复核复用，按配置代次读取，最多 16 个导入任务共享 64 MiB 原始读取预算。读取清单始终重新验文件内容，仅复用相同摘要的最近一次 YAML 解析 |
| `internal/source`、`internal/workflow`、`policy` | 目录读取、拓扑准备和逐设备策略解析重复分配 | 复用只读数据，限定缓存生命周期，用取消和并发测试验证。保留现有配置、日志、错误分类与标准结果框架 |
| `vendors`、`check`、`survey` | 局部认证可能被当成全局认证，同址跨 VRF、部分证据和逐口豁免容易误判 | PAN-OS 主备槽位独立，来源与主机分开判定，NAC 按成员应用豁免，AAA 保留功能对象。精确路径变化见[领域审查](domain-review.md) |
| `report`、`remediate` | 对象消失、结果被豁免或策略变化容易被误读为已修复 | 共用偏差拆分和对象键。复验核对原对象、策略、证据和正向证明。未来时间、复用和回退证据不能销项 |
| `internal/cli`、`internal/repairfile` | 大报告超过终端输出上限，计划写入中断后再次生成可能产生不同计划 | 正式报告 v6，单文件 32 MiB，分片每片 8 MiB、总计 512 MiB。校验清单、分片长度与摘要。逐台解析并校验未选中行。本机按用户、环境和摘要[恢复计划发布](remediation.md) |
| `operator`、`netops-cli/suite` | 直接把 CLI 变体交给模型，调用成本高，输出难比较 | 共享有类型的 Go 结果和 JSON Schema。只投影允许的字段，对分页绑定查询和内容。CLI 直接调用相同操作 |
| `net-mcp` | 读、敏感读、采集和批量变体的权限容易混淆 | 工具发现与实际执行均按授权，固定 HTTP 环境，单台补采解析设备键并在连接前复核。独立检查目录、权限指纹和两种传输 |

### 模型应该怎样调用

个人 stdio 的 `baseline-ai` 目录默认可见 4 项，授予 `sensitive_read` 后可见 18 项，再显式授权 `collect` 补采单台后可见 19 项。受限身份可见更少。HTTP 的 `environment` 由服务固定。客户端每次连接以实际的 `tools/list` 及其中的输入输出 Schema 为准。CLI 用 `netops describe baseline.assess --json` 查看单项契约。

| MCP 工具 | 主要输入 | 模型可以采用的结论 |
| --- | --- | --- |
| `baseline_patrol` | 已授权范围内的巡检条件 | 先看证据缺口与风险，沿用返回的巡检引用查询原问题 |
| `baseline_rules` | 可选 `rule`、`topic`、`platform` | 按专项和平台可巡检能力筛选，返回规则依据与默认严重度。最终风险取实际生效策略 |
| `baseline_report_list` | 报告目录或最新两份固定报告 | 由 `next_actions` 传递固定引用。检查损坏或缺失提示 |
| `baseline_risk_compare` | 两份固定报告引用 | 查新增、持续、待核实的风险和可比分母，后一次通过仍需单项复验 |
| `baseline_device_resolve` | 已授权环境内的设备线索 | 选取唯一设备键，候选不唯一时请用户选择 |
| `baseline_sources` | 设备键，可携带原问题上下文 | 区分巡检和复验来源，按可用性与时间排序，不能用文件时间销项 |
| `baseline_current` | 可选设备和维度 | 当前观测状态和缺口。不要把回退来源当成本次成功 |
| `baseline_collections` | 可选 `before` | 已有批次与时间 |
| `baseline_members` | `collection_id` 或 `snapshot_id` | 找到该次证据中的设备键。成员清单按权限包含设备标识 |
| `baseline_model` | 批次、设备键和模型表 | 回放当时保存的证据。表定义见[模型手册](mcp-readiness.md) |
| `baseline_assess` | 设备键和单一固定证据，可选规则 | 按当前策略得到 `status` 与 `complete`。传 `objects=true` 展开显式对象 |
| `baseline_findings` | 正式报告，或设备键和固定证据 | 按严重度降序、未结优先、设备、规则、对象和问题键稳定排序。豁免项保留 `open=false` |
| `baseline_gaps` | 与 findings 相同 | 独立的 `dimensions`、`reason_code`、`recoverable`、`recovery` 和 `next_step`，缺证和违规可同时存在 |
| `baseline_diagnose` | 原输入、设备键和 `finding_id` | 单对象、规则、策略摘要、行号和可验证的结构化事实 |
| `baseline_standard_explain` | 设备键、规则及正式报告或固定证据 | 区分报告记录的要求和按当前标准算出的要求 |
| `baseline_finding_repair_preview` | 正式报告、设备键与问题 ID | 预览整改目标、关联范围、阻塞原因与复验条件，不签发计划 |
| `baseline_compare` | 原报告、设备键、另一份固定证据 | 前后观测差异。仅有 `observed_pass` 不能销项 |
| `baseline_recheck` | 同上，可指定 `finding_id` | 原子目录的操作 ID 为 `baseline.finding.recheck`。只对原报告未结项判定 |
| `baseline_refresh_one` | 唯一 `device_key` | 另需 `collect`，只在用户明确要求时读取一台的配置。批量走受控任务 |

通过统一入口查询 [`baseline.status` 的待验设备与人工交接](pending.md)。该操作不在独立的 `baseline-ai` 目录中。

固定证据是一个快照或一个批次。两个 ID 不能同时传入。报告传环境 `artifacts/` 下相对名称，单个文件或完整分片目录均可。优先用正式报告作稳定的风险列表。针对同一快照重新评估会使用当前策略，不能替代历史结论。

### 让客户端从问题走到证据

- 首次连接逐页读取 `tools/list`，直到没有 `nextCursor`。目录分页与业务结果的 `next_offset` 相互独立。遵循服务端暴露的操作、权限和参数，按 `next_actions` 的 `operation` 与工具元数据匹配。行内 `next_step` 只描述建议。
- 交接时用 `report.list` 取得报告引用。用户明确要求最近两份且范围、完整性和顺序可判定时，`latest=true` 才建议比较。遇到同刻、坏分片、范围变化或不足两份时先处理提示。两份报告使用 `risk.compare`，单设备原报告与另一份配置使用 `compare`。先读设备规则对的可比分母，再读新增和持续风险。可比为零不能声称无风险。
- 用 `findings` 按规则、站点、平台或设备分组。从固定报告结果取得 `group_ref`，保留相同 `report_ref` 和原设备、规则条件，下钻到 `findings` 或 `gaps`。切换筛选应从第一页开始。问题的 `state` 和最低 `severity` 影响行与 `total`，`summary` 和 `status` 反映筛选前的范围。
- 动态评估把 `assessment_ref` 连同固定证据、设备、规则传给后续查询。策略、来源可靠性、对象或豁免变化会要求重新评估。自定义规则已移除时重新查询规则目录。每个工具的 `revision` 只用于自身分页。多个证据候选的 `requires_choice` 表示需要选择，禁止默认代选。缺证时保留原报告与问题引用回到 `sources`。
- `assess`、`findings`、`gaps` 可选 `view=compact`，默认每页 10 行。单设备页可共享 `device_key` 与 `evidence_ref`，优先读取行内值，缺失时读取页头。需要策略细节时使用默认完整视图或单项诊断。判断业务恢复还须遵循 `runtime_review`，仅有配置修复不能证明服务恢复。端口联查需要固定配置、运行批次与同一设备的对象键。
- 当前演进无需迁移存储。回退客户端时重新发现目录，丢弃缓存的游标、评估引用与分组引用，历史报告继续按原版本读取。

### 调用示例与读取顺序

假设已导入两次独立配置，已设置 `SNAP` 和 `NEW`，环境工件目录存在，且 `audit` 尚未使用。

```sh
export GATEWORK_ENVIRONMENT=lab
ART="${GATEWORK_HOME:-$HOME/.gatework}/environments/lab/artifacts"
baseline report --snapshot "$SNAP" --bundle "$ART/audit" --json
netops evidence baseline.rules --platform h3c --topic clock --json
netops evidence baseline.members --snapshot-id "$SNAP" --json
# 先从成员页取得目标设备的 KEY
netops evidence baseline.assess --device-key "$KEY" --snapshot-id "$SNAP" --rule nac.ports --objects --json
netops evidence baseline.findings --report audit --rule clock.timezone --json
netops evidence baseline.gaps --report audit --json
# 从上面选中的同一行取 KEY=device_key 和 ID=finding_id
netops evidence baseline.diagnose --report audit --device-key "$KEY" --finding-id "$ID" --json
netops evidence baseline.finding.recheck --report audit --device-key "$KEY" --finding-id "$ID" --snapshot-id "$NEW" --json
```

1. 解析 `structuredContent` 或 CLI 的单份 JSON。核对 `schema=gatework.operation.v2`、`operation`、`result_version=1` 和 `status`。CLI 的 `findings` 可返回 3，`partial` 可返回 1。先检查 `issues`，不能仅凭退出码丢弃部分结果。
2. 规则、评估、风险、诊断、缺证、比较和复验读取 `result.summary` 与 `result.rows`。区分 `open`、`waived`、`gaps`。证据不存在时可能返回 `result=null` 和 `evidence_unavailable`。不能把空页、缺证或未知值解释为全部合规。
3. 用 `device_key`、`object_key`、`finding_id` 关联记录，保留原报告、`revision`、`evidence_ref` 和策略依据。ID 是不透明值。行号只供定位。对单项诊断，`fact` 仅在允许且有把握时提供，例如 `{"property":"utc_offset","expected":"+08:00","observed":"+07:00"}`。不从缺失字段猜测原文。最多给 16 个去重行号，更多行在本机复核。
4. 每页默认 20 条，上限 100 条，结构化响应预算 64 KiB。支持偏移量的查询和 `baseline.current` 沿用相同输入，把 `next_offset` 作为下一页的 `offset` 并附 `revision`。遇到 `revision_changed` 从头读取。批次清单使用 `next_before` 按结束时间和批次 ID 倒序续查，迟到的历史批次可能在后续页出现。固定批次或快照的成员、固定批次模型回放使用自身的 `next_offset`，同一轮保持批次、表和解析器版本不变。不要按实际返回条数自行推算下一页。
5. 有缺口先查 `issues` 和 `next_actions`，可选择其他固定证据。只有后次证据经核验、时间严格更晚、独立且对象和策略可比，才可能得到 `config_resolved`。复验回执中的 `service_recovery=not_verified` 必须保留，业务恢复另验。

### 复验与版本迁移

- 规则目录按 `topic` 和 `platform` 取交集。传平台时只返回声明可巡检的规则，脚本和回读能力仅作参考。用户规则用 `custom.<摘要>` 回传。旧版 `custom` 不能唯一选择，需重新查目录。定义变化与策略变化分别使用 `definition_sha256` 和逐设备的 `policy_sha256` 核对。
- `scope=object` 的行包括对象键、种类、状态和可用行号。没有逐成员观测的规则保留 `scope=rule`。不从规则通过推断所有对象都通过。`recoverable=true` 表示可以尝试用新配置补证，仍须检查权限、对象和新证据的来源。其他情况看 `recovery`，不自动触发连接。
- 证据链接按页去重，可用 `ref` 对应行内的 `evidence_ref`。`source_verified` 只说明该来源具备参与配置复验的资格，不能单独判定销项。离线快照的 `identity=unavailable` 表示没有独立会话身份证明。旧工件中来源或批次不能安全表述时不透传未知字符串。
- 顺序比较被跳过时保留 `order_unverified`。额外地址按列表问题聚合，换一个违规地址仍未结。SNMP 团体按设备和规则汇总，不将团体、序号、行号或秘密摘要用于标识。同组还有未豁免成员时保持未结。精确行号仍可用于本机复核。升级后重新查询旧报告的对象键和问题键，清除旧游标，核实逐对象豁免。
- 跨设备报告首屏逐台验证和合并。深页只记录设备、严重度和未结分组的行数，再按相同报告摘要读取选中的区间。仍需从头验证输入。报告内未选中行引用未知规则也会被拒绝。
- 本机 `baseline recheck --json` 维持小回执数组，超出内联预算时自动写入当前环境的 `artifacts/recheck-*`，返回目录、分片数、清单摘要和统计。也可指定新的空路径强制分片。输出含本机运维信息，按环境工件保留策略管理。关联 CLI 和兼容 MCP 不会自动写入该目录。AI 单项复验使用 `baseline_recheck`。

```sh
baseline recheck --offline --report "$ART/audit" --snapshot "$NEW" --bundle "$ART/receipts" --json
baseline recheck --offline --receipts "$ART/receipts" --limit 100 --json
# 取回执的 next_offset 和清单摘要作为 OFFSET 与 REV
baseline recheck --offline --receipts "$ART/receipts" --offset "$OFFSET" --revision "$REV" --limit 100 --json
```

## 三、验收、迁移和剩余风险

- v0.28.0 离线合成验收覆盖 CLI、stdio 与回环 HTTP 的 52 个业务场景。双传输比较结构化结果和证据，校验旧分页、错误身份、非法输入、缺证、单项诊断及前后状态。运行 `python3 -B net-mcp/scripts/verify-baseline-ai.py --check-time-basis --load --rounds 1`，工作区 `bin/` 下需要对应的 `net-mcp`、`baseline`。
- `python3 -B baseline/scripts/verify-fleet.py` 测量单节点 1,000 台、48,000 物理口，含冷导入、两规则巡检、55 规则大报告、末台复查和并发问答。早期测试全报告 71,691,960 字节、9 片。大报告单设备读取仍会完整检查其他行，适合固定结果审阅。高频单设备评估优先指定快照或批次。[样本及耗时](domain-review.md)。
- 早期 200 台 `BenchmarkFleet/all`，同一机器、`GOMAXPROCS=4`、每组 15 轮共 3 组。v0.22.0 与本次中位数分别为 23,455,000 和 8,835,013 B/op，分配次数从 141,393 降到 62,119。耗时中位数从 66.09 到 80.78 ms。共享机器负载波动大，尚无整体加速结论。上线前应在目标主机独占负载下重测。
- 发布候选联调在同一台共享 macOS ARM64 主机上，每轮单独生成 1,000 台、每台 48 口的 Comware 合成设备。10 轮冷导入的 P95 为 27.43 秒，55 项离线巡检和分片发布 P95 为 1.75 秒，发布进程峰值 335.2 MiB。每轮 8 个客户端各查 5 台固定快照设备，合计 400 次，取每轮 P95 的最大值为 109.27 毫秒。P95 取最近秩。前一轮相同规模曾测到 36.29 秒、2.69 秒和 489.17 毫秒，宿主负载有变化，不按比例推算目标主机收益。
- 同一份配置回放核对 116,000 个问题，回执 13 片，全部保持未结。导入仍会执行持久化和目录同步，固定快照读取会重新验证环境、清单摘要和当前设备身份。解析复用不改变观测时间，也不替代新采集。
- 正式复验与整改要求 v6。保留 v2–v5 报告供本机历史解释，从原始证据重新生成正式报告。不要手改版本号。按新槽位、VRF 和逐口对象键复核精确豁免。先发布共享层并在 Baseline 固定真实版本，再发布 Baseline、更新 netops-cli，最后更新 net-mcp。每步在 `GOWORK=off` 下重新验证，客户端切换前刷新工具缓存。回退时使用相容的一组版本并保留原始证据。
- 上线放行还需代表性真机、目标主机 24 小时稳定性、真实备份恢复、授权与审计复核。生产审批和业务验证参见[投产验收](acceptance.md)。本轮合成结果不能授权设备写入。
