# 网络配置基线投产验收记录

**现阶段可进入受控的只读试点和人工整改演练，自动下发放行数为零。** 本次仅使用合成配置、隔离环境和模拟会话。真实设备、现场探针、私有历史语料及下游整套工具仍需分开验收。

## 风险及交付

| 优先级 | 环节与原风险 | 当前约束与可复核证据 |
|---|---|---|
| P0 | 空选择器可能扩大策略或豁免范围，变量缺失或参数错误可能在采集后才暴露 | `policy/validate.go` 拒绝空选择器、歧义查表键和未知参数。`internal/workflow/profile.go` 在开批前按目标解析生效策略。`TestCollectionChecksEffectivePolicyBeforeBatch` 验证失败时无采集副作用。 |
| P0 | 残缺回显覆盖可用备份，或历史配置冒充新证据 | 采集绑定环境和独立批次，重放核对回执。复用保留原观测时间。`TestCollectTruncatedKeepsVerifiedRuntime`、`TestPANOSCollectTruncatedKeepsVerifiedRuntime` 和 `TestCollectionFailureAndCancellationKeepLastBatch` 覆盖截断、全败和取消。 |
| P0 | 复用读取别名或有脚本就允许写，旧审批可能跨设备或跨版本复用 | `internal/repairvendor/qualification.go` 与 `bootstrap.ValidateWriteScope` 在生成、执行两处核验同一放行表。`TestQualificationRequiresEachExactStage` 和 `TestReviewedRemediation` 覆盖别名、版本、动作、摘要及 SSH 端口变化。 |
| P0 | ACK 丢失后重发、探测异常被误当作未保存、自动子集成功掩盖人工待办 | `internal/deploy` 分开处理排期、阶段、回读、持久化、待核标记和最终报告。`TestLostACKDoesNotAdoptUnboundReadback`、`TestRetryNeedsExplicitUnsavedProof`、`TestMixedPlanRequiresManualVerification` 验证停止条件。 |
| P0 | 执行记录损坏、回退边界不明，或对象消失导致错误销项 | 回退建议只覆盖有序、已确认且可逆的自动阶段。最终摘要、逐机回执和执行日志须一致。`TestConflictingOrMissingReceiptDoesNotConfirmExecution`、`TestRecheckRequiresNewVerifiedEvidenceForClosure` 验证冲突、旧证据、跨环境和错误模型。 |
| P1 | 同名 AAA 组、未生效的方法列表或错误顺序导致误报和漏报 | `aaa.go`、`check/aaa.go` 和 `survey` 共用按协议解析的有效路径。命令授权、命令计费与登录分开。组内主备优先，组间保留方法顺序。显式清单标签优先于命名推断。 |
| P1 | 已知违规与证据不全相互覆盖，导出严重级与实际策略不同 | `report` 统一计算设备和规则状态、证据缺口与生效严重级。终端、JSON、Excel、环境登记和 `explain` 复用该结论。`partial_failures` 是失败子集，计算通过率时只计一次。 |
| P1 | 团体共用 ACL 或人工迁移后行号变化，可能错认操作对象 | 先引用团体声明，再附 ACL 证据。按版本绑定迁移前后的凭据。`TestSharedACLKeepsCommunityDeclarationFirst` 与 `TestManualCommunityVerificationUsesBoundVersions` 覆盖共同引用、旧凭据缺失、新凭据改变及只读复验。 |
| P2 | 厂商提取、策略缓存和执行控制混杂，回归难定位 | IOS 拆为 AAA、访问、监控、端口。工作流分离选区和引擎缓存，执行按职责拆文件。保留原依赖方向，`make check` 校验架构。 |

## 六种方言的只读验收

下表列举本次合成回归的重点。支持范围以提取器声明的维度和每份配置实际覆盖度为准。无法解释的所属语句保留诊断，敏感值不得进入诊断、报告或终端。

| 方言 | 验收重点 |
|---|---|
| Comware | HWTACACS 主备、密钥存在性、域引用、无线和有线认证、ACL 及日志端点 |
| IOS | 首行识别、VTY 绑定、命令授权与计费、NTP 与日志参数缺失或非法 |
| NX-OS | AAA 协议与显式 none、NTP VRF、日志端口和互联角色 |
| Hillstone | 管理来源集合、服务状态、时区与日志语句不完整 |
| PAN-OS | 管理来源限制、NTP 槽位、时区、不完整采集、候选配置与双锁归属 |
| Alteon | 管理访问属性、服务与主备端点、未知时区、端口范围 |

合成覆盖见 `vendors/evidence_test.go`、`vendors/registry_test.go` 和各方言测试。选区外的拓扑佐证只读归档。`nac.dot1x`、`nac.ports`、`iface.edge` 和 `iface.vlan1` 复用双端核实的结果。缺少对端归档时不能仅凭单向描述豁免。

## 构建、回归与兼容性

- 使用 Go 1.27 或更高版本，在干净的检出目录运行 `GOWORK=off make check`，再以 `GOMAXPROCS=2 make -j3 fuzz GOWORK=off` 检查六个厂商与策略、计划、报告和探针的异常输入。
- `TestIncompleteSourcesCannotEstablishCompliance` 检查配置采集回执。配置维度不完整、命令失败、身份冲突或回退历史时，保留已证实的违规，禁止据此判定合规或销项。
- 用 `go test ./internal/bootstrap ./internal/deploy` 核对候选锁、分阶段预审和持久化。联合入口还须验证同批次、同环境、同型号的身份绑定，并在升级前以签发版本核对待处理计划。

### 早期合成验收样本

以下为基于 `baseline v0.16.0` 的历史记录。具体计数和耗时随策略、版本与运行环境变化。

- 按 [README](../README.md) 的独立 HOME 演练。完整导入三台，巡检三台不合规，82/129 个可评分项通过。缺失第四台时导入返回 1 且保留快照。固定快照可运行覆盖度、策略自举、巡检和逐接口报告复查。用原快照执行 `recheck` 将 50 条发现拆为 51 条对象记录，全部为 `still_open`，退出码 3。`--fail-on high` 返回 3，Excel 文件权限为 0600，矩阵导出通过。默认规则集的 `capabilities --json` 返回 440 行，其中脚本能力 32 行，自动下发 0 行。单台 NTP 计划生成 1 个人工项和 0 个批次，确认后可查询 `incomplete` 执行记录。
- `TestRemediationNativeComware` 使用模拟终端逐字核对配置、业务验证、保存和启动配置回读。测试中注入的可执行计划会被生产入口拒绝。`TestCandidateCommitRequiresOwnedLocksAndUnchangedConfig` 验证 PAN-OS 双锁、版本、候选漂移和外部换锁。`TestCanaryStopsAndUncertainIsNeverRepeated` 验证试点失败、后续停批、恢复原状及再次显式审批。
- `go test -run '^$' -bench 'BenchmarkFleet|BenchmarkCredentialRefs' -benchmem ./internal/workflow ./internal/deploy` 可复测开销。一次 Go 1.27.5、darwin/arm64、200 台合成设备、4 个工作协程的独立测试进程样本中，策略解析约 0.83 ms/批，拓扑专项 9.87 ms/批，全量 6.59 ms/批。各运行 10 次，进程峰值驻留内存约 38 MiB。样本中设备仅含一个端口，结果只用于回归对照，不能推算真实设备容量。

### 当前候选版本

外层使用 `gatework.operation.v2`。报告 `result_version=1`，`result.schema_version=6`。在该外层中，版本 2、3、4、5 的历史报告和策略试算仅供解释。正式整改和复验要求版本 6。见[三轮审查和验收](atomic-review.md)。当前计划使用 `schema=5`，逐项整改绑定正式报告、所选问题及动作。详见[证据资格与兼容性](evidence.md)。旧计划限审阅和对已有执行的只读复验。`recheck` 只判断配置，退出码 0 表示全部配置已销项或没有待办，3 表示仍有未结项，1 包括证据不足、豁免或策略变化。`change --verify` 还核验适用的业务与持久化。NTP 同步与来源另需独立运行回执。现场人工验收与系统核验分开统计，见[待验明细与统计](pending.md)。详见[操作手册](remediation.md)。

## 跨仓验收

通过 `netops/collection` 读取配置，使用 `netparse` 提取 Comware 无线认证域与绑定。基线模型和下游诊断都须核验配置回执，禁止用失败、复用或错配的配置证明问题已恢复。正式发布须先验证独立依赖，再由配套的 `netops-cli` 和 `net-mcp` 验证入口、权限、环境隔离及执行回执。历史验收结果仅对应当时的依赖组合。

## 现场验收与逐项放行

1. **只读试点。** 在私有环境运行 `make corpus GOWORK=off BASELINE_CORPUS=<备份目录>`，审查未识别与部分覆盖的聚合计数。按方言、型号、版本抽样对照人工巡检。敏感原配置和凭据留在受控目录。现场确认 SSH 主机密钥、设备名称、备份完整性、缓存回退、取消及断线重采。
2. **逐动作实验。** 为准确的平台、型号、软件版本、规则 ID 和阶段名分别建档。记录审批单、操作者与复核人、试点设备、前后配置摘要、命令 ACK、业务探针回执、启动配置、丢 ACK 和人工恢复演练。添加与移除动作分别验证。AAA/SSH 用独立新会话和应急入口，SNMP 从批准的源轮询，NTP 核实同步，syslog 核对收端，准入核实真实终端认证。
3. **放行评审。** 仅把已复核记录的 SHA-256 登记在 `internal/repairvendor/qualification.go` 的 `qualifications()`。禁止通配符和别名继承。`capabilities` 的 `qualifications` 展示具体适用范围，计划中每条关联规则和每个阶段均须命中。增加正反例并重跑独立门禁。凭据、原始配置和含秘密的记录不得入库。
4. **上线与撤回。** 先试点单台，核实冗余成员分批、变更窗口、停批与回退路径。任一配置、业务、持久化或归属证据不明即停止，保留执行 ID 并只读核实。撤销放行时移除相应记录并发布新构建，旧计划执行前会重新校验。未结记录按签发版本和操作手册处置，禁止自动回退。

本次未提供私有语料、授权实机或真实探针。以上现场步骤保持待验，不能以模拟终端结果替代。
