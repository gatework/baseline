# 从基线偏差到标准化配置

## 先确认标准和证据

每次只讨论一个环境。正式标准取自环境当前生效的策略，审批记录由外部变更流程保管。报告中的 `standard_sha256` 标识正式策略，内置规则的 `declaration_sha256` 标识公开声明，文本规则另有定义摘要。它们不能证明审批人，也不能代替可执行文件的版本。旧报告没有记录的来源保持未知。

```sh
baseline check --environment lab --offline --snapshot "$SNAPSHOT" --save shift-001 --json
baseline issues list --environment lab --from shift-001 --state open --json
baseline issues gaps --environment lab --from shift-001 --json
baseline issues show "$FINDING" --environment lab --from shift-001 --json
```

从同一报告选择完整的 `finding_id`。对象、问题、证据分别使用 `object_key`、`finding_id` 和 `evidence_ref`。一项服务端列表可能有多个偏差，不能用地址、行号或自然语言摘要关联。缺证单列。只有完整、未复用、可核验且时间更晚的独立观测才可能证明修复。复制文件、批次时间、重新生成报告和试算都不能证明修复。

在 `netops evidence` 使用 `baseline.report.list` 获取 `report_ref`。同一设备的 `baseline.standard.explain` 可按报告解释当时的要求，或在明确的快照或采集批次上解释当前标准。读取 `basis` 区分 recorded 和 current。参数来源包括默认值、层内字面量、变量、查表、查表回退和未知。只返回允许展示的参数。规则依据中的层号从 1 开始，按本设备命中顺序编号，`layer_basis=matched_order`。CLI 本地授权人员可核对原始配置，AI 侧只看结构化事实与引用。

- NTP 和日志区分数量不足、缺少期望端点和额外端点。精确端点按策略位置表示，只有同一地址唯一匹配才列出确切的属性差异。多条同址记录不得自行指定其中一条。
- 有线准入按配置端口核对域绑定、认证方式及端口状态。全局依赖、对端证据和推断出的准入目标须经人工复核。保持原有关闭状态。配置通过后另验认证会话和端口运行状态。
- `patrol` 将原判定放入 `check_counts`，禁用、豁免、不适用不作为补采任务。沿 `next_actions` 向 `baseline.findings` 原样传入设备、规则、采集批次与 `patrol_ref`。当对象出现多项偏差时由人选择。收到 `patrol_unmatched` 应核对原批次和生效策略，不可自动改用最新批次。巡检比较中的通过仍需独立复验。

## 分别处理设备偏差和标准变化

### 审阅设备整改范围

```sh
baseline issues repair-preview "$FINDING" --from shift-001 --environment lab --json
```

先看 `state`、`change_kind`、`impact`、`reason_code`、`review_checks` 和 `verification`。预览不保存计划，也不建立设备连接。`independent` 表示可单独审阅，`coupled` 表示有必选关联问题。对于 `needs_input` 先补获批目标，`manual_design` 交人工设计，`blocked` 按原因补证或重新固定报告。脚本可供审阅不代表有执行资格。

例如同一厂商动作会同时补齐两台 NTP 服务器。核对 `related` 与 `required_findings`，由操作员确认两项完整 ID 后再签发。不要把返回列表自动转换为授权。

```sh
baseline change --plan --environment lab --from shift-001 \
  --finding-id "$FIRST" --finding-id "$SECOND" --scope-sha256 "$SCOPE" --json
```

`--scope-sha256` 用于核对本次预览，摘要不能代替选择问题。漏选、重复、错误的摘要、证据或策略漂移都会阻止该范围签发。新计划 schema 5 绑定正式报告、选定问题和动作，旧计划只读审阅。保留旧证据和计划，回退版本时使用原版本可读的工件，重新固定正式报告并制订计划，不改写历史。审批、执行和业务验收由授权人员处理。当前自动下发资格为零。

### 试算候选策略

只修改一个站点或设备时，优先使用[局部标准试算和审批](standard-workflow.md#改标准)。下列流程用于核对一整份独立策略文件。

```sh
baseline survey --offline --environment lab --snapshot "$SNAPSHOT" --exact-endpoints --min-samples 3 --draft proposed.yml --json
baseline check --offline --environment lab --snapshot "$SNAPSHOT" --policy proposed.yml --impact --json
```

仅当草案实际创建并经审阅后才试算。草案不会覆盖已有文件。可以用独立编写的候选策略。候选策略按完整策略解释，应核对是否遗漏原有要求。两端使用同一份固定证据和同一评估时间。比较正式与候选摘要，先看层命中、未命中和遮蔽，再看受影响设备、对象、放宽项及每条差异。层号按各策略的完整声明顺序编号，`layer_basis=declaration_order`，不能与命中序号直接对齐。每层最多展示 3 个样例设备键。

对象续页传 `--offset` 和 `--revision`，层续页传 `--layer-offset` 和 `--revision`，分别取自 `next_offset` 和 `next_layer_offset`。首轮可同时包含两类数据，续页只含请求的类别。改变条件后从首页重新开始。可在本机重复传 `--review-plan` 指定最多 20 个完整计划摘要，逐个核对已签发计划。没有覆盖的设备或规则保留为未知。

`cleared_by_policy` 表示候选标准改变了判定。两端都失败时，`deviations` 记录新增、移除和保留的偏差数。`deviations_changed` 可以与 `persistent` 同时出现。任何试算结果都不参与正式问题销项。

## 最后独立复验

沿正式报告的 `baseline.diagnose` 获取 `baseline.sources` 与 `baseline.finding.repair_preview` 参数。取经验证的新观测交给 `baseline.finding.recheck`。只把 `config_resolved` 记为配置已修复，`service_recovery=not_verified` 时仍需核对时钟同步、日志实际到达或端口认证会话。证据不足时保留未结并列明下一步。单设备补采需要单独授权和用户明确指定。批量走现有受控任务。

### 特殊联动

SNMP 团体迁移要求同时检查同一声明的三条相关规则，批量入口也须覆盖这三项。已有多个关联偏差时选择全部必要问题。IOS、NX-OS 首配 NTP 时，关联数量还决定服务启用状态，首配保留 `manual_design / ntp_activation_review`，即使选齐问题也需人工联合设计。已发出的旧脚本不会自动撤销，上线前应由操作员复核。
