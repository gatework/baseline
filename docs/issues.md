# 从一次巡检到单项复验

值班时先判断三件事。哪些设备确实有偏差，哪些设备还不能判断，哪份观测能证明原问题已经修复。以下命令使用已有环境及离线数据。将 lab 换成目标环境，将报告名换成本班次的唯一名称。集成入口将 `baseline` 换成 `netops baseline`。

## 只有设备名时从哪里开始

```sh
baseline issues sources --environment lab --select SW01
netops evidence baseline.device.resolve --environment lab --target SW01 --json
```

本机 `--select` 沿用选择器语义，必须命中一台。结构化入口按资产 ID、设备名或管理地址精确匹配，歧义或未命中时只给匹配数和重新输入提示。拿到 `device_key` 后按返回的 `next_actions` 调用 `baseline.sources`。同一流程在 MCP 上使用 `baseline_device_resolve`、`baseline_sources`。两者只读，要求环境级 `sensitive_read`，不会隐式联系设备。

| 已知信息 | 可以做什么 |
| --- | --- |
| 设备键 | 查看已有快照、配置采集和正式报告。显式 `latest=true` 仅在最近可信观测唯一时选定，持平或缺证时核对候选和原因。 |
| 一份配置证据 | 用 `baseline_assess` 执行离线单项检查，再用 `baseline_findings` 和 `baseline_diagnose`。同一次问答保持 `device_key` 和 `snapshot_id` 或 `collection_id` 不变。 |
| 一个 `report_ref` | 按报告清单摘要读取原报告。它与兼容字段 `report` 互斥，区别于报告内容摘要 `report_sha256`。只在当前环境的正式分片报告中查找。 |
| 报告中的未结问题 | 把 `report_ref`、`device_key`、`finding_id` 一起交给 `baseline_sources`。核对独立的新证据后显式调用 `baseline_recheck`。`eligible` 只说明可尝试复验。 |

## 查范围和优先级

```sh
export GATEWORK_ENVIRONMENT=lab
baseline check --offline --save shift-001
baseline issues summary --from shift-001 --group-by rule
baseline issues list --from shift-001 --severity high --limit 10
baseline issues gaps --from shift-001
baseline issues list --from shift-001 --state waived
```

- `summary` 在完整筛选范围内按 `rule`、`site`、`platform` 或 `device` 分组，按最高未结严重度、受影响设备数、未结对象数及稳定键排序后分页。只展示有问题、豁免或缺证的组。设备级缺口不重复分摊给每条规则。`open` 是未结偏差条数，`open_objects` 在组内对设备和对象去重。可用代表问题的完整 ID 原地追溯。
- `baseline.findings` 可传 `group_by` 得到相同口径的分组行，远端站点和平台使用不透明键。省略时仍返回逐条偏差。`summary.coverage` 中 `assessed` 只计完整通过和已确认失败，部分失败可同时计入 `incomplete`。`original_unchecked_devices` 指浏览报告时尚未复核原件，`reference_only_devices` 单列已知无法证明修复的观测。二者都不能当成配置已修复。
- 不保存时直接用 `baseline issues list --select SW01 --check clock.timezone` 离线重算。可用 `--snapshot` 固定配置输入。策略或清单变化后结果可能改变。需要交接或复验时保存正式报告。
- `--save` 将分片报告发布到当前环境的 `artifacts/<名称>/`，名称为 1–64 位英文字母、数字、下划线或短横线，以字母或数字开头。同名拒绝覆盖。不能与实时采集、策略试算、Excel 或 matrix 同用。保存时加 `--json` 返回名称、清单摘要和分片数，普通 `check --json` 保持原语义。巡检失败阈值由 `--fail-on` 控制。
- `--from` 使用命名报告，校验所在环境、清单成员及报告。也可用 `--report PATH` 读取本机正式 JSON 或分片目录，二者互斥。旧报告缺少可核验的依据时只能按现有证据解释。请留存原始快照和采集批次，勿修改旧报告。
- `list` 按策略严重度、未结优先和稳定对象身份排序。默认只看未结，`--state all` 包含豁免，`--severity` 为最低等级。可用 `--select`、`--exclude`、`--topic`、`--check` 缩小范围。检查发现条数与按对象归并后的偏差数可能不同。
- `gaps` 单列无法判定的对象。先查已有配置和平台支持，再由授权人员决定是否补采。空列表不等于全部合规。照常巡检但不能直接用来销项的配置，按设备统计在 `reference_only_devices` 和 `reference_reasons` 中，不重复计为缺失对象。

## 查单项和复验

从列表复制唯一的问题 ID，替换示例中的 ID 和 NEW。短 ID 需至少 12 位十六进制，前缀冲突时用完整 ID。

```sh
baseline issues show ID --from shift-001
baseline issues sources --from shift-001 --finding-id ID
baseline issues recheck ID --from shift-001 --snapshot NEW --json
```

详情包含对象、规则、结构化事实、可用行号、证据引用与排查建议。原文留在本机。复验只接受固定正式报告的未结问题，用指定快照或改用 `--collection-id BATCH`。不允许重新筛选设备。同设备、同策略、同对象有完整且时间更晚的独立观测，才能判定 `config_resolved`。文件修改时间、批次生成时间、复用与回退不能证明修复。旧 v6 报告可以从原始证据核验补证。新增豁免或对象消失不能直接销项。

NTP 和日志使用精确端点策略时，单项诊断和整改预览的 `fact.endpoint.position` 对应生效策略中的第几项，从 1 开始。`same_host_count` 是相同地址下不同端点的数量。只有唯一候选时才给出 `differences`，分别用 `port`、`vrf`、`source` 表示端口、路由实例、有效源接口不同。相同地址可能有多种用途，须在本机核对，不能据此替换或删除已配置的其他端点。主机列表模式不作逐属性推断。

接入认证域区分缺失和不匹配，`fact.binding_count` 表示同一条域偏差涉及的独立绑定数。方法仅展示可识别的 EAP、CHAP、PAP，其他值使用通用提示。绑定名、域名、端点地址和接口名仍留在本机证据中。

历史报告仍可读取和追踪。缺少结构化字段时，诊断保留原有粒度。新增事实可能使旧报告与当前检查引擎重放的字段不一致。若整改预览返回 `finding_not_reproduced`，请重新固定正式巡检报告并核对新报告的问题范围，再发起审阅。请保留原报告和证据。

复验只生成本次回执，不修改原报告，不下发命令。原报告再次查询仍是当时的结果。配置已修复后还要用相应的运行检查验证业务恢复。

## 脚本与交接

`issues` 子命令加 `--json` 读取 `gatework.operation.v2`。保留完整 `finding_id`、报告摘要和证据引用。保存回执中的 `manifest_sha256` 校验分片清单，查询结果中的 `report_sha256` 校验按序拼接后的报告字节，二者用途不同。顶层 `next_actions` 用于提示后续操作，调用者保留原环境及筛选条件。MCP 复用原子工具，新增的设备和证据查询均只读。

| 读取位置 | 含义 |
| --- | --- |
| `result.summary` | 设备与规则范围内的统计，应用严重度、状态和分页之前计算 |
| `result.rows` / `result.gaps` | 当前页的问题或缺证对象，缺证为空时该字段可以省略 |
| `result.total` / `next_offset` / `revision` | 筛选后总数、续页位置、查询版本。默认每页 20 条，最多 100 条。续页同时传回 `--offset` 和 `--revision`，版本不符从第一页重查 |
| `result.diagnosis` / `guidance` | 所选对象的规则事实和核查建议 |
| `result.original_finding` / `verification` | 原始偏差与本次复验分开读取，以 `verification.state` 判定复验结果。`service_recovery` 始终为 `not_verified` |

成功生成的结果中，退出码 0 表示范围内无未结偏差或本次配置复验通过，3 表示存在未结偏差，1 表示证据不完整或无法确认。1 也可表示执行失败，请先检查顶层状态与错误信息。2 表示参数或请求无效。缺证优先于发现，筛选为空仍须检查范围统计。脚本应保留非零退出时的 JSON。

本轮使用现有报告与证据格式。回退时恢复旧二进制，保留原数据，使用已有报告和证据读取接口。新命令在旧二进制上不可用。

## 交接两个班次

先看报告目录，选择同一环境中需要交接的两份报告。目录按生成时间排列，显示分片完整性、设备与生效策略的范围摘要、问题和缺证数。分片完整仍可能存在巡检缺口。生成时间只用于查找报告，逐设备比较使用核验后的真实观测时间。

```sh
export GATEWORK_ENVIRONMENT=lab
baseline issues reports
baseline issues gaps --from evening --include-reference
baseline issues handoff --before morning --after evening
baseline issues handoff --before morning --after evening --state new --severity high --json
baseline issues handoff --before morning --after evening --state pending --check clock.timezone
baseline issues handoff --before morning --after evening --snapshot NEW --export handoff-001
```

把 morning 和 evening 换成实际报告名。最后一步需要本地已有的独立配置快照 NEW，也可改用 `--collection-id BATCH`。不提供这两个参数时只比较报告。交接命令在本机离线运行，不采集、不下发、不改写报告。交接和导出在本地 CLI 完成。

| 接班人想知道什么 | 用法和判断 |
| --- | --- |
| 哪些问题先看 | `--state new` 查看有可比基准的新增问题，`persistent` 查看持续偏差。优先看高严重度和复验冲突。用完整问题 ID 和对应班次的 `issues show ID --from NAME` 深入排查。若报告含已变更的清单成员，交由授权人员在本机核对原报告。 |
| 原来没过，这次过了，能销项吗 | `observed_pass` 只描述本班的观测。显式复验时，原对象、有效策略和独立新证据必须通过检查。观测须晚于原始证据，且不能早于本班观测。满足条件才标记 `verification=config_resolved`。配置复验与业务恢复分开，`service_recovery=not_verified`。 |
| 哪些情况还要跟进 | `--state pending` 查看原未结中尚未证实修复的项目，包含持续、冲突及待复核项。豁免、规则或对象缺失、策略变化和无法比较均不能销项。冲突时核对观测顺序、来源及现网状态。即使另一次复验返回通过，也须以交接行的 `verification` 为准。 |
| 设备下线或口径变了怎么办 | `--state scope` 列出新增、未见、身份待核设备和增减规则，`policy_changed` 查看策略变化，`incomparable` 查不可比原因。一个成员变化仍会保留其他可比设备的结果。 |
| 哪些设备还需要证据 | `--state gaps` 看两班的证据提示，核对配置完整性、时间依据及覆盖。单份报告用 `issues gaps --include-reference` 另列仅供参考的设备。文件时间、批次生成时间、复用、回退等证据不能用于销项。 |
| 业务是否恢复 | 查看 `runtime_review`，按可验证的运行事实选择离线联查或人工核对。配置修复、运行观测和业务恢复分别确认。 |

`--select`、`--exclude`、`--check`、`--topic` 决定交接范围。严重度、状态和分页只改变展示的行。范围变化和证据缺口没有严重度，`--state scope`、`--state gaps` 均不能与 `--severity` 组合。自定义规则可将交接结果中的完整 `custom.<摘要>` 原样传回 `--check`。单报告的 `scope_partial` 描述所选范围，`report_summary` 保留原报告口径。交接中任一原报告不完整时仍提示 `partial`。需要续页时原样保留两份报告、证据、环境和筛选参数，再传回 `--offset` 与 `--revision`。

`issues handoff --json` 通过 `baseline.issues.handoff.v1` 返回范围、汇总和逐项原因。按 `summary.prior_open = summary.config_resolved + summary.pending` 核对旧账。不要把 `after_open` 和 `pending` 相加，持续偏差同时计入两者。证据不全时退出码为 1，仍有未结或待复核项目为 3。筛选得到空页也要核对顶层状态。

### 没有问题行，能判定合规吗

先核对 `scope.device_rules`。它按共同设备和所选规则计数，一台设备的一条规则只计一次，即使检查了多个端口。两班均通过也要比较实际生效的策略、对象范围及观测时间。没有可比检查项时结果为 `partial`，不能据此判定合规。

| 字段 | 计数含义 |
| --- | --- |
| `total`、`comparable` | 共同设备上所选规则的总数，以及其中有可比判定的数量 |
| `unpaired`、`unverified` | 只有一班检查的数量，以及时间、身份、判定或策略依据不足的数量 |
| `policy_changed`、`scope_changed` | 有效策略变化，以及设备归属、对象或适用范围变化的数量 |
| `disabled`、`not_applicable`、`waived` | 仅停用、不适用或豁免，缺少可比较的通过或失败结论 |

`summary.policy_changed` 统计受影响的问题，`scope.device_rules.policy_changed` 统计检查项。两者可能不同。即使没有问题行，也可用 `--state policy_changed` 查看策略或设备归属变化。

### 配置已修复，怎样联查运行状态

需要核对同一台设备的独立配置和运行观测时，在原交接命令上同时指定两份已保存的采集批次。下面使用合成样例的批次名。实际使用时换成对应环境的 Baseline 和 SWTele 批次 ID。

```sh
baseline issues handoff --environment lab --before first --after second \
  --collection-id port-config --runtime-id port-clock
```

- `runtime_review.status=ready` 表示批次已配对。仅本机文本输出提供可复制的离线联查命令。执行后按两份证据引用核实结果。交接本身不会代为执行，JSON 和导出材料均省略原始端口名及命令。
- `needs_evidence` 列出 `required_inputs`。快照可用于配置复验，无法替代联查要求的配置采集批次。若已指定运行批次但缺证，`blocked` 会给出 `runtime_evidence.reason`，保留原配置复验结论。
- 运行观测须覆盖对应维度，所有命令来自同一独立会话，最早时间不早于配置复验。两批观测跨度最多五分钟，分别满足各自的有效期和变更边界。接入会话按更短的有效期判断。
- `kind=direct` 支持用 `netops clock-check` 核对 `ntp.enabled`、`ntp.servers` 的同步与时间源，或用 `netops access-check` 核对 `nac.ports` 的物理接入口授权会话。`kind=auxiliary` 仅用 `netops port-check` 核对 `iface.edge`、`iface.vlan1` 的管理与链路状态，边缘角色及 VLAN 需另验。`kind=manual` 交由人工核对，例如时区、未支持的对象和无法唯一定位的端口。
- 运行联查不会自动确认业务恢复。即使时钟同步且时间源匹配，`service_recovery` 仍为 `not_verified`。

### 将交接材料交给下一班

仅在首页使用 `--export` 指定一个不存在的新目录。无论当前页和状态筛选如何，材料覆盖所选设备和规则的全部记录。交付前先核对命令返回的 `manifest_sha256` 与 `manifest.json`，再按清单核对文件摘要与记录数。

- `summary.md` 供人阅读，列出两份报告摘要、交接统计与最多十项优先跟进建议。
- `findings.jsonl` 每行一个问题，`gaps.jsonl` 列出范围变化和证据缺口，`verifications.jsonl` 包含全部原未结问题与复验状态。
- 文件使用不透明标识、公开规则名、固定原因和证据引用。请按运维记录保护，保留本机原报告和证据。导出材料不能用于替代原始证据或证明业务恢复。
