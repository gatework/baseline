# 调整标准与整改设备

进入已配置的环境后，先判断本次工作会改变什么。下列命令也可用 `netops baseline` 作为前缀。示例使用合成站点 LAB1。

| 目的 | 从这里开始 | 下一步 | 生效条件 |
|---|---|---|---|
| 接班了解现状 | `status` | `issues list`、`issues gaps` 或 `waivers` | 只读，不改变正式结论 |
| 改一个站点的 NTP 要求 | `standard show` | 试算、保存、人工审阅 | 人工发布后，后续正式检查采用新要求 |
| 让设备达到现行要求 | `check --save` | 选择问题、预览、确认计划 | 人工按变更流程实施，另取新证据复验 |

## 先看优先问题

```sh
export GATEWORK_ENVIRONMENT=lab
baseline status --select site=LAB1
baseline waivers --state expiring --days 14
baseline standard show --select site=LAB1 --check ntp.servers
baseline explain ntp.servers
baseline snapshot list --kind configuration
```

`status` 使用当前正式策略和已有证据，可加 `--snapshot` 固定批次。检查不完整时仍显示已确认的问题。部分缺证返回 1，完整检查有未结偏差返回 3，参数错误返回 2。分开阅读检查状态、未结问题、豁免和采集时间。未评估、停用、厂商不支持、规则不适用均不能当作通过。需要跨批次追查变化时再使用 `patrol`。按选择器缩小范围请用 `status`，`patrol` 拒绝选择器以免放大范围。

首页同时展示未结检查发现和对象偏差。一项检查可能涉及多个对象。平台未覆盖与缺证分别统计。若当前结果与已有配置快照唯一匹配，总览附上该快照。统一目录客户端可保留各优先项对应的 `next_actions`，用户追问“展开第二项”时按原顺序调用。原选择与正式标准或证据不再一致时，应重新查看总览。查询不会悄悄新建报告或刷新设备。

待验登记按站点、UTC 登记日、待验原因分组，首页最多 20 组，可按站点缩小范围。查看指定登记周期的设备明细可用 `baseline status --pending --since 2026-12-21 --until 2026-12-27`，起止日期均含当日。按设备和登记逐条计数。续页时保留原筛选条件和返回的组引用。本机用 `change --show 登记编号` 查看待验项目。仅在配置复验、运行核对、业务及持久化各适用项均有独立证据时，才可认定完成。NTP 有配对批次后用 [离线运行核验](runtime-acceptance.md) 保存独立回执。需要现场设计的时区整改可[关联工单并人工验收](field-acceptance.md)。

`waivers` 依据当前清单计算覆盖，未触发违规的声明也可见。到期日当日仍有效。只在未指定设备范围时列出清单中未命中的声明。限制范围后仅显示命中该范围的声明。仅本机显示原编号、责任人、理由及适用范围。可用 `--state expired` 找过期项，或用 `--state unmatched` 核对清单变化。

## 改标准

本机默认文本模式会给出带原环境的下一步命令。采用建议时从 `suggest` 复制试算命令，明确目标时直接 `preview`。核对所有分页、关联计划和放宽项后，再复制保存命令。本机文本预览会检查同一环境的未发布草案。若试算内容、范围、正式标准、评估日期及影响等一致，会直接给出已有草案的审阅命令，包括自己命名的草案。存在多份相同草案时按名称顺序显示首份。若仅名称被占用，会建议一个未使用的后缀名。试算不写入，正式保存仍需明确确认且不能覆盖已有记录。

保存成功后，复制 `standard show --name …` 查看目标和用于人工审批的候选摘要。试算摘要只用于保存草案。豁免续期等涉及私有信息的输入不会直接拼进下一步命令，须在本机人工核对原始参数。没有当前清单时，仍可用 `standard history` 查找已保存的名称，再用 `standard show --name … --saved` 查看保存记录。

从快照列表选出配置快照，将其完整 ID 赋给 `SNAPSHOT`。同一次试算只改一个检查项，范围限定为一个精确的 `site=` 或 `id=`。所选范围的当前清单成员必须与快照匹配。使用新策略层保留其他规则、变量及例外，不改设备。

```sh
baseline standard suggest --snapshot "$SNAPSHOT" --select site=LAB1 --check ntp.servers
baseline standard preview --snapshot "$SNAPSHOT" --select site=LAB1 --check ntp.servers \
  --params '{"servers":["192.0.2.80","192.0.2.81"]}' --json
```

已明确目标值时可直接试算。若采用调查建议，用 `--recommendation` 指定建议摘要并沿用同样的快照、范围和样本条件，省略 `--params`。默认至少 3 台独立设备支持，且达到 60% 的共识阈值。调查建议会显示支持数、适用数和未知数。更换服务端点表示法时显式将旧的 `servers` 或 `endpoints` 设为空数组。敏感字段使用受控的策略维护流程。

复核 `impact` 中的受影响设备、对象、标准放宽、证据缺口和独立的 `exception_changes`。后者包括范围内尚未触发的新增、变更或延长豁免。只因改变要求而通过的对象记为 `cleared_by_policy`。这类变化不能用于整改销项。对象列表和策略层分别用 `--offset`、`--layer-offset` 配合 `--revision` 续页。确认覆盖完整范围，不随分页改变。

试算和保存结果中的 `plans_reviewed: false` 表示未核对已签发计划，不能据此推断计划不受影响。本机需要核对时，在 `preview` 和 `save` 同时追加相同的 `--review-plan "$PLAN"`，填写本环境内已签发计划的完整摘要。可重复指定最多 20 个不同计划。只核对指定的计划，结果见 `impact.plans`。存在无法核验的设备时不能保存。远端不提供此选项。

审核人确认本次试算后，将 `result.preview_sha256` 赋给 `PREVIEW`，重复原始参数保存。系统重新试算并核对摘要，拒绝覆盖重名候选。日期、正式标准、范围、证据或参数变化后重新试算。缺证时先核对离线批次，仅在有授权时另行补采。

```sh
baseline standard save --snapshot "$SNAPSHOT" --select site=LAB1 --check ntp.servers \
  --params '{"servers":["192.0.2.80","192.0.2.81"]}' --name lab1-ntp --confirm "$PREVIEW"
baseline standard show --name lab1-ntp --json
```

本机审批人核对目标、范围、候选摘要 `candidate_sha256` 和原摘要 `standard_sha256`。正式发布与回退使用独立工单，示例中的工单号应替换为实际获批记录。工单号用于留下记录，工具不会向工单平台查询审批状态。

```sh
baseline standard publish --name lab1-ntp --ticket CHG-21 --confirm "$CANDIDATE"
baseline standard show --select site=LAB1 --check ntp.servers
```

如需撤回这次发布，核对当前文件仍与发布时一致，另行审批后执行下列命令。

```sh
baseline standard publish --rollback --name lab1-ntp --ticket CHG-22 --confirm "$ORIGINAL"
```

发布后使用 `standard history` 或 `standard show --name lab1-ntp` 查看工单、操作人、生效时间和回退情况。

发布只适用于已显式初始化的 Gatework v4 环境。本机必须已有 `config/baseline.yml`。支持内联策略、未设置策略的默认配置和本环境内独立的引用文件。候选、变更前副本及回退记录保存在环境下的 `data/changes/baseline/standards/`。副本可能含正式策略原文，按原配置同等保护。禁止把该目录交给 AI 或作为报告分享。后续检查重新评估，原报告和既有计划保持原样。

### 审批跨日或正式标准已变化

若未发布的草案已失效，先在本机查看当时的记录，再按原意图试算。即使原快照已移除，`--saved` 仍可读取保存时的摘要。该摘要仅供核对，不能作为当前审批依据。

```sh
baseline standard show --name lab1-ntp --saved
baseline standard preview --from lab1-ntp --json
```

对照保存时的 `local_original` 与本次 `impact`，核对评估日期、正式标准变化、受影响设备、放宽项和豁免变化。确认新结果后，将本次 `result.preview_sha256` 赋给 `FRESH_PREVIEW`，另存新名称。原草案保留。新草案仍需审批人按前述工单流程发布。

```sh
baseline standard save --from lab1-ntp --name lab1-ntp-v2 --confirm "$FRESH_PREVIEW"
baseline standard show --name lab1-ntp-v2
```

`--from` 仅限本机未发布草案，沿用原快照、范围、检查项、目标、调查条件和待核对计划，不接受覆盖。若原快照缺失、范围成员变化，需核实后明确选择快照重新发起。采用调查建议的草案须能按原条件重新得出相同目标，否则请重新 `standard suggest`。豁免续期遇正式标准变化时，请先用 `waivers` 核对豁免对象，再重新发起。

新试算忽略参数 JSON 的空白和对象字段顺序，保留列表次序与显式空数组的含义，拒绝重复字段。已有草案仍按保存时的摘要规则核对，无需迁移。升级前仅试算未保存的候选须重新试算。

### 续期单项豁免

本机先用 `waivers` 核对原始 ID、适用范围和到期日。续期只允许保留单一精确范围、单个检查项以及原对象条件。指定新负责人、理由及更晚的到期日，走相同的试算、保存和人工发布流程。

```sh
baseline standard preview --snapshot "$SNAPSHOT" --select site=LAB1 --check ntp.servers \
  --waiver W-01 --owner ops --reason '等候批准的维护窗口' --expires 2027-03-31
```

## 改设备

```sh
baseline check --offline --snapshot "$SNAPSHOT" --select site=LAB1 --save shift-001
baseline issues list --from shift-001
baseline issues repair-preview "$FINDING" --from shift-001
```

如需处理整个规则组，可直接查看各设备能否生成审阅脚本、是否待补决策、需人工设计或受阻。先阅读关联项和复验条件，再决定是否采用系统给出的整组命令。

```sh
baseline issues repair-preview --from shift-001 --group rule=ntp.servers
```

原报告有缺证时，整组不能签发。明确决定先处理就绪设备且它们具有共同快照时，按原快照、全部原规则重新检查。另存的新报告须重新预览，原报告保持不变。

```sh
baseline check --offline --ready-from shift-001 --check ntp.servers --save shift-ready
baseline issues repair-preview --from shift-ready --group rule=ntp.servers
```

唯一短 ID 可以定位预览。若返回 `coupled`，逐项审阅关联对象，确认所有必选项后再用完整问题 ID 和范围摘要生成计划。若整份报告有缺证，仅允许预览其中证据完整的设备。先补齐证据，或为符合条件的范围重新生成正式报告并重新选择。见[计划签发](configuration-governance.md#审阅设备整改范围)。

由对话生成的计划须在本机重新核对。正式标准、设备身份或凭据版本已变化时须重新审阅。重复提交同一计划和同一工单不会创建第二条登记。仅针对已签发且支持复验的纯人工计划，在本机人工核对计划、签发人、身份和工单后登记。登记不会建立设备会话。保留返回的登记 ID。现场变更由授权操作员按工单实施。

```sh
baseline change --register-manual "$PLAN" --confirm "$PLAN" --ticket CHG-23 --offline
baseline issues recheck "$FINDING" --from shift-001 --collection-id "$NEW_BATCH" --runtime-id "$RUNTIME"
```

复验需要更晚、独立、身份一致的配置观测。如无独立运行批次可省略 `--runtime-id`，业务状态仍须单独确认。仅做配置复验时，也可改用 `--snapshot "$NEW"` 代替这两个批次参数。登记、计划签发、配置核对通过均不能证明业务恢复。现有受管执行路径仍按原有资格与授权条件工作。

## 对话边界

在统一 MCP 目录中，询问“把 LAB1 的 NTP 标准改成这两台服务器”时，先展示范围和变更影响。只有在用户明确确认本轮试算后，才可保存候选。若用户说“让交换机符合当前要求”，先定位正式报告并预览整改，确认问题和联动范围后才可生成计划。意图不明确时先澄清。查询和试算不会触发采集。

| 统一目录操作 | 所需权限 | 输出 |
|---|---|---|
| `baseline.status`、`baseline.waivers` | sensitive_read | 概览、豁免声明覆盖与到期日 |
| `baseline.standard.show`、`baseline.standard.suggest` | sensitive_read | 公开要求、统计和建议引用 |
| `baseline.standard.preview` | sensitive_read | 固定快照试算及确认摘要 |
| `baseline.standard.save` | sensitive_read、plan、save | 复核后保留本环境候选 |
| `baseline.finding.repair_preview`、`baseline.change.plan` | 分别按目录授权 | 单项或整组预览、按确认的问题范围签发计划 |

按发现生成计划要提交本轮 `scope_sha256` 和完整的 `finding_ids`。只拿某一台的摘要无法确认整组。预览显示 `split_review_required` 时分批选择，逐批重新预览。保存候选、导出调查草案及生成计划会要求本机 stdio 客户端展示确认表单。明确同意后才会保存。拒绝或取消均不保存。HTTP 或不支持表单时返回 `requires_operator`，在本机按提示办理。

MCP 的 `select` 为字符串数组，`params` 为 JSON 对象。保存时将用户确认的完整试算摘要放入 `confirmed_preview_sha256`。候选发布、回退、豁免续期、人工登记均只在本机 CLI 提供。专用的原子工具目录保留原边界。AI 没有直接执行设备写入的入口。
