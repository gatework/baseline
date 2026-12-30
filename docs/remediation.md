# 配置修复操作手册

执行者须先将正式设置安装到环境的 `config/baseline.yml` 并核对审批工单、独立设备上限、窗口和当前清单。MCP 不提供执行通道。

从检查报告选择规则和设备，生成逐对象修复计划。计划记录原备份摘要、配置行、策略、命令顺序、验证要求和批次。调查入口是 `baseline capabilities`，显示各库存平台的检查、脚本、自动下发和配置回读能力。每条计划还会校验本机型号、原生声明、豁免及证据完整性。

**当前发布候选的自动写入清单为空。** 六种配置方言均可参与巡检。原生命令经过语法与证据校验后可供人工审阅，显示 `manual / write_not_qualified`。无法确认命令或必要证据时显示 `blocked`。库存别名、能识别配置和支持回读均不能授予写入权限。放行条件和实验记录要求见[投产验收记录](acceptance.md)。

## 先看一条偏差会影响谁

先从已保存的正式报告选择问题。以下命令全程离线。预览接受在整份报告中唯一的 12–64 位十六进制问题 ID，自动还原完整 ID。出现重名时须输入更长的前缀。

```sh
baseline issues list --environment lab --from morning
baseline issues repair-preview "$FINDING" --environment lab --from morning
```

`independent` 可以单项审阅，`coupled` 要逐项核对并明确选择关联问题。签发仍须使用全部选中问题的完整 ID。若 `source_partial=true`，整份报告仍不完整。多设备报告中，证据完整的设备可只读预览，返回码为 1，且不给出签发范围摘要。所选设备自身缺证、关联规则缺失或身份无法核验时仍会阻断。要签发，请固定原快照与正式策略，保留所有相关规则，为目标设备另存一份完整报告，重新预览并核对范围。不要将原报告改写成完整状态。

## 生成与审阅

若生成计划后保护证据、建索引或导出中断，用原用户在同一环境运行 `baseline change --plan --resume "$DIGEST" --output "$OUT" --json`。没有导出目标时省略 `--output`。使用完整计划摘要，检查返回的 `publication` 各步骤。此操作仅在本机恢复原计划的发布步骤，不能修改输入、替换计划、重放设备执行或补签审批。

```sh
baseline check --environment lab --snapshot "$SNAPSHOT" --json > report.json
baseline change --plan --environment lab --snapshot "$SNAPSHOT" --report report.json \
  --select site=LAB1 --check ntp.servers -o work/ntp
baseline change --show work/ntp --environment lab --export work/scripts
```

计划按完整摘要保存在本机私有数据目录。可用 `--output DIR`（`-o`）另存审阅副本。`--export` 将脚本写入新目录。每台有待处理事项的设备都有一份 `review.txt`。有原生命令的阶段另存为独立的 `.cli` 文件，先进入说明中的配置视图，完成本阶段验证，再执行下一份。计划正文和 JSON 输出保留原始规则 ID、资源和回退条件。状态 `ready` 表示已达到生成和排期条件，`manual` 表示可审阅原生脚本，`blocked` 的原因说明待补采、待确认或待适配的内容。

## 登记纯人工整改

计划中所有动作均为 `manual` 且已有可复验阶段时，原签发用户在本机完成审阅与外部审批，再登记工单。请使用审阅时的完整摘要与实际获批的工单号。登记会核对本机签发记录、环境、清单身份及 SSH 端口，只写本地回执，不连接设备。空计划、自动或混合动作、阻塞项、未绑定凭据和未确定的目标均不能登记。

```sh
baseline change --register-manual "$REVIEWED_DIGEST" --confirm "$REVIEWED_DIGEST" \
  --ticket "$APPROVED_TICKET" --environment lab --offline --json > registered.json
execution=$(jq -er '.result | select(.status == "registered") | .execution_id' registered.json)
baseline change --show "$execution" --environment lab
```

退出码 0 和 `result.status=registered` 表示已登记，仍待人工执行和独立复验。保存原登记 ID。人工整改完成并获准在线核验后，运行 `baseline change --verify "$execution" --environment lab`。新回执的 `source_execution_id` 指向原登记 ID。复验时核对配置、业务探测和持久化结果。不要用复验回执替代原登记 ID 发起下一次复验。

原有 `change --apply` 保留历史行为。纯人工计划经确认后产生 `incomplete` 记录，退出码为 1，已有记录仍可按原 ID 复验。混合计划只排期 `ready` 动作，未完成的人工项和阻塞项会令整次执行保持未完成。即便某个动作已经通过也要查看同设备的其他动作。

计划 schema 5 为逐项整改绑定原报告摘要、所选问题及动作，同时保留实机验收记录摘要、观测时间、时间依据 `source_time_basis`、证据来源、身份回执和快照 ID。执行时再次按当前放行清单核验。历史 schema 1、2、3、4 计划可供审阅，已有执行记录可只读复验，登记或下发需生成新计划。试算报告仅供历史审阅。审批前应由第二位运维人员核实变更单、设备范围、冗余组、失联应急入口和回退条件。`--confirm` 校验所审阅的计划摘要，双人审批由外部流程实施。

## 补充获批目标

通过 `--targets targets.json` 指定备份之外的运维决策。第一层键为清单中的准确设备 ID，第二层为检查项。以下示例确认站点时间源，并为某一条团体声明指定已经批准的监控源、ACL 和凭据版本。

```json
{
  "192.0.2.11": {
    "ntp.servers": {"approved": true},
    "snmp.community_acl": {
      "subjects": {
        "line-38": {
          "approved": true,
          "acl": "2000",
          "management_source": "192.0.2.10",
          "credential_ref": "campus-read@v2",
          "previous_credential_ref": "campus-old@v1"
        }
      }
    }
  }
}
```

确认站点目标前，核对生效策略中的主备服务器。办公网准入使用同机部署证据、接口角色、互联及聚合关系。可在 `nac.ports` 的目标中指定 `domain` 和 `approved`，或按 `subjects` 限定单口。已经豁免、互联或用途未确定的端口保留相应结论。

## 接入业务验证

`GATEWORK_BASELINE_PROBE` 指向运维方维护的验证程序绝对路径。程序及其所在目录须由可信用户管理。程序从标准输入读取单个 JSON 请求，包含 `execution_id`、`plan`、`device`、`phase`、`before` 和 `observed`，复验时还提供来源执行 ID `source_execution_id`。针对单阶段的请求还包含 `stage_name`、`subject`、`port`、`verify` 和 `targets`。涉及监控端点时按 `config_targets` 核对完整端点，并兼顾 `targets` 中的业务目标。校验本次设备和证据后，程序以退出码 0 和单个 JSON 对象 `{"ok":true}` 表示通过。验证失败、证据过期或超时均会截停后续批次。验证程序可从自己的受限配置中取得监控或认证服务的访问凭据。

| phase | 应取得的证据 |
|---|---|
| prepare_persistence、stage_owned、save_owned | 当前设备、运行与启动配置的差异及待提交修改归属。整机保存须确认只包含本次批准的改动。 |
| prepare | 对应服务基线、独立测试入口可用。收紧管理访问前验证应急登录和授权管理源。 |
| verify | 对照 verify 和 targets。从监控源验证 SNMP 轮询，在新 SSH 会话验证管理权限，核对时间同步、收端日志或试点终端的 RADIUS 认证记录。停用端口单列配置回读。 |
| persisted、recover_owned、restored | 检查持久配置与运行配置一致。生成回退建议前确认当前设备状态仍归属原变更。人工恢复后验证精确还原的配置再解除待核状态。 |

只有 `persisted` 阶段可用退出码 0 和 `{"ok":false,"persisted":false}` 明确证明当前运行配置尚未保存。键顺序不限。普通 `{"ok":false}`、未知或重复字段、多段 JSON、输出超过 4096 字节、非零退出或超时（上限两分钟）均不能授权补保存。程序应使用绝对路径，必须可以在仅提供 PATH 和 LANG 的环境中工作。

`GATEWORK_BASELINE_SECRETS` 可指向私有版本文件目录，文件名形如 `campus-read@v2`，也可使用键为版本化引用的私有 JSON 文件。文件权限使用 0600。在生成、执行和复验凭据变更计划时指定相同来源。人工 SNMP 迁移也要在规划时绑定原凭据和新凭据的版本。复验须证明原团体已移除且新团体唯一、只读、使用获批 ACL。计划与导出的脚本保存引用，执行时在内存中取值。轮换时使用新版本引用并重新生成计划。

## 执行、复验与恢复

每次调用选择一个操作。`--show` 接受计划摘要、导出目录或执行 ID，`--apply` 接受保存在当前环境的完整计划摘要，`--verify` 接受原下发或人工登记产生的执行 ID。

```sh
baseline change --apply "$REVIEWED_DIGEST" --confirm "$REVIEWED_DIGEST" --ticket "$APPROVED_TICKET" \
  --environment lab --inventory devices.yml --json > run.json
# 即使返回 1，也先核对执行记录和失败原因
execution=$(jq -er '.result.execution_id' run.json)
baseline change --show "$execution" --environment lab
baseline change --verify "$execution" --environment lab --inventory devices.yml --json
```

每次下发和复验均生成独立的 `execution_id`。复验回执的 `source_execution_id` 指向原下发记录。使用审阅时记录的完整摘要。执行端检查本机私有计划签发记录、当前授权清单、审批时的 SSH 端口、当前 SSH 主机密钥、设备身份和生效策略。修改环境端口后须重新生成计划。设备范围与批次在计划中已经固定。独立冗余成员可在清单标注 `ha_group` 或 `redundancy_group`。分批下发先试点，再按角色和站点展开。

回执分别记录配置回读、业务验证、持久化和后续待执行设备。普通平台验证成功后保存。原生提交的 ACK 与阶段回读摘要一起落盘，重启后通过持久化探测复核。配置仍满足规则但与阶段回读摘要不同，会保留待核标记。监控端点分阶段迁移时，先添加接收端。执行端随即回读运行配置，核对计划中的地址及端口、VRF 和来源等属性，并执行业务探测。阶段回执分别记录设备应答、配置核对和业务探测结果。只有新增阶段通过，才会移除旧接收端。旧计划仅记录地址、无法核对原生端点属性时，执行前须重新生成计划。部分写入或断线后先运行 `change --verify <attempt>`，检查逐阶段回执。只在当前状态匹配且每个已执行阶段都有可靠反向操作时输出回退建议。再次执行已满足的目标时，复验当前状态。当前配置内容发生变化时需重新生成计划。受支持的采集回显和时间戳差异由配置解析器处理。签发记录与执行回执保存在当前环境的 `data/changes/baseline/`。诊断日志单独写入 stderr，显式开启文件日志后还写入 `logs/baseline/`。

执行端在首条变更前预审该设备的全部命令、候选锁操作和持久化步骤。任何阶段未通过，均不开始下发。实际执行仍会逐阶段核对当前配置和授权。只需补做保存时，也须重新预审保存步骤。

## PAN-OS 共享候选配置

以下是未来放行的必要条件，当前清单仍为空。原生提交限定 PAN-OS 11.1、11.2、12.1 的受支持补丁版本，要求实时版本与台账一致且 `multi-vsys: off`。每阶段预审 `set`、`delete` 编辑和四个锁动作，再依次获取配置锁、提交锁。设备列表必须在同一行首列显示当前管理员、末列显示本次唯一的完整随机令牌。同一管理员出现多行、令牌重复、格式不符或只匹配令牌片段时，均不能证明归属。投产前须以实际设备回显核对格式。

持锁期间检查候选差异和运行配置摘要，提交前再次验证两把锁。只有收到 `commit_ok` 才记录提交成功。结束后按相反顺序核验并释放仍属本次操作的锁。遇到归属不明、部分编辑或应答丢失，现场核对运行配置、候选差异及残留锁，禁止自动重放编辑或清空共享候选配置。

### 断线、保存失败和升级

1. 停止后续批次，记录计划摘要和下发执行 ID。使用 `--show` 查看阶段 ACK、回读摘要、`action_counts`、`devices[设备 ID].actions` 和待执行设备。受管执行记录包含上游提供的 `actor`。最终报告未能持久化、日志缺失或结论矛盾时，按未完成处理。
2. 对原下发执行 ID 执行 `--verify`。该操作只读设备，不发送变更、提交、保存或回退命令。未收到 ACK、归属不明、配置漂移或探测失败时保持待核，禁止盲重试和手工删除待核文件。
3. 对已放行的普通保存平台，只有相同计划、匹配的待核记录、完整阶段 ACK、相同回读摘要、配置及业务验证通过，且探针明确证明未保存，才可经再次确认的 `--apply` 进入 `save_only`。保存前重读运行配置、确认整机保存归属，保存后再验证持久化。回执区分 `save_attempted`、`save_acknowledged` 和 `persisted`。原生提交不能走补保存。
4. 如需回退，核对 `recovery.expected_current` 与实际状态，人工审阅和执行逆向命令。缺少可证明的逆向操作时，按审批的应急流程人工恢复。恢复到原摘要并通过 `restored` 探测后，复验可解除待核，原整改仍未完成。
5. 升级前暂停下发，逐条审阅未完成执行，在受控目录保留计划、回执和原始备份。先用签发版本处置待核写入。禁止不同版本同时操作同一状态目录。需要退回旧程序时也先停止变更并核对设备实态。

## 人工整改后的配置复验

单项配置复验通过后，查看 `verification.runtime_review`。快照只支持配置复验。需要联查时，明确提供同一设备的配置采集批次与独立的 SWTele 运行批次。

```sh
baseline issues recheck "$FINDING" --environment lab --from morning \
  --collection-id "$CONFIG_BATCH" --runtime-id "$RUNTIME_BATCH"
```

`ready` 表示两份证据可配对，本机终端会给出离线联查命令。执行联查仍需用户选择。`needs_evidence` 提示需补充的输入，`blocked` 给出证据限制，`manual` 说明需人工核实的业务事实。联查提示不改变本次配置复验结论及退出码。单项回执始终保留 `service_recovery=not_verified`，业务验收需单独记录。

基于原报告中的未结问题，用相同策略和较新的备份逐对象复查。即使该平台尚无修复脚本，也可以运行以下命令。

```sh
baseline recheck --report before.json \
  --environment lab --snapshot "$AFTER_SNAPSHOT" --check clock.timezone --json
```

在线复验可将 `--environment lab --snapshot "$AFTER_SNAPSHOT"` 换为 `--collect --inventory inventory.yml`，用原报告范围与授权清单的交集采集运行配置。每条回执记录设备、规则、对象及前后备份摘要。端口聚合问题拆成逐接口回执。`config_resolved` 表示配置复验通过，`still_open` 表示偏离仍在，`waived` 表示当前违规已获豁免。策略改变返回 `policy_changed`。对象清单完整但原对象已消失时返回 `object_missing`。对象还在但已不适用时返回 `not_applicable`。备份缺失、维度不完整或无法确认原对象时返回 `insufficient_evidence`。自动销项要求原设备、管理地址、环境、视图、策略和对象仍可对齐，且本次模型与回读摘要匹配。前后必须有观测时间，后者须更晚。须有通过验证的独立配置快照，或设备身份匹配的新采集。刷新失败、复用、回退、同时间或同一快照均不能用于销项。同一对象有多项偏离时，按问题和端点分别销项。旧报告无法区分成员时，用 prior_count、open_count 和 waived_count 显示原始、当前未结和已豁免数量。已退役规则返回 policy_changed，并注明 rule_retired，其余规则继续复验。选择器没有匹配设备时报错，选中设备但没有待办时返回空列表，退出码为 0。业务探测及持久化结果见执行计划回执。

同一份可信备份能说明偏离仍在，无法证明问题已解决。销项要求两侧均有可核验的逐设备时间。遇到 `observation_time_unverified` 时按[证据资格与兼容性](evidence.md)复查原件。任一侧设备身份明确冲突、任一观测时间在未来、当前解析模型与设备或备份摘要不符时，不能确认当前违规或豁免。检查回执的 `insufficient_evidence` 及 `identity_unverified`、`future_evidence`、`source_model_mismatch`，先核对设备、时钟和备份来源。

原报告支持单文件 JSON 或分片报告目录。若关联 CLI 或 MCP 复验回执超过输出上限，`limit_exceeded` 的 `narrow_check_or_use_local_bundle` 提示可按 `--check` 或 `check` 缩小范围。完整结果可用独立 CLI 的 `baseline recheck --offline --report "$REPORT" --snapshot "$SNAPSHOT" --json --bundle "$NEW_DIR"` 保存，再用 `--receipts` 分页，见[分片复验说明](atomic-review.md)。

## 为 NTP 和 syslog 指定端点

`ntp.servers` 和 `logging.hosts` 保留 `servers` 地址列表。需要区分同一地址的路由实例、端口或来源时，在相应策略层改用 `endpoints`。例如以下 syslog 策略要求接收端使用指定 VRF 和来源。

```yaml
layers:
  - name: campus-syslog
    checks:
      logging.hosts:
        params:
          endpoints:
            - "192.0.2.20 vrf=ops source=Vlan-interface20 port=5141"
          order: any
          exclusive: false
```

每条端点期望使用 IPv4 地址，省略 VRF 表示默认实例，省略来源表示未显式指定或继承来源，省略端口表示协议默认值。端点修复仅生成可证实的新增关联；需覆盖已有属性、删除关联或无法判断原生模板时，计划记录具体阻塞原因。生成的业务探测请求以完整端点描述作为目标，接收侧应按该描述验证送达或同步。
