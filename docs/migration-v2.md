# Baseline 迁入 NetOps v2

> 历史版本说明。下文的目录和覆盖参数适用于旧版。新版本请按 [Gatework 目录布局 v3](../README.md#gatework-目录布局-v3) 初始化独立根目录。

## 一、先确定证据边界

使用 Go 1.27 和 `github.com/gatework/netops/v2`。为旧数据目录、原二进制及版本说明保留只读副本，隔离旧的任务与写凭据。可在隔离环境中用原版本查询副本。新工具在数据根下使用 `v2` 子目录。禁止把旧目录软链、拷贝到新目录或手改 schema 号。即便新旧清单的 IP 一致，仍需重新采集、生成新计划并审批。未投产阶段不提供兼容导入或双写。

## 二、按操作路径切换

### 配置与只读查询

- 从独立的 `baseline.yml` 或已绑定的共享环境装配。清单、策略、SSH 主机密钥文件按声明位置解析。凭据与设备清单分离。先检查 `baseline settings show --json` 和 `baseline settings validate --json`。
- `baseline capabilities --json` 与 MCP 的 `baseline.capabilities` 共用策略解析和能力表。MCP 的环境由服务指定。查询固定批次使用原采集上下文，缺失明确返回，禁止静默联网。实时刷新要有对应授权和预算。
- 命令结果使用 `gatework.operation.v2`。使用 `operation` 和 `result_version` 选解码器，核对 `status`、`issues` 和证据范围。日志、诊断和进度只走 stderr。失败也消费 JSON，勿按终端文案判断。
- 正式流程只接受 `baseline.check` 或 `baseline.report` 的结果版本 1，当前报告版本 6。单文件最多 32 MiB，较大报告使用 `baseline report --bundle DIR --json`，每片至多 8 MiB，总计至多 512 MiB。读取传目录，保留清单和全部分片。拒绝错操作、重复 JSON 键、重复检查项、截断、失败报告及策略试算。旧内层版本 2、3、4 和 5 仅供历史解释。复查逐台读取并保留不完整标记，整改不接纳部分报告。规则退役、无证据、采集失败与问题消失分别处置。

### 配置和采集约束

`--settings`、`BASELINE_CONFIG`、当前目录和用户配置目录依次解析，文件内引用相对于文件本身。默认并发 8，显式值必须在 1 至 500 之间。应用并发与共享会话限额分别生效。命名规则不得生成 `view`，角色和平台别名忽略大小写后须唯一。策略文件按 1 MiB 上限读取，在一次调用内固定策略与规则目录。自定义提取器按实际能力补充 `aaa_command_authorization`、`aaa_accounting`、`logging_source`、`ntp_source`、`ntp_auth` 和 `snmp_trap_hosts`。

| 目的 | 选择方式 | 证据与限制 |
| --- | --- | --- |
| 离线查阅 | 默认、`--offline` 或 `--snapshot ID` | 不初始化设备会话。固定快照缺档不得换用其他批次 |
| 采集后巡检 | `check --collect` | 显式 `--max-age` 才能复用合格回执。复用保留原时间 |
| 本次观测 | `check --live` | 不能和 `--collect`、`--max-age` 或 `--snapshot` 混用 |
| 策略试算 | `check --policy candidate.yml --offline` | 记录策略摘要。不可规划整改、执行或销项 |
| 正式复验 | `recheck --report before.json --snapshot ID` 或 `--collect` | 按原对象重新判断。配置已修复和业务恢复分别确认 |

`--json` 和 `--format json` 输出一个结果对象。解析 `issues[].code`、`field` 和 `reason`，保留 `request_id`。日志由 `GATEWORK_LOG_LEVEL` 选择，支持 off、debug、info、warn、error，默认关闭。缺证、执行失败、参数无效、已达违规阈值、需要人工复核与取消应分别处理。退出码 1 可同时含已确认的违规，退出码 0 也应读取 `result.summary` 并检查策略门槛。

报告将 `unsupported`、`not_applicable`、`missing_evidence` 分列。对象级判定在 `devices[].objects`，有线准入端口另见 `port_access`。重新核验要求相同环境、设备、视图、有效策略及对象，且观测时间严格递增。对象消失、转为不适用、豁免、证据复用或回退都不能单独证明修复。独立配置快照只证明配置内容，不能替代联机会话的身份回执。

### 审批与执行

计划格式为 3。旧版 1、2 仅供审阅及核对已有执行。目标文件上限 8 MiB，计划文件上限 128 MiB。计划摘要的 `readiness` 和 `reasons` 说明是否只可审阅，任何摘要均不授予写权限。当前没有自动下发资格。

在 Baseline 设置中可以独立约束一次执行的设备总量和 UTC 时间窗。例如下列配置最多 4 台，限定每天凌晨 1 点至 2 点半。

```yaml
change:
  max_devices: 4
  window_utc: "01:00-02:30"
```

不设数量时普通变更默认上限为 16 台，数量必须为正数。不设窗口时本地策略不附加时间约束。审批系统仍由运维方管理。工单号用于记录和追溯，不能代替外部审核。MCP 只交接计划摘要和待填写的工单参数，不能替操作者确认。实际下发只允许本机 CLI，使用当前系统用户。已审核的完整摘要和真实工单号均不可省略。

```sh
baseline change --show "$REVIEWED_DIGEST" --environment lab --json
baseline change --apply "$REVIEWED_DIGEST" --confirm "$REVIEWED_DIGEST" \
  --ticket "$APPROVED_TICKET" --environment lab --json
baseline change --verify "$EXECUTION_ID" --environment lab --json
```

执行前按当前清单重新校验设备、站点、角色和标签，租约、主机密钥、实时身份与设备可写状态另行约束。当前厂商的保存或候选提交规程受摘要约束。确认响应、配置读回、业务验证和启动文件证据分别保存。只收到成功应答时不能声称启动文件已核验。人工阶段仍按现场资格处理。未放行的平台不可自动修复。

## 三、验收与异常处理

1. 在临时环境执行 `go test -race ./...`。重点检查 `TestReportV2ReplayContract`、`TestChangePolicyIsParsedBeforeCollection`、`TestReviewedRemediation` 和 `TestReviewedSaveBlocksProcedureDriftBeforeWrites`。切换前后核对旧库只读和新库空启动。
2. 依次验证无歧义报告、过期证据、错误环境、工单缺失、清单变更、跨波超限、规程变更、保存丢应答及取消。首次写入前拒绝的情况不应产生设备写入。
3. 退出码 4 或 `needs_review` 时停止自动重试。保存执行 ID 和原回执，先做只读复验。依据[整改步骤](remediation.md)确认后续动作。现场放行另见[验收说明](acceptance.md)。
