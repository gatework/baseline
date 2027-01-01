# 人工整改后的 NTP 运行验收

适用于带有 `ntp_sync` 核验步骤的人工整改计划。使用登记时的环境与原登记号。只有工单号时，先用 `netops baseline change --show-ticket CHG-23 --environment "$ENV"` 逐条核对原登记。先查看每台设备还缺哪项证据。

```sh
netops baseline change --show "$REG" --environment "$ENV"
```

1. 如果配置、业务探测或持久化尚未通过，按提示完成原登记的 `change --verify`。该复验会按授权访问设备。请勿把计划摘要、复验编号或外部工单号当作登记号。
2. 进度显示待核运行证据时，准备同一设备在复验完成后采集的 Baseline 配置批次，以及自该次配置观测起五分钟内独立采集的 SWTele NTP 批次。两批都须在环境规定的有效期内。缺批次时先按现场授权补采。
3. 在本机统一 CLI 执行以下命令。它只读已有采集结果，核验通过后保存回执并保留两份来源，不连接设备。

```sh
netops baseline change --verify-runtime "$REG" --environment "$ENV" --offline
```

当多个设备仍待核验时，按设备选择，已指定的两批编号会原样保留。多组候选会逐组显示只读的 `netops clock-check` 命令和核验通过后保存回执的命令。先核对原工单、设备和观测时间，再选一组核验。缺少一类证据时，按提示使用 `netops evidence` 检查已有批次，按现场授权补齐后重试。若要改用新的证据，需要一并替换两批编号。

只涉及一台 NTP 设备且存在唯一合格配对时，无需指定设备或批次。登记涉及多台设备时，按输出逐台选择。配对不唯一时，按提示核对批次后指定两批编号。系统按时间、范围和证据完整性选出候选，再检查同步和来源，不能从多组观测中自动挑一组通过。

```sh
netops baseline change --verify-runtime "$REG" --environment "$ENV" --offline \
  --device-key "$KEY" --configuration-id "$CONFIG_BATCH" --runtime-id "$RUNTIME_BATCH"
```

| 结果 | 处理方式 |
|---|---|
| `multiple_devices`、`multiple_pairs`、`selection_incomplete` | 在候选中选择设备和两批编号。候选过多时直接指定已核对的批次。 |
| `configuration_changed`、`before_verification` | 核对配置批次是否晚于本次复验，且配置指纹与复验读回一致。 |
| `before_recheck`、`observation_time_skew`、`stale_evidence` | 核对原始观测时间，补齐有效的独立配对。重新导入不会更新观测时间。 |
| `clock_not_synchronized`、`clock_source_unverified` | 检查同步状态与参考时钟。无法把来源明确对应到已配置的时钟源时，保持待验。 |
| `verification_incomplete` | 从原复验完成时起有新的设备变更，或复验尚不完整。即使新配置指纹相同也不能沿用原业务和持久化结果。查看原登记，获准后重新 `change --verify`，再选择新复验之后的配对批次。 |
| `verified` | 该设备所需证据均已核验。查看登记下其余设备，确认业务情况后由人工关闭外部工单。 |

成功后返回 `runtime_receipt_id`。同一次设备复验只能保存一份运行回执，重复执行返回原回执。使用 `--json` 时，已验收的结果为 `result.status=verified`，证据不足为 `result.status=pending`，原因见 `result.reason_code`。运行验收不会修改原登记、部署报告或问题的配置复核结论。

普通查询不会签发回执。系统在选择批次、保存回执和读取进度时都会核对复验之后的变更记录。复验与变更完成时间相同，或后来补记了复验至配置观测之间的变更时，当前状态也会回到待验。验收历史不完整时，`change --show` 保留登记信息，外层状态为 `partial`，退出码为 1。查看进度会核对原始证据、回执及其保留关系。历史回执证明当次验收时的状态，不保证当前时钟仍然同步。后续设备变更、更新的复验、正式标准或设备身份变化都可能要求重新核对。独立的 `baseline` 命令、AI 和 MCP 不能签发此回执。
