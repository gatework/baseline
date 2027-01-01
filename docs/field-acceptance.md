# 时区等现场整改的工单与人工验收

从 `baseline issues repair-preview` 开始。批量预览列出需要现场设计的设备时，先复制相应行的单项预览命令，核对关联问题后再登记。系统识别出 `manual_design` 时，可在本机关联外部工单。这个入口不会生成设备脚本或连接设备，也不会调用外部工单系统。已有脚本的人工计划沿用 `change --register-manual`，NTP 运行证据见[运行验收](runtime-acceptance.md)。

## 现场负责人如何操作

在已配置的环境内选择命名正式报告和原问题。以下用时区问题为例。示例中的变量分别取自现场报告、登记回执与新的配置快照。

```sh
baseline issues list --from shift --check clock.timezone
baseline issues repair-preview "$FINDING" --from shift
baseline issues track "$FINDING" --from shift --ticket CHG-23
baseline change --show "$REG"
```

- 单项可使用唯一短 ID。预览若列出多个必需问题，登记时将同一设备整组 `required_findings` 的完整 ID 依次传入。报告缺证、设备身份不符、正式标准已变或问题无法复现时停止登记。
- 记录返回的 `registration_id`。接班时若只知道工单，可在同一环境用 `baseline status --pending --ticket CHG-23` 查找登记。同一环境、报告、关联组和工单重复登记，返回原登记。不同工单分别计数。登记时间使用 UTC。
- 由授权人员按工单实施现场方案，核对业务和持久化，保存独立验收依据。获取登记后观测的新配置。查询待验不触发采集。

```sh
baseline status --pending --reason manual_pending
baseline issues recheck "$FINDING" --from shift --snapshot "$NEW"
baseline issues accept "$REG" --ticket CHG-23 --snapshot "$NEW" --evidence UAT-451
baseline change --show "$REG"
```

若一次配置复验通过，且只关联一份待验现场登记、整份登记只有这一个问题，命令行会自动带上本次快照或采集批次、原登记、工单和环境。人工核对现场业务和持久化后，将 `EVIDENCE_REF` 换成独立的记录编号，再执行提示中的命令。存在多份登记时先核对工单，系统不会代选。单项复验不会直接移出待验。

`issues accept` 会自动重新复验完整关联组，可省略单项预查。固定采集批次用 `--collection-id` 替换 `--snapshot`。所有原问题须在同一更新证据中达到 `config_resolved`。豁免、规则变化、对象消失或缺证都不能替代复验。验收依据填写现场记录编号，不能复用工单号、登记号、问题号或配置证据。编号以英文字母或数字开头，最长 128 位，可含点、下划线、冒号和连字符。附件留在原系统，工具不核查外部记录内容。

登记和读取回执时均会核对依据是否独立。不能把原问题短 ID、登记号、整改前后配置引用等直接填作依据。改为大写也不会视为新的编号。旧版回执若缺少原始观测引用，会只读核对其绑定的历史报告。报告缺失、内容改变或依据重复时显示“回执待核对”，不计入人工验收。请核对原工单及报告归档，保留已有回执供审阅。

## 如何判断是否完成

成功后显示 `manual_accepted`，待验列表自动移除该条登记，人工验收加一。另行关闭外部工单。配置复验的 `service_recovery` 仍为 `not_verified`，原报告和系统核验数均保持原样。同一依据重复提交不会另建回执，已有回执不能覆盖。

使用本机 `change --show` 复核登记、工单、验收人、时间及依据。若当前设备或标准变化，历史回执可查，当前状态要求重新审阅。验收回执受损时保留可核实的原登记，查对工单和备份。登记、验收文件分别保存在该环境的 `data/changes/baseline/external/registrations` 和 `external/acceptances`。一并备份原报告、配置证据及回执。若整组文件被外部删除，仅凭当前目录无法恢复记录。
