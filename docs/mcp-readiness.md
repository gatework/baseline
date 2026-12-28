# 基线 MCP 能力与证据边界

新客户端从[原子目录](atomic-review.md)开始。默认目录支持固定证据巡检和单对象复验。本文的整份巡检、试算和导出操作需要本机 CLI 或显式选择兼容模式。

要复查一次采集时的 NAC 配置或当时保存的合规结论，使用 `baseline.model`。它只读私有环境库中指定设备的固定批次，不加载今天的清单与策略。希望重新评估规则、试算候选策略或复验原报告时，分别使用 `check`、`check.trial` 或 `recheck`。

## 从备份核对无线认证绑定

下列请求是 MCP 初始化后发往 `/mcp/baseline` 的 `tools/call` 参数。例子用合成环境 `lab`。使用自己的数据时，依次取前一结果中的 `result.collections[].collection_id` 和 `result.members[].device_key`。导入快照 ID 与采集批次 ID 分属不同目录。

```jsonl
{"name":"baseline_collections","arguments":{"limit":1}}
{"name":"baseline_members","arguments":{"collection_id":"baseline-lab"}}
{"name":"baseline_model","arguments":{"collection_id":"baseline-lab","device_key":"dbbfc31152db64927c345da9ff5b816b07a2f934563614dc52d949b311ce62a4","table":"bindings","limit":1}}
{"name":"baseline_model","arguments":{"collection_id":"baseline-lab","device_key":"dbbfc31152db64927c345da9ff5b816b07a2f934563614dc52d949b311ce62a4","table":"compliance"}}
```

在合成配置 `testdata/comware-wlan.txt` 中，有两项生效的绑定。第一项为 WLAN MAC 认证，域声明、模板启用、射频绑定分别位于第 6、7、25 行。三项均引用该备份的同一 `observation_id`。该样例只发布了配置备份，因此最后一次查询应报告 `not_assessed`。另一个测试 `TestModelReplaysOnlySavedCompliance` 在独立临时库中演示已有合规结果。

- 统一入口 `/mcp` 可用 `netops_operation_search` 查找 `baseline.model`，再经 `netops_operation_read` 传入 `{"operation":"baseline.model","arguments":{...}}`。HTTP 服务绑定单一环境，原生操作按目录声明的范围授权，模型需 `sensitive_read`。非绑定的 `operator.Operations()` 可传 `environment`。
- `collections` 按完成时间排序，缺失时用开始时间。将 `next_before` 传给 `before` 继续。按设备比较新旧要核对 `observed_at` 与 `source`。
- `members` 和 `model` 从 `offset=0` 起，沿用原范围，将 `next_offset` 传给下一页。原子目录默认 `limit=20`，兼容目录默认 50，范围 1–100。
- `collect.preview` 接受 `{"select":["id=LAB1-10-SW01"],"dimension":["configuration"]}`，返回 `targets`、`dimensions`、`max_age` 和并发设置。预览使用只读权限，不访问设备，不提交批次。普通采集可按相同选择器执行或用 `all: true` 明确选择清单全部设备。
- `current` 接受可选的 `device_key` 和 `dimension` 数组，返回最近尝试与最近有效采样的独立标识。存在 `fallback` 时先检查最近失败和原始采样时间。
- `refresh` 需要显式 `select`，例如 `{"select":["id=switch"]}`，可传 `exclude` 与 `dimension: ["configuration"]`。它重新采集配置，返回已发布的采集批次 ID。检查返回状态与失败成员后再用。允许按年龄复用时用 `collect`。需要同时检查并保存结论时用 `check.collect`。

受管导出在发布前保护引用的真实批次。返回的 `collection_id` 对应环境库，命令会话 ID 不可用于 `members`。试算结果不更新正式判断。详见[证据和保留边界](observation-migration.md)。

## 模型覆盖

`model` 必填字符串 `collection_id`、`device_key`，结果包括 `rows`、`total`、`observations` 和分页信息。每行的 `observation_id`、`observed_at` 标识被检查的配置，`status` 描述证据覆盖。合规判定见 `compliance.verdict`。

| `table` | 可核对的内容 |
| --- | --- |
| `nac`（默认） | 有线角色、全局 802.1X 与 MAC 认证、端口安全、有效绑定数和声明行 |
| `interfaces` | `object_key` 按配置声明原名关联巡检对象，`line` 和可选的 `shutdown_line` 仅定位该份配置。列出接口种类、端口模式、管理关闭状态、认证方式、控制模式及聚合认证执行位置。整表要求接口和 NAC 维度都完整 |
| `bindings` | 全局、接口、WLAN 的生效认证路径，方法、是否指定认证域以及相关声明行、启用行、绑定行。接口绑定可用 `interface_line` 关联同一备份的 `interfaces` 表 |
| `services` | SSH、SSHv1、Telnet、HTTP、HTTPS、NETCONF 的状态与声明行 |
| `coverage` | 按内置提取器列出全部配置维度的覆盖状态。查看 `unsupported` 或 `partial` 后再解释空表 |
| `compliance` | 只取与设备键、配置观测 ID、采样时间完全匹配的已存结果，按规则、严重性、判定汇总对象数。自定义规则统一归入 `custom` |

接口与认证绑定在整份配置中按规范化名称匹配，包含其他分页中的声明。长短名称指向多个声明时，表中标记 `unresolved_interface`，省略相应的对象键和绑定关联行号。

模型只接受原生配置备份的唯一完整回执。命令不符、重复、来源冲突、回退证据或时间异常时不返回配置事实。原生备份由采集链验证完整性，模型重新核验摘要和维度后，用内置 Comware、NX-OS、IOS、PAN-OS、Hillstone 或 Alteon 规则解码。不同平台支持的维度不同，缺证、未评估或不支持都不能算合规。服务配置也不能证明运行状态或认证会话已经建立。

模型不公开配置原文、账号、密钥、接口与域名、策略指纹、自定义规则 ID、豁免说明或对象名称。行号只适用于该份备份。逐对象解释、邻接关系、策略重算与修复脚本仍需专用操作。汇总对象数不能替代设备数或整改完成率。

## 模型表回归

在模块目录执行 `go test ./operator -run TestModelReplaysOnlySavedCompliance`。该测试在开放和绑定的注册表读取下列六张表，同时校验每行的配置观测 ID、时间和敏感信息过滤。

| 表 | 关键断言 |
| --- | --- |
| `nac` | 全局 802.1X 及 MAC 认证状态分别保留 |
| `interfaces` | 接口键与该声明的巡检对象一致，移动源行仍能关联 |
| `bindings` | 绑定行指向对应接口声明行 |
| `services` | 保留已启用的管理服务状态 |
| `coverage` | 首项配置维度为 AAA |
| `compliance` | 未评估时返回缺口。已保存结果区分内置规则与匿名自定义规则 |

Comware 无线绑定需要合法的 VLAN 和无冲突的 AP、组及射频声明。遇到不完整配置时，NAC 覆盖降为部分，不能据此确认认证域生效。相关用例见 `TestInvalidWirelessBindingsAreNotNACProof`。

## 兼容目录操作清单

`operator.OperationsForEnvironment` 声明 44 项。网关发布其中的 43 项。正式导入由本机 CLI 完成，其余操作按 HTTP 权限分组。表中省略 `baseline.` 前缀，可见范围由服务和调用身份共同决定。

| 权限 | 操作 |
| --- | --- |
| `read` | `collect.preview`、`current`、`collections`、`members`、`cache.status`、`capabilities`、`checks`、`coverage`、`snapshot.list` |
| `sensitive_read` | `model`、`check`、`check.trial`、`explain`、`recheck`、`report`、`survey`、`cache.import.preview`、`change.show`、`change.show_file`、`settings.import.preview`、`settings.show`、`settings.validate`、`snapshot.show` |
| `collect` | `refresh`、`collect`、`check.collect`、`check.live`、`coverage.live`、`explain.live`、`recheck.collect`、`recheck.live`、`report.collect`、`report.live`、`survey.live` |
| `plan` | `change.plan` |
| `plan+save` | `change.export`、`check.trial.export`、`check.export`、`report.export`、`survey.draft` |
| `verify` | `change.verify` |
| `operator_cli` | `change.apply`、`settings.import`，提供人工操作指引 |

在模块根目录运行 `go test -count=1 -v -run '^TestModel' ./operator` 可在临时环境库中复现。测试调用原生注册表，覆盖字段限制、分页、权限、取消、冲突和异常判定，不连接设备。服务单独绑定的受控执行工具未计入上述目录，自动整改能力仍以 `capabilities` 和平台验收结果为准。
