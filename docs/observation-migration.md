# 采集与报告迁移

## 显式确认范围

旧脚本中全量 `collect`、`check --collect`、`report --collect` 补上 `--all`。小范围任务使用一个或多个 `--select`。两者不能同用。仅有排除项时也要明确全选。复验只从原报告中仍有未结项的设备选择，不允许用 `--all` 扩大范围。

```sh
baseline collect --environment lab --select id=LAB1-10-SW01 --dimension configuration --dry-run --json
baseline collect --environment lab --all --exclude site=test --dry-run --json
baseline report --environment lab --collect --select id=LAB1-10-SW01 --check nac.ports --check iface.edge --json
baseline check --environment lab --offline --policy candidate.yml --topic nac --json
```

预览只解析清单、规则和选择范围，不建批次、不读取设备凭据。配置是 Baseline 的唯一采集维度，多条规则共享同一份经过校验的配置。`--check`、`--topic` 作用于检查范围。省略 `--max-age` 时重新采集。复用要求设备和逻辑视图匹配、身份已经验证、采样未过期且没有更新的失败尝试。复用不会重置采样时钟。

## 拓扑互证

受管环境保留本次清单中的名称上下文。选择一台设备运行 NAC 或边缘端口检查时，规则仅对描述明确、设备和端口可唯一识别的对端按需读取本地归档。不会为这些对端新开连接，也不会把它们计入目标、进度、报告成员或整改范围。NTP 等无关规则不会读取对端。

隐式读取的环境归档必须在 `freshness.running_config` 内，通过身份和摘要核验，且最近尝试没有失败。标为缓存、复用或回退的观测只能提供线索。自动互联豁免还要求独立的逐设备观测和完整的接口覆盖。互联确认还要求两端的名称、端口、描述行号相互对应，来源环境一致，采样时间明确且相差不超过五分钟。固定快照只使用同一快照中的证据，按当时的采样时间比较。缺失、回退、歧义或异环境证据仅保留为线索，不能确认互联。确认记录包含对端证据行号、摘要和采样时间。有环境批次 ID 时一并记录。

## 提交、试算和保留

1. 用 `collection_id` 定位环境批次。单独采集在 `result` 返回回执，采集后检查在 `result.collection` 返回回执。记录 `publication`、`assessment`、`export` 和失败设备。已返回 ID 时，即使最新入口更新、评估或导出失败也应先回查原批次。不要自动重新连接设备。
2. `baseline.model` 的 `compliance` 只读历史判断。离线 `check` 可按当前策略重算。候选 `--policy` 试算带有 `policy_basis=trial` 和策略摘要，不会发布正式判断，也不能作为复验或整改依据。
3. `devices[].source.collection_id` 是实际读取的环境批次。经确认的对端可能带有 `peer_collections`。普通读取和临时试算不新建长期引用。需要保留原始批次时，用 `report --collect`、显式 Excel 导出或 MCP 正式报告导出。输出重定向本身不会改变 CLI 操作的保留策略。
4. 独立导出和关联导出先登记本次尝试独有的 `-pending` 引用，发布成功后用 `DB.ExchangeHolds` 在同一事务内转为正式引用。确定没有发布时只释放本次暂存引用。无法确认发布结果时保留保护。已提交的采集报告和计划分别维护自己的长期引用。报告类别为 `baseline-report`，所有者为 `report_id`。计划类别为 `baseline-plan`，所有者为计划摘要，`collections` 也纳入摘要。批次导出类别为 `baseline-export`，所有者为该批次 ID。没有环境批次的独立快照按原有方式管理。
5. 备份环境数据库、配置、批次、快照、工件和变更目录后再迁移。先核对旧导出与未完成任务的依赖，补齐历史引用后才可启动回收。外部写入结果不明确时保留保护。管理程序只有在对应记录和所有副本都已撤回后，方可使用原所有者、类别和批次调用 `DB.SetHolds(ctx, holds, false)`。

## 历史读数的判断边界

离线环境检查仍可展示过期、回退或最近刷新失败的配置。此时 `verification.complete=false`，没有未结问题时显示 `unknown`，已有偏差仍显示 `noncompliant`。这些读数不计入合规数，也不能用于生成可执行的整改计划。先按原范围显式补采，再检查相关规则。复验需要更新且可核实的证据，同一个环境批次即使附带不同时间也不能证明整改完成。独立固定快照仍保留其历史用途。

同一设备回执中任一命令出现身份冲突时，整份配置不能用于提取设备事实或证明合规。已记录的违规仍保留。应先核对设备标识并补采。

## 托管调用与历史分页

宿主设置并发上限时，预览、采集与检查共用一次解析后的并发数。显式 `--parallel` 可降低托管并发，无法绕过宿主或配置上限。独立 CLI 保留参数优先级。报告和配置回放应将 `timeout`、`cancelled`、`limit_exceeded` 分别归为超时、取消和输入超限。普通语法或提取失败保留原来的领域错误码。

`baseline.current` 第一页返回 `result.revision`。继续读取时保留全部筛选条件，并使用 `--offset` 传回 `result.next_offset`、`--revision` 传回原版本。出现 `revision_changed` 时丢弃本轮已读取的页，从头开始。固定批次的合规结论仍按原报告核验。

## 配置采集的预检

`baseline collect --dry-run --json` 始终标记为 `baseline.collect.preview`。合法筛选无匹配时返回 `ok` 和空数组，实际采集继续拒绝空集。选择器、清单和策略校验后，预览与执行均用实际连接器驱动生成配置读取计划。任一入选平台不支持时，整批在创建文件、发布或连接前退出。排查时先核对平台和驱动，修正清单并重新预览。固定历史回放不要求仍然安装原平台驱动。
