# 待验设备与整改登记

值班交接先看还有几台设备需要跟进，再按站点、登记日期或原因查看明细。这里追踪的是设备整改。修改正式标准走[标准管理流程](standard-workflow.md)，不会把待验登记自动结清。

## 从概览定位到设备

在已配置的环境中，`status` 用正式标准和已有的离线证据评估所选设备，同时读取其整改记录。查询不创建配置、不连接设备、不补采，也不回写历史。可以用 `--snapshot` 固定配置快照。没有适用证据时请先核对环境及快照。

```sh
export GATEWORK_ENVIRONMENT=lab
baseline status
baseline status --pending --ticket CHG-23
baseline status --pending --select site=LAB1 --since 2026-12-21 --until 2026-12-27
baseline status --pending --select site=LAB1 --exclude id=leaf-03 --reason manual_pending
baseline status --pending --select id=leaf-01 --limit 10 --json
```

- `--select` 和 `--exclude` 沿用清单选择器，作用于整个设备范围。查询单台时使用清单 ID。设备键 `device_key` 用于关联返回结果。
- `--since`、`--until` 使用 **UTC 登记日期**，包含首尾两天，可只给一端。复验或验收发生在下周的登记仍属于原登记周。
- 日期、`--ticket` 和 `--reason` 都需要 `--pending`。它们同时筛选登记汇总和明细，当前配置违规、豁免和证据缺口仍按所选设备评估。
- 明细按登记时间从新到旧排列，同一时刻按登记号、设备键稳定排序。每页默认 20 条，可选 1–100 条。下一页保留原参数，加上显示的 `--group-ref` 和 `--offset`。更换条件或提示引用已失效时从第一页重查。

## 交接时只有工单号

先查该工单在原环境的所有整改登记。历史中即使一张工单有多次登记，也可逐一查看回执。

```sh
baseline change --show-ticket CHG-23 --environment lab
```

按登记时间从新到旧列出。每次登记只显示一条查看命令。涉及多台设备时，先看待验设备数，复制 `change --show` 查看每台的进度。原设备已退网或换了清单 ID 时，原登记会提示核对设备身份，不会按地址继承到新设备。清单不可读、索引缺损等情况可能只显示部分历史，退出码为 1。查询不接受设备选择器、快照和自定义策略。可加 `--json` 读取 `result.registrations` 与 `result.partial`，结果不返回工单号。两种本机命令入口均可使用，MCP 不开放历史查询。

只看当前所选设备的待验情况时，运行 `baseline status --pending --ticket CHG-23 --environment lab`。工单号区分大小写，完整匹配原登记，不按前缀猜测。计划登记和现场登记均可查，同一工单可能有多次登记。限定站点或设备时，结论只覆盖选中的设备。工单查询不读取外部工单系统，远端不开放这个筛选项。

本机待验列表会在每行标出格式规范的工单编号。同一台设备有多张工单时，先核对编号。旧登记内的自由文本只在单独查看时核对。JSON 列表和远端结果均不新增工单字段。

1. 还有待验明细时，复制行下方的 `change --show` 查看原登记与下一步。命令保留实际环境。翻页可直接复制“下一页”整行中的命令，原设备选择、日期和原因会一并保留。
2. 查验收结果时去掉 `--reason`。待验为零时，核对系统已核验和人工验收数量。如果只匹配一份已验登记，可直接查看原回执。
3. “未找到登记”表示所选范围没有匹配记录。历史不完整时先查缺口。两种情况都不能证明工单已完成。
4. 要看当前配置偏差，运行“查看配置概览”后的命令。它保留原环境、快照及设备范围，去掉登记筛选。待验数不影响配置检查的退出码。

## 读懂数字

假设一次计划登记涉及两台设备，第一台另有一次现场工单登记，三条明细均待验。首页显示 **待验 2 台设备，2 次登记，3 条明细**。现场工单验收后仍有 2 台设备待验，剩 1 次登记、2 条明细，人工验收增加 1 次，系统已核验仍为 0 次。

| 业务问题 | `result.tracking` | `result.pending_changes` |
| --- | --- | --- |
| 有多少台设备要跟进 | `pending_devices` | `distinct_devices` |
| 哪几次登记还没完成 | `pending` | `distinct_registrations` |
| 全部待验明细有几条 | `pending_rows` | `total` |
| 进入统计的登记总数 | `registrations` | 仅列待验明细 |
| 系统核验通过、现场人工验收各几次 | `complete`、`manual_accepted` | 已完成的明细不再返回 |

每条明细对应一台设备的一次登记。同一登记在当前筛选范围内只要还有一台待验，就计入 `pending`。因此 `registrations = pending + complete + manual_accepted`。指定待验原因后只统计该原因，查看已完成数量时请去掉原因条件。

`tracking.groups` 按站点、UTC 登记日、原因和下一步分组，每组独立去重设备，优先展示待验组，最多展示 20 组。总组数见 `total_groups`。同一设备可出现在多个组，不能把分组设备数相加。无登记且历史完整时普通概览可以省略 `tracking`。`--pending` 明确返回计数和明细页。

## 根据原因交接

本机用 `baseline change --show "$REG"` 查看原登记。先核实环境、设备和工单。以下操作均需由获授权的人员按现场流程另行发起，查看状态不会自动执行。

| `--reason` | 下一步 |
| --- | --- |
| `manual_pending` | 现场工单待人工验收。核对原工单，准备实施后的独立配置证据和现场验收依据 |
| `awaiting_verification` | 核对计划与实施情况，获准后对原登记复验 |
| `configuration_pending`、`business_pending`、`persistence_pending` | 分别复核配置、业务探测、启动配置持久化 |
| `runtime_pending` | 独立核实 NTP 同步及来源，不能仅凭配置或业务探测判断 |
| `verification_incomplete` | 核对原复验缺失的项目 |
| `inventory_changed`、`policy_changed` | 设备身份、站点或正式标准有变化，重新审阅范围和依据 |
| `receipt_unverified` | 核对原计划、登记和回执的完整性，保留待验 |

无脚本且需要现场设计的问题，可在本机用 `baseline issues track "$FINDING" --from shift --ticket "$TICKET"` 登记。`shift` 是本例的正式报告名。现场实施且独立复验符合要求后，用 `baseline issues accept "$REG" --ticket "$TICKET" --snapshot "$NEW" --evidence "$PROOF"` 保存人工验收。该结果为 `manual_accepted`，不能据此声称系统已验证业务恢复。

计划登记的复验流程见[整改手册](remediation.md)。需要时钟回执时，在统一 CLI 运行 `netops baseline change --verify-runtime "$REG" --device-key "$KEY" --offline`。该命令使用已有批次，核验通过后保存回执。存在多个配对时明确指定 `--configuration-id` 和 `--runtime-id`。只有所有适用项均核验通过才为 `verified`。两种完成状态都不能用作待验筛选条件。

## Motor 与 AI 客户端

通过授权目录发现 `baseline.status`。统一 MCP 入口可用 `netops_operation_search` 查询操作及参数，再使用返回的读取工具。例如在已绑定环境下请求以下内容。

```json
{
  "name": "netops_operation_read",
  "arguments": {
    "operation": "baseline.status",
    "arguments": {
      "pending": true,
      "select": ["site=LAB1"],
      "since": "2026-12-21",
      "until": "2026-12-27",
      "reason": "manual_pending",
      "limit": 20
    }
  }
}
```

1. 核对外层 `status` 和 `issues`，再读取 `result.tracking` 与 `result.pending_changes`。本机退出码 0、3、1 分别表示当前评估正常、发现偏差、结果不完整。待验数以字段为准。
2. 列表读取 `rows[].device_key`、`registered_date_utc`、`reason_code`、`next_step` 和 `manual`。`manual=true` 表示现场工单流程。`false` 表示计划登记，实施仍须人工审批。远端隐藏设备名、登记号与工单，站点按不透明分组键展示。不要按设备键合并明细，也不要把分组键当作清单站点名。
3. 优先沿用 `next_actions` 翻页。自行构造续页时保留环境、设备范围、快照和过滤条件，取本页 `pending_changes.group_ref` 及 `next_offset` 作为下次的 `group_ref` 和 `offset`。没有 `next_offset` 时结束。不可混用配置优先项的引用。
4. 历史查询核对环境索引、原计划和权威回执，同时读取独立现场工单。早期登记不会因后续新增 256 条记录而被排除。若 `tracking.partial=true`，将历史标记为不完整，反馈需本机复核。即使待验为零也不能宣称全部完成。查询仅覆盖当前所选清单，退网设备可在本机按工单号或原登记号核对。
