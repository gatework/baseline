# Motor 接入待验列表和人工交接

本文描述 Go 端已提供的契约。前端可先提供“改标准”“改设备”和“待验”三个入口。所有查询保留当前授权环境和设备范围。

## 待验

使用授权统一目录的 `baseline.status`（`sensitive_read`），按会话目录的实际入口调用。紧凑目录可用以下参数调用 `netops_operation_read`。

```json
{
  "operation": "baseline.status",
  "arguments": {
    "environment": "lab",
    "select": ["site=LAB1"],
    "pending": true,
    "reason": "manual_pending",
    "limit": 20
  }
}
```

去掉 `reason` 可查看全部待验原因。查看一周用 UTC 登记日 `since`、`until`，两端都包含。若要锁定配置评估，指定 `snapshot`。追踪状态仍按查询时可核验的历史计算。

- 标题优先显示 `tracking.pending_devices` 台设备，旁列 `pending` 次登记、`pending_rows` 条明细。`complete` 与 `manual_accepted` 分开显示。用未限定原因的查询计算整体完成数。
- 逐条展示 `pending_changes.rows`。同一设备可有多次登记，不能拿设备键单独作行主键。可用本次 `group_ref`、`offset` 与行序号作为临时展示键。远端不返回可操作的登记号、工单、附件或验收人。工单筛选仅限本机，不要向 `baseline.status` 发送 `ticket`。需要操作时由本机负责人按设备、日期、原因和原工单重新核对。
- 优先采用同页 `next_actions`。引用失效后重新查询第一页。配置优先项、报告问题和待验列表的引用不可交换。返回 `partial` 时标明缺口，尤其是 `tracking.partial` 时不可宣称已全部验收。更多示例见[计数与分页](pending.md)。

| 状态 | UI 可提示的下一步 |
|---|---|
| `manual_pending` | 核对现场工单并在本机登记[人工验收](field-acceptance.md) |
| `awaiting_verification`、`configuration_pending` | 由授权人员按原登记复验配置 |
| `runtime_pending` | 用统一 CLI 离线核对[时钟证据](runtime-acceptance.md) |
| `business_pending`、`persistence_pending` | 补齐业务探测或持久化证据 |
| `receipt_unverified`、`verification_incomplete` | 核对历史、证据和后续变更 |
| `inventory_changed`、`policy_changed` | 按新身份或标准重新审阅 |

## 改标准和改设备

改标准使用 `baseline.standard.preview`。展示影响、放宽、缺证和 `plans_reviewed`，后者为假时不能推断没有受影响的计划。保留原试算参数和 `preview_sha256`。本机历史查看与另存流程见[标准管理](standard-workflow.md)。

改设备从正式报告按 `baseline.finding.repair_preview` 预览。整批结果的 `action_summary` 按规则和动作类型汇总所有页的关联组，计数之和等于 `total`。核对原选择、关联问题以及每页阻塞项。缺少范围摘要时不能提交生成计划。翻页保持原始参数和 `revision`，优先使用返回的续页请求。仅当用户明确确认且有对应权限时，才可请求保存草案或生成计划。

HTTP 或无表单客户端收到 `requires_operator` 时显示“尚未保存，交本机操作员复核”。可显示 `issues` 中的说明和模板，禁止自动执行。表单确认、审批生效、设备执行、现场验收、关闭外部工单互不替代。本次没有增加 Motor 写入接口。
