# 从现网分布提炼候选标准

先固定环境、快照和设备范围。首次调查建议查看分布，确认至少有三台独立设备支持同一设置，再按需要生成一份新草案。

```sh
baseline survey --environment lab --offline --snapshot "$SNAPSHOT" \
  --select site=LAB1 --exact-endpoints --json

baseline survey --environment lab --offline --snapshot "$SNAPSHOT" \
  --select site=LAB1 --exact-endpoints --draft candidate.yml --json

baseline check --environment lab --offline --snapshot "$SNAPSHOT" \
  --select site=LAB1 --policy candidate.yml --impact --json
```

## 理解样本与共识

- 每个检查项分别统计全局、区域、站点。每个设备对一个范围最多投一票。只使用来源完整、逐设备观测时间可核验、未复用且未回退的样本。
- 默认 `--min-samples 3` 与 `--quorum 0.6` 同时生效。前者要求支持同一个值的设备数量达到门槛，后者以适用设备总数为分母。小型试点可以明确指定 `--min-samples 1`，生成的文件头会保留门槛。单设备一致率无法证明跨设备标准。
- `eligible = observed + absent + unknown`。不同路径的值不一致时计入 `observed` 和 `mixed`，不投票。仅能参考的配置计入 `unknown`，可读取的值在 `reference_values` 中展示。无适用配置的设备和厂商不支持的设备分别计入 `not_applicable`、`unsupported`。
- 读取 JSON 的 `result.survey.distributions`。先看 `support`、`share` 和 `reached`。未达成共识时，`reason` 区分无有效投票 `no_votes`、票数不足 `insufficient_samples`、比例不足 `below_quorum` 和并列 `tied`。达到比例且支持数足够仍须唯一领先。
- 来源接口只供调查。默认按有序主机列表统计服务器。`--exact-endpoints` 对 NTP 和日志使用检查引擎相同的端点身份，保留端口、VRF 和显式或继承的来源。NTP 默认端口为 123，日志为 514。缺少来源维度或无法表示完整端点时，该列表不投票。精确模式仅支持可用于检查策略的 IPv4 端点。

## 采用草案前

草案只描述有共识的目标。最低数量和强制排序不从观测列表长度或次序推断。选中设备已显式设置的服务器最低数量按精确设备 ID 保留，其他设备沿用内置最低要求。即使所有样本都只有一台 NTP 服务器，内置至少两台的检查仍会发现数量不足。

`--policy` 试算会完整替换正式策略。草案不会复制所有规则、例外、豁免和敏感参数，不能直接覆盖正式策略。按原范围试算，复核覆盖变化、标准放宽和其他规则差异，再将认可的目标纳入正式策略并履行外部审批。因调整标准而不再违规的对象不能据此记为设备已修复。

`--draft` 仅创建新文件。已有文件、符号链接或并发写入冲突都会终止发布。需要检视 YAML 时使用 `--draft -`，同时指定 `--json` 时查看 `result.draft`。若无可推荐设置，返回未完成状态和 `result.draft_skipped = no_recommendations`，不会创建文件或输出空策略。存在未知证据时仍可以有合格的其他候选，调用者应同时核对完成状态和每个范围的分布。
