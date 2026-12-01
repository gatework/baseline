# baseline

从离线备份检查多厂商设备的管理面配置，覆盖 AAA、syslog、NTP、时区、SNMP、VTY/Console、管理服务和 SSH 访问控制、本地账户、802.1X/MAC 认证、接口与厂商最佳实践。每份报告同时给出已发现的违规和检查是否完整。

## 日常巡检

在本仓库执行以下命令。示例备份有 4 个目标，其中 1 个缺少配置。第一次检查会写出报告并返回 1。

```sh
make build
bin/baseline check -s ./testdata/backup --json > report.json
bin/baseline explain nac.ports --device LAB1-10-SW01 --interface Gi1/0/2 --report report.json
bin/baseline coverage -s ./testdata/backup --select region=lab
bin/baseline survey -s ./testdata/backup --draft policy.draft.yml
bin/baseline check -s ./testdata/backup -p policy.draft.yml --select 'LAB1-*' --fail-on high
bin/baseline check -s ./testdata/backup -f matrix > matrix.csv
```

`explain --report` 读取当次的配置摘要、策略层、生效参数、检查状态、违规与豁免。接口问题保留每个受影响的接口及配置行号。报告可移至其他机器复查。一次性的实时复算可用 `explain CHECK --device NAME -s DIR`。这里的复算从本地备份读取配置。

`explain snmp.v3_only` 同时显示策略状态和已启用 SNMP 代理的版本。即使该规则关闭，检查报告仍按版本保留配置行号或厂商默认值依据，供离线复查。

在共享清单中选定设备后，普通检查优先使用环境缓存。使用 `--live` 强制采集，使用 `--offline` 断网检查。固定备份和按设备导出的运行快照都可交给 `--source`。回放会校验选中配置的回执和正文。

```sh
baseline check --environment dc1 --select 192.0.2.10 --offline --json
baseline coverage --source ./snapshots --select 192.0.2.10
```

`check`、`coverage`、`survey` 和按设备执行的 `explain` 将配置证据写入 JSON 的 `.freshness[]`。每行包含设备、来源、观测时间和 SHA-256。自动刷新失败后采用旧配置时，`source` 为 `fallback`，`reason` 给出失败原因。缺失设备仍计入选中范围，检查不完整时退出码为 `1`。

### 有线端口准入

只要备份中有一个二层物理口或聚合口配置了有线 802.1X 认证，`nac.ports` 就检查同一交换机所有可见的二层物理口，包含停用口、trunk 和聚合成员。仅开启全局开关、仅配置 MAC 认证或仅作为认证客户端的交换机均为不适用。配置证据不足以判定时显示待核实。已配置接口认证但全局开关关闭时，`nac.dot1x` 报告全局问题，`nac.ports` 同时列出认证无法生效和漏配的接口。

802.1X 与 MAC 认证可以并用。在已部署 802.1X 的交换机上，仅配置 MAC、强制放行或强制拒绝认证均会产生违规。型号支持在聚合口认证时，成员使用聚合口的有效配置。成员和所属聚合都缺少认证时报告违规。只有一处配置且平台继承语义待核实时，该口标为待核实。

IRF 绑定、vPC peer-link、以及同批两份备份中互相写明设备和端口的描述可以证明互联用途。单向描述保留为提示。查询单台交换机会按需读取同批对端备份以核实证据。覆盖范围限于备份可见的接口。

在设备策略层用 `disable: [nac.dot1x, nac.ports]` 排除整机的两项有线检查，也可以单独关闭其中一项。用 `exempt_interfaces: ["Gi1/0/24", "Gi2/0/*"]` 排除指定接口，接口缩写和全名等价，通配符在单段编号内匹配。排除聚合口会涵盖其成员。即使唯一配置了认证的接口被排除，同机其他端口仍须检查。报告的 `.result.devices[].wired_deployment` 保存触发接口及行号，`port_access` 保存逐口判定和命中的策略条件。历史 schema 2 报告仍可按设备复查。[策略示例](examples/policy.yml)

`check`、`coverage` 和 `survey` 先在清单中选择设备，随后检查每台的备份来源。提供 `plan.json` 和 schema 2 的 `summary.json` 时，成功回执须与清单、文件长度及 SHA-256 相符。早期备份支持只有清单或只有 `<名称>-<IP>.txt` 的目录。`--select` 接受与策略相同的选择器，例如 `region=lab`、`site=LAB1` 和 `vendor=h3c`。没有匹配目标会报告原因并返回 1。

`survey` 默认只展示分布。`--draft FILE` 写出草案，`--draft -` 在标准输出只写 YAML。每个设置以选中且适用的设备为分母，未采到、证据不全、未配置的设备都留在分母。同一设备存在多个不同有效值时单独计数。仅在票数唯一领先且达到 `--quorum` 时起草该期望。部署前应审阅草案和站点例外。

配置文件按 `--settings/-c`、`$BASELINE_CONFIG`、`./baseline.yml`、`~/.gatework/baseline.yml` 的顺序查找。`-s`、`-p` 可覆盖来源和策略，`--no-settings` 跳过默认设置。策略可内联，也可引用独立文件。参见 [设置示例](examples/baseline.yml) 和 [策略示例](examples/policy.yml)。

## 自动化脚本迁移

| 退出码 | 含义 |
| --- | --- |
| 0 | 在所选范围完成命令；设置阈值时没有达到阈值的未豁免违规 |
| 1 | 执行失败、范围为空，或结果不完整。报告保留已取得的证据 |
| 2 | 命令参数或生效策略无效，诊断写至标准错误 |
| 3 | 检查完整，存在达到 `--fail-on` 阈值的未豁免违规 |
| 130 | 用户中断 |

从 v0.2.x 迁移时，调整脚本中对 1 和 3 的判断。范围内同时有违规和不完整证据时返回 1。`--json` 和 `--format json` 输出含 `schema`、`generated`、`result` 的文档。检查报告使用 `baseline.check.v1`，详情位于 `.result.devices`，范围计数位于 `.result.source`。每台的 `verification.compliance` 可为 `compliant`、`noncompliant`、`unknown` 或 `not_applicable`，`verification.complete` 独立标识结果是否完整。

## 厂商覆盖

| 提取器 | 厂商/平台键 | aaa | logging | ntp | clock | snmp | line | service | account | nac | interface | acl |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| comware | h3c, h3c_wireless | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| nxos | cisco_nxos | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| ios | cisco_ios, centec | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| hillstone | hillstone | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ | – | – | ✓ |
| panos | palo_alto | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ | – | – | ✓ |
| alteon | radware | ✓ | ✓ | ✓ | ✓ | ✓ | – | ✓ | ✓ | – | – | ✓ |

表中 “–” 表示厂商未声明支持该维度。实际配置中的未知语句会降低本次检查的覆盖度。`coverage` 另列 SSH 访问入口（`ssh_access`）及管理登录路径（`management_paths`），可按检查项定位到所需证据。

## 策略要点

- **分层**：`layers` 由通用到具体，`scope`/`except` 用设备选择器（名称 glob、IP/前缀、`site=`、`role=`、`vendor=`、`region=`、`label:k=`）；后层覆盖前层的启停、严重级与单个参数。
- **启停**：`enable`/`disable` 支持 glob（`nac.*`、`text.*.banner`）。
- **参数与次序**：服务器类检查有 `servers`、`order: strict|primary|any`、`exclusive`、`min`。
- **变量**：`${region}`、`${site}`、`${role}`、`${vendor}`、`${name}`、`${label.k}`，以及按设备变量查表的 `vars`。
- **豁免**：`waivers` 需写原因、责任人、到期日；命中的问题保留在报告中标为"豁免"，过期自动失效并提示。
- **自定义文本规则**：`text_rules` 按方言追加 require/forbid 正则规则。

`baseline checks` 列出全部检查项及其依赖维度。

## 测试层次

- `make check`：格式、tidy、vet、lint、架构、`go test -race`、govulncheck（单元测试只用 `testdata/` 合成样例）。
- `make corpus BASELINE_CORPUS=<备份目录>`：私有真实语料，只输出聚合计数。
- `make fuzz`：提取器模糊测试。

独立构建使用 `go.mod` 锁定的 netops 版本。跨模块联调可以用本地 `go.work`。

## 工具设置

`baseline settings show --json` 显示配置来源和路径。用 `baseline settings validate FILE` 检查 YAML 字段及类型。

`baseline settings import FILE --dry-run` 预览默认位置；去掉 `--dry-run` 后，命令在 `~/.gatework/baseline.yml` 建立指向源文件的符号链接。源文件须保留在原处，重复导入同一文件可直接成功，替换已有配置需要 `--replace`。
