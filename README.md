# baseline

从离线备份检查多厂商设备的管理面配置，覆盖 AAA、syslog、NTP、时区、SNMP、VTY/Console、管理服务和 SSH 访问控制、本地账户、802.1X/MAC 认证、接口与厂商最佳实践。每份报告同时给出已发现的违规和检查是否完整。

## 日常巡检

在本仓库执行以下命令。示例备份有 4 个目标，其中 1 个缺少配置。第一次检查会写出报告并返回 1。

```sh
make build
bin/baseline check -s ./testdata/backup --json > report.json
bin/baseline explain nac.ports --device LAB1-10-SW01 --report report.json
bin/baseline coverage -s ./testdata/backup --select region=lab
bin/baseline survey -s ./testdata/backup --draft policy.draft.yml
bin/baseline check -s ./testdata/backup -p policy.draft.yml --select 'LAB1-*' --fail-on high
bin/baseline check -s ./testdata/backup -f matrix > matrix.csv
```

`explain --report` 读取当次的配置摘要、策略层、生效参数、检查状态、违规与豁免。接口问题保留每个受影响的接口及配置行号。报告可移至其他机器复查。一次性的实时复算可用 `explain CHECK --device NAME -s DIR`。这里的复算从本地备份读取配置。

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
