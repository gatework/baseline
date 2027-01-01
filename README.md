# baseline

从 `baseline status` 查看当前范围的优先问题。修改要求用 `baseline standard preview`，修复设备用 `baseline issues repair-preview`。详见[调整标准与整改设备](docs/standard-workflow.md)。

用 `baseline status --pending` 查询[待验设备](docs/pending.md)。只有工单号时，运行 `baseline change --show-ticket CHG-23` 查本环境全部原登记，包括已验收和离开当前清单的设备。需要现场设计的整改可[关联工单并人工验收](docs/field-acceptance.md)。NTP 复验后用统一 CLI [核对运行证据](docs/runtime-acceptance.md)。集成方可参阅[只读查询与人工交接](docs/motor-acceptance.md)。

[从基线偏差到标准化配置](docs/configuration-governance.md)介绍如何核对生效标准、预览关联整改、按问题签发计划和试算候选策略。

用 `baseline review --before "$OLD" --after "$NEW" --json` 或具备敏感读取权限的 MCP `baseline_review` 查看配置核验和排除原因。豁免、停用、对象消失均不能证明原违规已修复。即使配置复验通过，运行和业务仍须独立核验。

`baseline patrol --change persistent --failures-only` 查看仍未通过的整改项。用 `--detail` 核对规则和来源。缺少可比常规回执时用 `--before`、`--after` 指定两个采集批次。离线复核不修改原评估，MCP 的 `baseline_patrol` 需要敏感读取权限。

[值班排查与复验](docs/issues.md)介绍如何固定本班报告、按风险筛选、单列缺证并验证配置修复。

[从配置发现到运行验证](docs/runtime-methodology.md)给出按对象核对配置和实测状态的开发方法、证据边界、MCP 契约和持续集成步骤。另附[新增检查的 PR 检查表](docs/runtime-review-template.md)。

[AI 原子巡检与三轮审查](docs/atomic-review.md)说明如何用固定配置逐项定位偏差、区分缺证、复验整改，并给出千台离线验收数据。另见[领域规则迁移](docs/domain-review.md)。

接班时用 `baseline issues reports` 找到报告，再用 `baseline issues handoff --before morning --after evening` 核对新增、持续、缺证和待复验项。追加 `--json` 获取结构化结果。后次通过仍需独立配置证据复验。 详见[值班交接指南](docs/issues.md#交接两个班次)。

## Gatework 目录布局 v4

默认根目录为 `~/.gatework`，主配置为 `gatework.yml`，可用绝对路径 `GATEWORK_HOME` 更换整个根目录。首次安装可执行 `netops settings init --environment lab`。已有旧版配置时，先停写并核对未决执行，运行 `netops settings migrate --from-config ~/.gatework --dry-run --json` 预览，单独归档旧目录后再全新初始化。历史只用原工具只读查阅，凭据单独交付，缓存重新采集。

以下路径相对 `environments/<环境>/`。共享配置在 `config/environment.yml`，本模块设置在 `config/baseline.yml`。选择环境使用 `--environment lab` 或 `GATEWORK_ENVIRONMENT=lab`。设置文件及其策略、清单等引用须保留在当前环境的 `config/`。相对路径按所在文件解析，私密凭据另存 `secrets/`。

执行 `netops settings paths --module baseline --environment lab --json` 核对位置。可选诊断日志保存到 `logs/baseline/`，与业务证据分开保留。变更计划保存在 `data/changes/baseline/plans/`，执行摘要与附件保存在 `data/changes/baseline/attempts/<执行 ID>/`。

[NetOps v2 迁移步骤](docs/migration-v2.md)仅供查阅历史版本。正式复查和整改使用新证据。

多厂商网络设备配置基线检查。把每台设备的配置提取成厂商无关的**管理面模型**，再按**可分层、可例外、可自举**的策略检查：

3A（TACACS+/RADIUS、方法列表、命令授权与计费、主备服务器）· syslog · NTP（含主备次序）· 时区 · SNMP · VTY/Console · 管理服务（Telnet/HTTP/SSHv1）与 SSH ACL · 本地账户 · 802.1X/MAC 认证 · 接口 · 厂商最佳实践。

`baseline change --plan` 生成逐设备、逐对象的整改计划。先用 `baseline capabilities` 核对平台能力，再用 `change --show <ref>` 审阅。**本版本没有已放行的自动写入组合**。可生成脚本的动作交由人工审核，业务与持久化证据需要独立验证。详见[配置修复操作手册](docs/remediation.md)和[投产验收记录](docs/acceptance.md)。

通过 MCP 按固定采集批次核对准入配置与已保存的合规判定，见 [MCP 操作清单、调用样例与证据边界](docs/mcp-readiness.md)。

## 快速开始

在仓库根目录运行以下示例，需要 Go、make 和 jq。请用 `go version` 确认 Go 版本至少为 1.27。示例把三台设备的合成备份导入独立的临时环境，后续命令使用同一份快照。

```sh
go build -o bin/baseline ./cmd/baseline
demo=$(mktemp -d)
umask 077
mkdir -p "$demo/.gatework/environments/lab/config"
printf 'layout_version: 4\n' > "$demo/.gatework/gatework.yml"
cp examples/lab-inventory.yml "$demo/.gatework/environments/lab/config/"
printf 'inventory: lab-inventory.yml\n' > "$demo/.gatework/environments/lab/config/environment.yml"
baseline_lab() {
  env -i PATH="$PATH" HOME="$demo" "$PWD/bin/baseline" --no-settings "$@"
}
baseline_lab cache import ./testdata/backup --environment lab --exclude 192.0.2.99 --json > "$demo/import.json"
snapshot=$(jq -er .result.snapshot "$demo/import.json")
baseline_lab coverage --environment lab --snapshot "$snapshot" --offline
baseline_lab survey --environment lab --snapshot "$snapshot" --offline --json
baseline_lab check --environment lab --snapshot "$snapshot" --offline
baseline_lab explain ntp.servers --environment lab --snapshot "$snapshot" --offline --select 192.0.2.11
```

清单中的 `192.0.2.99` 刻意缺少备份。去掉导入命令的 `--exclude 192.0.2.99` 可演练部分缺失，导入会保留回执、返回快照 ID 并以 1 退出。后续常规用法假定已将 `bin` 加入 PATH 并配置了对应环境。

`policy:` 可以写策略文件路径，也可以把策略直接内联在同一文件里。`--settings` 选择正式设置文件。`-p` 或 `--policy` 仅用于离线试算和查看候选规则。试算报告带有 `policy_basis=trial` 和策略摘要，不能用于整改或正式复验。示例见 [examples/baseline.yml](examples/baseline.yml)（引用 [examples/policy.yml](examples/policy.yml)）。

数据源是配置备份目录：`plan.json`（含 host/name/vendor/backup_filename）加 `<名称>-<IP>.txt`；没有 `plan.json` 时按文件名扫描并按内容识别厂商。

默认情况下，完成检查返回 0。设置 `--fail-on` 后，存在达到阈值的未豁免问题时返回 3。参数或配置错误返回 2。运行失败、缺失设备备份、规则执行出错或适用检查项的证据不足返回 1，仍可导出已有结果。变更结果待核时返回 4，保留执行 ID 并停止自动重试。用户中断返回 130。

## 按专项、设备查看与导出

```sh
baseline checks --topics
baseline checks --topic snmp
baseline check --topic snmp,ntp
baseline check --select hostname=LAB1-10-SW01 --topic aaa
baseline check --check service.ssh_acl --details
baseline check --select site=LAB1 --export LAB1-基线.xlsx
baseline check --collect --select 192.0.2.11 --export 单设备检查.xlsx
```

`baseline check` 与 `baseline report` 使用同一份合规报告。指定 `--environment NAME` 时，两者默认读取该环境的归档配置。`--offline` 显式限定本地读取，查询不会打开凭据文件或 SSH 连接。对同一环境使用 `baseline collect --all` 或 `check --collect --all` 会更新配置归档并保存可重放的备份批次。默认采集入口位于 `$GATEWORK_HOME/environments/NAME/data/collections/baseline/latest`。环境采集的 `--max-age` 只复用同一设备在该环境内通过校验的归档配置。运行配置的默认复用上限为 48 小时。普通查询不会因过期自动启动采集。`--live` 显式读取所选环境设备的运行配置。用 `cache import DIR --environment NAME` 导入独立备份，用 `--snapshot ID` 指定该次证据。`check` 读最近一次备份。加 `--collect` 后，先从设备清单精确选中目标，再采集和检查。主机名忽略大小写，同名设备可用管理 IP 区分。`--topic` 和 `--check` 支持重复和逗号分隔，同时指定时取交集。设备的分层策略、停用项和豁免继续生效。

`baseline collect --all --kind running-config --dry-run --json` 预览配置范围。使用 `--parallel` 临时覆盖环境为 Baseline 指定的默认额度。连接和回显预留额度按最终并发数配置。上游限制仍然生效，`check --collect`、`report --collect` 和服务调用保留原有共享限制。

使用 `baseline cache import DIR --environment NAME --dry-run` 预览所选设备的归档更新。去掉 `--dry-run` 会导入目录中的配置备份或运行回显。`baseline cache status --environment NAME` 显示同一选区的缓存覆盖和最近采集状态。加 `--collection` 查看配置采集回执，加 `--snapshot ID` 查看固定成员及可用配置数。运行态成员的 `not_in_source` 表示导入时缺席，`configuration_missing` 表示已导入的回显中缺少完整配置命令。两种情况都计入缺失。

默认摘要展示设备结论、检查项通过率及最多五个优先处理项。顺序由未豁免问题的实际严重级、影响设备数决定，同一设备同一检查项只计一台。`--details` 显示逐项统计、按严重级排列的问题和失败设备。`--limit 0` 展开全部问题。

检查项通过率等于通过项数除以通过与未通过项数之和，每台设备的每条规则计一次。豁免、停用、平台不适用及证据不足且无法判定的检查项排除在分母外。已确认违规且仍缺少部分证据的检查按失败计一次，同时计入 `partial_failures`，退出码为 1。全部不可判定时显示“暂无评分”。设备有未豁免问题即为不合规，规则执行错误和证据缺口可在明细中查看。

`--export 文件.xlsx` 导出本次范围内的全部结果，包括采集失败的设备及已豁免的问题。`--limit` 只影响终端。Excel 的“设备总览”“检查项汇总”“设备检查明细”“问题明细”均可按列筛选并冻结表头。导出文件仅当前用户可读写。旧的 `-f json` 与 `-f matrix` 可继续用于自动化。

## 复查已保存的报告

```sh
baseline_lab check --environment lab --snapshot "$snapshot" --offline --json > "$demo/report.json"
baseline_lab explain nac.ports --environment lab --offline --report "$demo/report.json" --device 192.0.2.11 --interface Gi1/0/2
```

`explain --report` 读取当次的配置摘要、策略层、生效参数、检查状态、违规与豁免。接口问题保留每个受影响的接口及配置行号。报告可移至其他机器复查。从备份重新核查可用 `explain CHECK --environment NAME --snapshot ID --device NAME --offline`。

`explain snmp.v3_only` 同时显示策略状态和已启用 SNMP 代理的版本。即使该规则关闭，检查报告仍按版本保留配置行号或厂商默认值依据，供离线复查。

按原报告核对修复进展时，可固定下一次采集的快照。每条偏离返回原设备、规则、对象及状态，结果包含 `still_open`、`config_resolved` 和单独的证据缺口。下面的 `BEFORE`、`AFTER` 取自同一环境两次导入返回的快照 ID。

```sh
baseline check --environment lab --snapshot "$BEFORE" --check ntp.servers --json > report.json
baseline explain ntp.servers --environment lab --report report.json --device 192.0.2.10 --json
baseline change --plan --environment lab --snapshot "$BEFORE" --report report.json --offline --json
baseline recheck --environment lab --report report.json --snapshot "$AFTER" --json
```

在共享清单中选定设备后，普通检查只读取环境缓存，未命中时报告缺证。使用 `--live` 强制采集，使用 `--offline` 断网检查。固定备份和按设备导出的运行快照均通过 `cache import` 导入。回放会校验选中配置的回执和正文。

```sh
baseline check --environment dc1 --select 192.0.2.10 --offline --json
baseline cache import ./snapshots --environment lab
baseline coverage --environment lab --snapshot "$SNAPSHOT" --select 192.0.2.10
```

`check`、`coverage`、`survey` 和按设备执行的 `explain` 将配置证据写入 JSON 的 `.evidence[]`。每行包含设备和来源，可用配置另含时间和 SHA-256。用 `time_basis` 区分逐设备观测、文件时间和批次时间，详见[证据资格与兼容性](docs/evidence.md)。身份回执见 `identity`，固定快照见 `snapshot_id`。遇到回退证据时，`source` 为 `fallback`，`reason` 给出失败原因。缺失设备仍计入选中范围，检查不完整时退出码为 `1`。

### 有线端口准入

`baseline check --check nac.dot1x` 从备份分别核对全局开关和二层接口的认证配置。默认 `deployment: consistent` 允许交换机两端都关闭。仅全局开启、仅接口配置，或两端均配置但没有物理口具备认证条件时，设备检查报告问题。若配置存在无法解释的部分，报告保留已确认的事实，无法确定的结论显示待核实。

已确认需要部署的办公接入范围可按站点、角色或标签设置 `deployment: required`，即使整机没有任何 802.1X 配置也能发现漏部署。数据中心可沿用 `consistent`，明确要求关闭时可设置 `deployment: off`。此时意外部署产生设备级问题，逐口推广检查显示不适用。设备用途由库存与策略指定。[策略示例](examples/policy.yml)

报告分别记录声明认证的物理或聚合接口、可见二层物理口以及本地具备认证条件的物理口。后者需要管理状态启用、端口受认证控制，且聚合的认证执行位置确定。设备摘要还要求全局已开启才计入具备条件的设备。实际终端认证需要会话数据验证。H3C 和 NX-OS 的全局与接口设置可查阅厂商指南。[H3C 802.1X](https://www.h3c.com/en/d_202312/1978310_294551_0.htm) · [Cisco Nexus 802.1X](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-104x/m-configuring-8021x.html)

只要备份中有一个二层物理口或聚合口配置了有线认证，`nac.ports` 就检查同机所有可见的适用二层物理口，包含停用口、trunk 和聚合成员。全局单独开启只产生设备级问题。仅配置 MAC 或仅作为认证客户端的接口不能触发逐口检查。

802.1X 与 MAC 认证可以并用。在已部署 802.1X 的交换机上，仅配置 MAC、强制放行或强制拒绝认证均会产生违规。型号支持在聚合口认证时，成员使用聚合口的有效配置。成员和所属聚合都缺少认证时报告违规。只有一处配置且平台继承语义待核实时，该口标为待核实。

IRF 绑定、vPC peer-link、以及同批两份备份中互相写明设备和端口的描述可以证明互联用途。单向描述保留为提示。查询单台交换机会按需读取对端的归档配置以核实证据。即使指定 `--live`，也只连接选中的设备。缺少对端归档时，单向描述只作为提示。覆盖范围限于备份可见的接口。

在设备策略层用 `disable: [nac.dot1x, nac.ports]` 排除整机的两项有线检查，也可以单独关闭其中一项。用 `exempt_interfaces: ["Gi1/0/24", "Gi2/0/*"]` 排除指定接口，接口缩写和全名等价，通配符在单段编号内匹配。排除聚合口会涵盖其成员。即使唯一配置了认证的接口被排除，同机其他端口仍须检查。报告的 `.result.devices[].wired_deployment` 保存触发接口及行号，`port_access` 保存逐口判定和命中的策略条件。新报告使用 schema 6，按对象保留判定。v2 外层中的历史 schema 2、3、4、5 报告只支持离线解释。[策略示例](examples/policy.yml)

`check`、`coverage` 和 `survey` 先在清单中选择设备，随后检查每台的备份来源。提供 `plan.json` 和 schema 2 的 `summary.json` 时，成功回执须与清单、文件长度及 SHA-256 相符。早期备份支持只有清单或只有 `<名称>-<IP>.txt` 的目录。`--select` 接受与策略相同的选择器，例如 `region=lab`、`site=LAB1` 和 `vendor=h3c`。没有匹配目标会报告原因并返回 1。

`survey` 默认只展示分布。只有完整且独立的逐设备观测能投票。仅供参考的单值分布见 `reference_values`，这些设备计入 `unknown`，不能将其加到 `values`。`--draft FILE` 写出草案，`--draft -` 在标准输出只写 YAML。每个设置以选中且适用的设备为分母，未采到、证据不全、未配置的设备都留在分母。同一设备存在多个不同有效值时单独计数。仅在票数唯一领先、达到 `--quorum` 且有至少 `--min-samples` 台支持时起草该期望。默认要求 3 台。无推荐项不写文件，已有文件不覆盖。详见[调查与草案](docs/survey.md)。部署前应审阅草案和站点例外。

使用 `--json` 时，`coverage` 的覆盖度行位于 `.result.rows`，所选设备和备份回执位于 `.result.targets` 和 `.evidence`。`survey` 的调查结果位于 `.result.survey`，同一对象中的 `source` 和 `targets` 记录选择范围。配合 `--draft -` 时，JSON 的 `.result.draft` 保存 YAML 草案。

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

PAN-OS 自动整改仅面向已登记的单系统版本。每个阶段都要核对配置锁和提交锁归属，并在锁内复核配置，详见[共享候选配置的执行条件](docs/remediation.md#pan-os-共享候选配置)。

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
- `make fuzz` 覆盖六种方言、策略、计划、报告与探针响应。

独立构建使用 `go.mod` 锁定的 netops 版本。跨模块联调可以用本地 `go.work`。

## 工具设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v2.4.0/docs/cli-contract.md)。

`baseline settings show --json` 显示配置来源和路径。用 `baseline settings validate FILE` 检查 YAML 字段及类型。

`baseline settings import FILE --dry-run` 预览目标，去掉 `--dry-run` 后原子复制到环境的 `config/baseline.yml`。请先准备引用的策略文件。覆盖已有设置需要 `--replace`。

## 在线采集、备份和检查

在 baseline.yml 中设置设备清单路径，也可通过命令行传入。清单使用 netops 格式：

```yaml
defaults: {platform: h3c}
devices:
  - {name: LAB1-10-SW01, mgmt: 192.0.2.11, role: access}
  - {name: LAB2-LEF01, mgmt: 192.0.2.21, platform: cisco_nxos, role: leaf}
```

准备设备 SSH 主机密钥（config/known_hosts）和登录凭据。共享凭据使用
NC_DEVICE_USERNAME、NC_DEVICE_PASSWORD，也支持按平台设置。可使用进程环境，
或在环境配置中用 `env_file: ../secrets/devices.env` 引用 0600 凭据文件。

```sh
baseline collect --inventory devices.yml --all --dry-run --dimension configuration --json
baseline check --collect --all --inventory devices.yml
# 在 baseline.yml 配置 inventory 和 policy 后
baseline check --collect --all
# 仅采集选中设备，稍后离线重放
baseline collect --select role=access
baseline check --collect --select '10.0.0.0/8,vendor=H3C,model=S55*' --exclude '10.2.3.10-39' --exclude 'hostname=LAB-*'
baseline check
```

`--select` 和 `--exclude` 可用于采集、专项检查和备份状态查询。一个表达式内的不同字段须同时满足，重复传入的表达式命中其一即可。所有命中排除条件的设备都会跳过。只读查询可以仅指定 `--exclude`。实际采集需要显式 `--select` 或 `--all`，二者互斥。厂商与型号使用清单或归档中的已知属性。

单机或小范围检查若需识别交换机互联，仅查找设备描述明确提到的对端。清单内未选设备只允许使用已核实且仍有效的归档，不会补连 SSH。固定快照只查同一快照。规则筛选、对端时间差、正式报告和计划保留见[采集与报告迁移](docs/observation-migration.md)。

在线检查先按选择器筛选设备，再通过 SSH 读取运行配置。每次生成一个私有批次目录，
原始配置按 `hostname-IP.txt` 命名，缺少主机名时使用 `config-IP.txt`。批次还写入设备清单、plan.json 和含 SHA-256 的 summary.json。备份可能含凭据。
环境采集批次位于 `data/collections/baseline/batches/`。相邻的 `latest` 通过相对链接指向最近一次取得配置的批次。取消或整批失败会保留原入口，备份状态仍报告最新失败尝试。移除旧版 `backup_dir` 和 `--collection-dir`。整改证据在 `data/changes/baseline/`，包含私有计划、签发证明及执行回执。
JSON 报告的 `result.collection.path` 指向本次独立批次，可用于日后重放。部分设备失败时仍检查成功设备并返回退出码 1。

在线运行期间按 Ctrl+C，终端用一行汇总当前阶段成功、执行中断、未开始和此前失败的设备数量。程序收尾后以 130 退出；已保存的配置可从本批目录离线读取。
