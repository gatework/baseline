# Changelog

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循语义化版本。

## [Unreleased]

- 共享环境支持按设备读取实时配置或本地缓存，检查回执记录配置摘要、采集时间及缓存来源。
- 有线 802.1X 设备检查区分全局与接口均未配置、仅全局、仅接口、两端均配置。支持按用途要求部署或要求关闭。报告区分接口声明、具备认证条件的物理口和逐口例外，并保留历史报告原有判定。Go 模型的 `WiredDeployment.GlobalEnabled` 现为可空布尔值，未知平台在 JSON 中显示 `null`。

## [0.3.0] - 2026-12-01

- 交换机任一二层接口配置有线 802.1X 认证后，逐口核查同机所有适用端口。报告记录触发接口、全局开关、已证实的互联、显式排除和待核实项。策略支持 `nac.ports.exempt_interfaces`，`explain --interface` 可从 schema 3 的检查报告复查接口。
- Telnet 提供监听与 VTY 范围证据。SNMP 团体 ACL 报告引用实际配置行，版本及其证据在版本规则关闭时仍可复查。
- 巡检、覆盖度和调查共享选中目标与备份回执。报告独立记录合规和完整性，支持从保存的 JSON 按设备及规则复查接口行号、生效参数和豁免。
- 修复 SSH 入口 ACL、NTP 对端源接口、已绑定 WLAN 认证域与管理 AAA 路径的判断。SNMP 自定义禁用团体名在发现和生效策略中遮蔽。
- `survey` 默认只读，按全部适用目标计算共识，保留站点例外。写草案请显式指定 `--draft`。
- 命令复用 netops 帮助、设置、输出格式与退出码。v0.2.x 脚本中的退出码 1（阈值违规）改为 3，3（不完整）改为 1。JSON 数据改从 `.result` 读取。Go 调用方需实现 `Extractor.Facets`，调查样本需提供覆盖度，`survey.Build` 返回参数校验错误。

## [0.2.3] - 2026-12-01

- 更新已发布的 Go 模块依赖，最低 Go 版本为 1.26.0。

## [0.2.2] - 2026-12-01

- 用户中断检查时，CLI 恢复终端并返回退出码 130。

## v0.2.1（2026-12-01）

- 全量检查发现缺失的清单记录时返回退出码 3，并保留报告和来源计数。前台查询抑制回车回显。

## [0.2.0] - 2026-12-01

- 新增共享设置管理命令及显式跳过设置的选项。
- 按备份清单读取配置，报告选中、可用、缺失、无效和冲突数量。

## [0.1.0] - 2026-11-20

### Added

- 厂商无关管理面模型 `Posture` 与 `Extractor` 端口；维度覆盖度驱动检查跳过。
- 提取器：H3C Comware（含无线 AC）与 Cisco NX-OS 全维度；Cisco IOS/IOS-XE 与 Centec 全维度；Hillstone、PAN-OS、Radware Alteon 管理面子集。
- 检查目录：AAA（远端优先、本地兜底、命令授权、计费、服务器与主备、共享密钥）、syslog、NTP、时区、SNMP、VTY/Console、服务、SSH ACL、本地账户、802.1X、接口；Comware 与 NX-OS 最佳实践文本规则。
- 策略：分层作用域、enable/disable glob、类型化参数、设备变量与查表、带到期日的豁免、自定义文本规则。
- 自举：按全局/地区/站点统计分布、求共识、起草策略。
- 配置按 `$BASELINE_CONFIG` → `./baseline.yml` → `~/.gatework/baseline.yml` 发现；`policy` 可为路径或内联文档。
- CLI 帮助、参数说明与用法错误全部中文；移除 shell 补全子命令。
- CLI：`check`（table/json/matrix、`--fail-on`）、`coverage`、`survey`、`explain`、`checks`。
