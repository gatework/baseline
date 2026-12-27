# 设备基线判定与离线验收

## 一、判定原则

巡检要能回答三个问题。该规则适用于哪些对象，证据能证明什么，哪些偏差仍需处理。读取 JSON 时先核对 `gatework.operation.v2` 的 `operation`、`result_version` 和 `status`，再查看报告中每台设备的 `verification.complete`、`rules`、`results` 和 `objects`。有线准入的逐口证据另见 `port_access.ports`。

设备可以同时存在已确认的违规和证据缺口。例如登录列表明确包含 `none`，但命令授权列表无法解析。此时保留登录违规，检查状态为 `fail`，完整性为 `false`。只看到配置文件中的声明，无法证明服务可达、命令授权实际生效或端口已经完成认证。

## 二、规则、豁免与迁移

| 场景 | 实际判定 | 复核方法 |
| --- | --- | --- |
| PAN-OS 的 `ntp.auth` | 按主、备槽位关联地址和认证语句，顺序不影响关联。所有已配置地址的槽位都启用认证时，汇总标志才成立。未配置地址的槽位不参与。 | 检查 `ntp:auth/slot:primary` 和 `ntp:auth/slot:secondary`。未知或冲突模式使 `ntp_auth` 证据不完整。使用全局开关的平台保留 `ntp:auth`。 |
| `logging.hosts`、`ntp.servers` | `servers` 比较主机。非空 `endpoints` 还比较端口、VRF、显式或继承的来源，即使期望中省略了来源也要证明它为空。 | 来源证据缺失时查看规则的 `missing` 和 `explain` 的 `coverage`。平台缺少来源能力时为 `unsupported`。IOS、NX-OS、Comware 单独的全局 NTP 来源语句缺值只影响 `ntp_source`。 |
| `ntp.source` | 同址不同 VRF 的关联分别判定。无 VRF 时保留既有路径。 | `ntp:source/peer:192.0.2.1/vrf:blue` 与 `ntp:source/peer:192.0.2.1/vrf:red` 可分别通过、失败或豁免。 |
| AAA | 分别记录登录、授权、命令授权与本地兜底。服务器角色、认证服务器与实际访问路径按对象追踪。 | `aaa.login_fallback` 遇到 `aaa_command_authorization` 为 `partial` 时不能给出完整通过结论。未配置命令列表的子项为 `not_applicable`。 |
| `nac.ports`、`iface.*` | 支持单接口豁免。被选中的接口单独保留豁免、字段及证据，剩余问题沿用聚合结果。 | `nac.ports` 的原始端口状态仍可为 `fail`。通过 `explain nac.ports --interface` 查看该接口应用豁免后的判定。 |
| `survey` 的 `snmp.trap_hosts` | 证据完整且 SNMP 未启用时，残留接收器不投票，设备计入 `not_applicable`。 | JSON 中 `eligible = observed + absent + unknown`。`unsupported` 和 `not_applicable` 单列。`mixed` 属于 `observed`，混合值不支持任何候选。 |

PAN-OS 提取器按[厂商命令层级](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-12-1-configure-cli-command-hierarchy)识别认证模式。该检查验证配置的模式，不核验密钥内容或时间同步结果。同一 VRF 内重复且无法区分的对象仍会标记 `duplicate_object`，不能用于证明前一次偏差已恢复。

### 迁移已有策略

检查项 ID 保持不变。先从相同快照生成一份新报告，核对新增对象路径，再调整策略。以前精确匹配 `*/ntp:auth` 或 `*/ntp:source/peer:192.0.2.1` 的豁免不会自动覆盖新子路径。只对已确认的槽位或 VRF 扩展豁免，避免把同地址的其他关联一并豁免。

接口支持带设备前缀的显示路径，也接受报告中的相对编码键，如 `/interface:GigabitEthernet1%2F0%2F1`。旧的 `*/ports:nac`、`*/ports:edge` 仍覆盖整组。有效豁免按声明顺序取首个匹配项。以下示例只豁免实验设备上的一个接口。

```yaml
layers:
  - name: lab
waivers:
  - id: lab-port-1
    scope: [LAB1-10-SW0001]
    checks: [nac.ports, iface.edge]
    subject: "*/interface:GigabitEthernet1/0/1"
    reason: 实验台临时接入
    owner: network-lab
    expires: 2027-01-31
```

固定同一份报告复核目标口和相邻口，确认其他端口仍有独立判定。豁免、对象消失、变为不适用或证据缺失都不能直接证明整改完成。

```sh
baseline report --offline --snapshot "$snapshot" --bundle "$bundle" --json
baseline explain nac.ports --device LAB1-10-SW0001 --interface GigabitEthernet1/0/1 --report "$bundle" --json
baseline explain nac.ports --device LAB1-10-SW0001 --interface GigabitEthernet1/0/2 --report "$bundle" --json
```

`$bundle` 应指向尚未创建的目录。命令输出的是发布回执。核对 `manifest_sha256` 后按 `manifest.json` 的顺序校验各片的字节数和摘要。依次拼接 `report-00000.part` 等文件才能得到完整的报告 JSON。CLI 可直接读取目录。

## 三、可复查的离线验收

在 Baseline 仓库根目录运行以下命令。使用同一工作区中的 NetOps 源码时，确认 `go env GOWORK` 指向包含两个模块的工作区。脚本依赖 Python 3 和已缓存的 Go 模块，创建临时 Gatework 环境，退出时清理。它只使用项目合成配置和文档地址，不发起设备连接。

```sh
export GOMAXPROCS=3
go test -count=1 . ./check ./vendors/... ./policy ./survey ./report ./internal/workflow
go test -count=1 ./internal/cli -run 'TestExplainPolicyEvidence|TestLargeBundleReplay|TestExplainSavedWiredInterface'
(cd ../netops && go test -race -count=1 ./store/snapshot)
python3 scripts/verify-fleet.py --devices 1000 --concurrency 8
```

以下保留首轮改造的对照数据。当前导入上限为 16 个任务，原始读取预算为 64 MiB，复验和问题身份变化见[原子操作说明](atomic-review.md)。

首轮使用 macOS、Go 1.27.5、每个 CLI 进程 `GOMAXPROCS=3`，巡检并行度为 3。设备来自同一个 Comware 样例，每台有 48 个不同的物理口。脚本核对每台的快照 ID、配置摘要、完整性以及 48 个端口名，并验证末台设备的报告回放和 8 个独立进程的快照问答。

首轮 NetOps 将配置导入从逐台串行处理改为最多 4 个任务并行。每个任务独立读取和持久化一台设备，协调线程按目录顺序汇总回执和错误，再发布清单。设备归档锁、摘要校验及同步落盘步骤保持不变。个别归档冲突会保留已有版本并返回错误，其他设备可独立更新。整体导入没有跨设备回滚保证。

| 测量项 | 串行导入版 | 4 路导入版，最后一轮 | 最后一轮单进程峰值 RSS |
| --- | ---: | ---: | ---: |
| 1,000 台首次导入 | 90.52 秒 | 43.01 秒 | 31.12 MiB |
| `clock.timezone` 和 `ntp.servers` 两项检查 | 1.98 秒 | 3.92 秒 | 96.44 MiB |
| 55 项检查及分片报告发布 | 7.92 秒 | 11.95 秒 | 333.23 MiB |
| 从报告解释末台设备的一个端口 | 6.77 秒 | 3.37 秒 | 68.72 MiB |
| 8 个并发快照问答的总耗时 | 0.51 秒 | 0.18 秒 | 33.83 MiB |

最后一轮的完整报告共 71,691,960 字节，分为 9 片，标准输出回执为 951 字节。8 次快照问答的中位耗时为 0.131 秒，最慢为 0.165 秒。峰值内存统计单个 CLI 进程，排除编译和 Python 验证。并发一栏取各进程峰值的最大值。

两轮使用相同规模的合成数据和独立空目录。实测导入耗时减少约 52.5%。机器同时有其他构建、测试及磁盘活动，双规则检查和全量报告在最后一轮反而耗时更长。数据只描述这两次观测，不能据此估算多厂商生产环境、真实采集或 MCP 请求的延迟。
