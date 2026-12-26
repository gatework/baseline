# 配置修复操作手册

从检查报告选择规则和设备，生成逐对象修复计划。计划记录原备份摘要、配置行、策略、命令顺序、验证要求和批次。调查入口是 `baseline capabilities`，显示各库存平台的检查、脚本、自动下发和配置回读能力。每条计划还会校验本机型号、原生声明、豁免及证据完整性。

## 生成与审阅

```sh
baseline check --settings baseline.yml --environment lab --snapshot "$SNAPSHOT" --json > report.json
baseline change --plan --settings baseline.yml --environment lab --snapshot "$SNAPSHOT" --report report.json \
  --select site=LAB1 --check ntp.servers -o work/ntp
baseline change --show work/ntp --export work/scripts
```

计划按完整摘要保存在本机私有数据目录。可用 `--output DIR`（`-o`）另存审阅副本。`--export` 将脚本写入新目录。每台有待处理事项的设备都有一份 `review.txt`。有原生命令的阶段另存为独立的 `.cli` 文件，先进入说明中的配置视图，完成本阶段验证，再执行下一份。计划正文和 JSON 输出保留原始规则 ID、资源和回退条件。状态 `ready` 表示已达到生成和排期条件，`manual` 表示可审阅原生脚本，`blocked` 的原因说明待补采、待确认或待适配的内容。

若计划只有人工阶段，已确认的 `change --apply` 会留下未完成的执行 ID。操作员完成审阅的人工步骤后，用 `change --verify <attempt>` 回读该次执行的设备和业务证据。

通过 `--targets targets.json` 指定备份之外的运维决策。第一层键为清单中的准确设备 ID，第二层为检查项。以下示例确认站点时间源，并为某一条团体声明指定已经批准的监控源、ACL 和凭据版本。

```json
{
  "192.0.2.11": {
    "ntp.servers": {"approved": true},
    "snmp.community_acl": {
      "subjects": {
        "line-38": {
          "approved": true,
          "acl": "2000",
          "management_source": "192.0.2.10",
          "credential_ref": "campus-read@v2",
          "previous_credential_ref": "campus-old@v1"
        }
      }
    }
  }
}
```

确认站点目标前，核对生效策略中的主备服务器。办公网准入使用同机部署证据、接口角色、互联及聚合关系。可在 `nac.ports` 的目标中指定 `domain` 和 `approved`，或按 `subjects` 限定单口。已经豁免、互联或用途未确定的端口保留相应结论。

## 接入业务验证

`GATEWORK_BASELINE_PROBE` 指向运维方维护的验证程序绝对路径。程序及其所在目录须由可信用户管理。程序从标准输入读取单个 JSON 请求，包含 `plan`、`device`、`phase`、`before` 和 `observed`。针对单阶段的请求还包含 `stage_name`、`subject`、`port`、`verify` 和 `targets`。校验本次设备和证据后，程序以退出码 0 和单个 JSON 对象 `{"ok":true}` 表示通过。验证失败、证据过期或超时均会截停后续批次。验证程序可从自己的受限配置中取得监控或认证服务的访问凭据。

| phase | 应取得的证据 |
|---|---|
| prepare_persistence、stage_owned、save_owned | 当前设备、运行与启动配置的差异及待提交修改归属。整机保存须确认只包含本次批准的改动。 |
| prepare | 对应服务基线、独立测试入口可用。收紧管理访问前验证应急登录和授权管理源。 |
| verify | 对照 verify 和 targets。从监控源验证 SNMP 轮询，在新 SSH 会话验证管理权限，核对时间同步、收端日志或试点终端的 RADIUS 认证记录。停用端口单列配置回读。 |
| persisted、recover_owned、restored | 检查持久配置与运行配置一致。生成回退建议前确认当前设备状态仍归属原变更。人工恢复后验证精确还原的配置再解除待核状态。 |

`GATEWORK_BASELINE_SECRETS` 可指向私有版本文件目录，文件名形如 `campus-read@v2`，也可使用键为版本化引用的私有 JSON 文件。文件权限使用 0600。在生成和执行凭据变更计划时指定相同来源。计划与导出的脚本保存引用，执行时在内存中取值。轮换时使用新版本引用并重新生成计划。

## 执行、复验与恢复

每次调用选择一个操作。`--show` 接受计划摘要、导出目录或执行 ID，`--apply` 接受保存在当前环境的完整计划摘要，`--verify` 接受原下发产生的执行 ID。

```sh
baseline change --apply "$REVIEWED_DIGEST" --confirm "$REVIEWED_DIGEST" \
  --settings baseline.yml --inventory devices.yml --json > run.json
execution=$(jq -r '.result.execution_id' run.json)
baseline change --show "$execution"
baseline change --verify "$execution" --settings baseline.yml --inventory devices.yml --json
```

每次下发和复验均生成独立的 `execution_id`。复验回执的 `source_execution_id` 指向原下发记录。使用审阅时记录的完整摘要。执行端检查本机私有计划签发记录、当前授权清单、审批时的 SSH 端口、当前 SSH 主机密钥、设备身份和生效策略。修改环境端口后须重新生成计划。设备范围与批次在计划中已经固定。独立冗余成员可在清单标注 `ha_group` 或 `redundancy_group`。分批下发先试点，再按角色和站点展开。

回执分别记录配置回读、业务验证、持久化和后续待执行设备。普通平台验证成功后保存。原生提交的 ACK 与阶段回读摘要一起落盘，重启后通过持久化探测复核。配置仍满足规则但与阶段回读摘要不同，会保留待核标记。监控端点分阶段迁移时，先添加接收端。执行端随即回读运行配置，核对计划中的地址及端口、VRF 和来源等属性，并执行业务探测。阶段回执分别记录设备应答、配置核对和业务探测结果。只有新增阶段通过，才会移除旧接收端。旧计划仅记录地址、无法核对原生端点属性时，执行前须重新生成计划。部分写入或断线后先运行 `change --verify <attempt>`，检查逐阶段回执。只在当前状态匹配且每个已执行阶段都有可靠反向操作时输出回退建议。再次执行已满足的目标时，复验当前状态。当前配置内容发生变化时需重新生成计划。受支持的采集回显和时间戳差异由配置解析器处理。运行日志和签发记录保存在当前用户的数据目录 `~/.local/share/gatework/environments/NAME/tools/baseline/remediation/`。

执行端在首条变更前预审该设备的全部命令、候选锁操作和持久化步骤。任何阶段未通过，均不开始下发。实际执行仍会逐阶段核对当前配置和授权。只需补做保存时，也须重新预审保存步骤。

## PAN-OS 共享候选配置

自动整改限定 PAN-OS 11.1、11.2、12.1 的受支持补丁版本，要求实时版本与台账一致且 `multi-vsys: off`。每阶段预审 `set`、`delete` 编辑和四个锁动作，再依次获取配置锁、提交锁。设备列表必须在同一行首列显示当前管理员、末列显示本次唯一的完整随机令牌。同一管理员出现多行、令牌重复、格式不符或只匹配令牌片段时，均不能证明归属。投产前须以实际设备回显核对格式。

持锁期间检查候选差异和运行配置摘要，提交前再次验证两把锁。只有收到 `commit_ok` 才记录提交成功。结束后按相反顺序核验并释放仍属本次操作的锁。遇到归属不明、部分编辑或应答丢失，现场核对运行配置、候选差异及残留锁，禁止自动重放编辑或清空共享候选配置。

## 人工整改后的配置复验

基于原报告中的未结问题，用相同策略和较新的备份逐对象复查。即使该平台尚无修复脚本，也可以运行以下命令。

```sh
baseline recheck --report before.json --settings baseline.yml \
  --environment lab --snapshot "$AFTER_SNAPSHOT" --check clock.timezone --json
```

在线复验可将 `--environment lab --snapshot "$AFTER_SNAPSHOT"` 换为 `--collect --inventory inventory.yml`，用原报告范围与授权清单的交集采集运行配置。每条回执记录设备、规则、对象及前后备份摘要。端口聚合问题拆成逐接口回执。`config_resolved` 表示配置复验通过，`still_open` 表示偏离仍在，`waived` 表示当前违规已获豁免。策略改变返回 `policy_changed`，备份缺失、维度不完整或原对象无法定位返回 `insufficient_evidence`。同一对象有多项偏离时，按问题和端点分别销项。旧报告无法区分成员时，用 prior_count、open_count 和 waived_count 显示原始、当前未结和已豁免数量。已退役规则返回 policy_changed，并注明 rule_retired，其余规则继续复验。选择器没有匹配设备时报错，选中设备但没有待办时返回空列表，退出码为 0。业务探测及持久化结果见执行计划回执。

## 为 NTP 和 syslog 指定端点

`ntp.servers` 和 `logging.hosts` 保留 `servers` 地址列表。需要区分同一地址的路由实例、端口或来源时，在相应策略层改用 `endpoints`。例如以下 syslog 策略要求接收端使用指定 VRF 和来源。

```yaml
layers:
  - name: campus-syslog
    checks:
      logging.hosts:
        params:
          endpoints:
            - "192.0.2.20 vrf=ops source=Vlan-interface20 port=5141"
          order: any
          exclusive: false
```

每条端点期望使用 IPv4 地址，省略 VRF 表示默认实例，省略来源表示未显式指定或继承来源，省略端口表示协议默认值。端点修复仅生成可证实的新增关联；需覆盖已有属性、删除关联或无法判断原生模板时，计划记录具体阻塞原因。生成的业务探测请求以完整端点描述作为目标，接收侧应按该描述验证送达或同步。
