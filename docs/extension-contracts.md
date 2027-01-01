# Jev、EDR、DuckDB 与通知提供商扩展契约（规划）

本页描述 `schema/extensions-v1/` 的规划性扩展契约。它位于 CRP v1 之外，
不会改变当前 CheeseWAF 的三条目归档解析器，也不会把规划示例变成可安装包。

## 统一边界

- 所有扩展都由控制面异步激活并以 `observe` 起步；Jev/EDR 使用 sidecar，DuckDB 使用
  一次性分析作业。
- 扩展只输出 `risk-hint/v1` 或 `analysis-record/v1`，`direct_actions` 永远为空。
- CheeseWAF 核心保留最终授权、策略编译、Canary、阻断和留观状态机的决定权。
- 输入只能是固定 schema 的脱敏数据；不允许原始请求体、Cookie、Authorization、
  Token、密钥或管理员会话。
- 扩展失败、超时、额度耗尽或版本过期时只能保持 last-known-good，并记录审计。
- 输出由 CheeseWAF 宿主在核心校验完成后统一签章；插件不持有宿主私钥。`integrity` 使用
  `cheesewaf-extension-output-attestation-v1` 域分离，签名输入按
  `domain + "\n" + payload_sha256 + "\n" + key_id + "\n" + signed_at` 组成。
  各字段用单个 LF 分隔，末尾不加 LF。载荷不含 integrity，摘要为小写 SHA-256 十六进制，时间为 UTC 整秒。
  签名使用纯 ML-DSA-65，空上下文，不再额外预哈希。验收失败时丢弃输出并记录审计。
- 消息 schema 固定在 `risk-hint/v1`、`waf-security-event/v1`、
  `analysis-record/v1` 和 `audit-parquet/v1`；示例 fixture 仅用于门禁，不能当作
  线上传输或签名密钥。

## Jev

`hosted-api` 是完整版 Jev：provider 固定为 Typesafe，通过控制面 broker 获取一次性
短租约调用在线 API。descriptor 固定绑定 `official-jev-typesafe-online-1.0.0`、
`jev-typesafe-advisor`、`official/jev`、Typesafe provider 和唯一 API target，并限制
请求数、字节数和租约 TTL。超时、额度耗尽或在线 API 不可用时不产生新 hint，也不切换到
本地模型；CheeseWAF 继续执行独立于 Jev 的本地 WAF 策略。

`local-lite` 是明确的小版本变体：provider 为 `typesafe-jev-lite`，绑定本地模型引用，
默认 `network.mode=deny`，不请求 Socket Lease，并使用与 hosted Jev 不同的固定身份。
只有显式启用 Jev Lite 才会执行本地版本；它不是完整版的离线回退。两种部署共用
`risk-hint/v1` 输出，hint 必须携带策略代次、TTL 和证据引用，过期或跨代 hint 由核心拒绝。

`risk-hint/v1` 的宿主签章算法固定为 ML-DSA-65；hint 只提供建议处置，不能直接触发 ACL、
挑战或封禁。示例中的签名值是格式占位，不是有效签名。运行时必须先完成插件身份、
schema、租户/站点范围、策略代次和 TTL 校验，再由控制面使用宿主密钥签章；消费方必须
验签并把 `key_id` 绑定到控制面信任存储和有效期/撤销状态。schema 门禁只验证字段和
规范化 payload 摘要，不构成密码学验签。

## EDR

实验性关联器的[描述文件](../examples/extensions/edr-waf-correlation/descriptor.json)
对应 `edr-waf-correlation` 的 `1.1.0` 版本。它只接收脱敏的 WAF、认证、挑战、
限速和源站事件，不读取主机进程、文件、网络包或原始请求。它输出风险提示草稿，
由宿主校验和签章。`review` 和 `contain` 都是建议，不会触发封禁、隔离或 ACL 变更。

CheeseWAF v0.4.7 的 Linux 发行包包含 `experimental/cheesewaf-edr-sidecar`，
安装脚本不会自动安装或启动它。解压后运行
`./experimental/cheesewaf-edr-sidecar --describe` 即可核对协议、版本和规则。
实际运行时，宿主通过 fd 3 向侧车发送事件，通过 fd 4 接收风险提示草稿。
普通代理不会自动向侧车转发流量，商店中的描述文件也不会启动侧车。

完整的 `waf-security-event/v1` 事件须在 `evidence_refs` 中提供 1 至 64 个不重复的
证据引用。EDR 提示草稿最多保留触发事件中的 8 个引用。
关联器按租户、站点和主体哈希分组。宿主通过配置传入 `policy_epoch`，不在事件中添加
该字段。策略代次更新后，旧代次的事件和提示抑制状态不再沿用。同组同代次的
`event_id` 在保留窗口内只计一次，聚合事件的 `count` 不会折算成多次独立命中。

[扩展策略](../policy/extension-contracts.json) 中的 `edr.identity.correlation_rules`
按 CheeseWAF 侧车 `--describe` 的顺序列出六条规则。除 `auth-burst`、`challenge-bypass`、
`multi-route-probe` 和 `rate-limit-origin` 外，1.1.0 新增两条规则，均使用五分钟窗口：

- `multi-family-attack-burst`：WAF 命中同时涉及 `injection` 和 `protocol` 两类。
- `exploit-challenge-loop`：至少三次 WAF 命中和两次挑战失败。

规则名只用于策略核对，不是 `metadata.rule_family` 的取值。消息仍使用原来的
`waf-security-event/v1` 和 `risk-hint/v1`；此处不分发插件二进制或改变 CRP v1。

WAF 事件必须经 CheeseWAF 核心认证的内部事件通道传输，并在传输元数据中绑定来源
实例、租户和站点。`waf-security-event/v1` 携带 `tenant_ref`、`source_instance_ref`、
`stream_ref` 和正整数 `sequence`；宿主必须把它们与 mTLS 对端身份及授权站点范围逐项比对，
按来源实例和 stream 检查单调序号，先按 event ID/sequence 幂等去重，并审计序号缺口以便
对账。JSON 字段本身不能证明生产者身份，也不能替代传输层认证。EDR 不读取主机进程或文件，
不能写 ACL、封禁客户端或驱动留观状态转换。

## DuckDB

DuckDB 扩展是 `host-provided` 的异步 one-shot 分析作业，不是常驻 sidecar/CLI：

- 只读取 CheeseWAF 受信审计导出器异步生成的脱敏 Parquet 快照；运行器必须在 DuckDB 打开文件前
  验证清单签名、信任根/撤销状态、每个文件的实际 SHA-256 与大小，并核对租户/站点范围、行数、
  schema 和时间窗。`audit-parquet/v1` 清单绑定固定列集、UTC 时间窗、zstd 压缩和 opaque file refs；
  不接受用户上传或其他不受信写入者生成的 Parquet 文件；
- Parquet 行只暴露 `occurred_at`、`event_type`、`tenant_ref`、`site_ref`、`route_ref`、
  `subject_hash`、`severity`、`evidence_refs`、`count`，不包含原始 URL、请求体、Cookie、
  Authorization、Token 或任意扩展列；
- 插件包只携带签名审查过的参数化模板 `duckdb-template:security-summary-v1`；运行器预注册
  `audit_events` 只读关系，不执行任意插件/用户 SQL，也不允许多语句、`ATTACH`、`COPY`、
  `INSTALL`、`LOAD` 或未经核准的 DuckDB 扩展；
- 宿主必须用独立 OS 沙箱执行，快照只读挂载，临时目录隔离且有配额，网络和其他宿主路径
  均拒绝。DuckDB 配置关闭外部访问及扩展安装/自动加载，并只允许 manifest 引用解析出的
  快照文件路径；这些设置是纵深防御，不能替代 OS 隔离；
- v1 执行预算固定为输入 100 MiB、30 秒 wall time、1 个 DuckDB 线程、768 MiB DuckDB
  内存上限、1 GiB 进程内存/1 CPU/64 PIDs、512 MiB 临时空间、单作业并行，最多 10,000
  条输出行和 1 MiB 输出；监督进程负责超时终止与资源回收；
- CRP 不携带 DuckDB 可执行文件、动态库、容器镜像或生产密钥；宿主版本范围必须登记；
- 不进入请求热路径，不写 PG、native-raft 或 Redis，不创建持久 DuckDB 数据库，不共享可写
  数据库文件，不开放监听端口；唯一输出为 `analysis-record/v1`。记录绑定输入 manifest
  的紧凑排序 JSON 摘要、模板引用与文件摘要、DuckDB 版本和执行 profile 摘要；
  记录时间窗必须位于输入快照时间窗内。`contain`、`isolate` 等 recommendation 只是分析标签，
  不能转成 `risk-hint`、ACL、挑战、封禁或策略更新；核心只校验并审计结果，不允许 DuckDB
  直接改变 WAF 策略或产出候选快照。

`examples/extensions/duckdb-analysis/security-summary.sql` 是未发布的模板样例。仓库门禁只
校验固定文件摘要、分析时间窗和记录字段之间的绑定，不证明清单/输出签名已验、Parquet 文件已
读取校验、模板已签名审查、沙箱已执行或结果真实；这些能力仍需由 CheeseWAF 发布与作业监督实现。

DuckDB 是嵌入式引擎，没有进程内权限边界；SQL 能访问文件、网络和扩展。因此不能把只读
连接或 `network.mode=deny` 声明当作沙箱。规划参考 DuckDB 的
[安全模型](https://duckdb.org/security) 和
[Securing DuckDB 指南](https://duckdb.org/docs/current/operations_manual/securing_duckdb/overview)。

## 通知提供商包（规划）

`crp.cheesewaf.io/notifier/v1` 是与扩展 descriptor 分开的纯契约。它只描述核心通知器
如何把告警投递到某个目的地，不是可执行 sidecar，也不能被 CRP v1 安装。

- 结构定义在 `schema/extensions-v1/notifier-provider.schema.json`：必填字段为
  `provider_id`、`type`、`version`、`namespace`、`source`、`source_root`、
  `config_schema`、`secret_fields`、`endpoint_templates`、`capabilities` 和
  `publication`。所有对象都使用 `additionalProperties: false`，字符串、数组和模板大小
  都有上限。
- 允许的 `type` 固定为 `webhook`、`dingtalk`、`feishu`、`wecom`、`telegram`、
  `email`、`datadog`、`grafana`、`flashcat` 和 `nightingale`。
- provider pack 没有可执行文件、容器镜像、WASM 或进程内模块，也没有自己的网络栈。
  `endpoint_templates` 只能声明 `https://` 目标，`egress_owner` 固定为
  `cheesewaf-core`；模板变量只能引用 `config_schema.fields` 或 `secret_fields`
  中已声明的名字。
- `secret_fields` 只是凭据的引用名（以 `_ref` 结尾），不是凭据值。Token、Webhook
  明文、密钥、Cookie 和管理员会话都不允许进入 pack；实际值由 CheeseWAF 核心配置或
  秘密存储提供。
- sidecar descriptor 与它不是一个东西。当前 v1 sidecar 只允许 `observe`、
  `candidate_snapshot`、`hint`、`health`，`egress` 固定为 `deny`，没有 `notify`
  能力。因此通知发送只能由 core notifier 统一完成：出站目标、超时、重试、私网策略和
  审计都由核心持有，插件拿不到出站通道。
- 策略文件 `policy/notifier-providers.json` 固定 `status=planned`、
  `installable=false`、`executable=false`、`runtime_capability_grant=false`，并登记
  核心 `notifiers` 配置字段。
- `examples/extensions/notifier-provider.json` 是 Feishu 的契约样例，只用于校验字段
  和边界，不是可安装包，也不代表飞书适配器已经实现。
- `examples/extensions/notifier-providers/` 是 descriptor-only pack 目录：`dingtalk`、
  `feishu`、`email`、`datadog`、`grafana`、`flashcat`、`nightingale`。每个 pack 都固定
  `status=planned`、`installable=false`、`crp_binding=descriptor-only`，模板只允许
  `https://`，凭据只写 `*_ref` 引用名。自建实例类（Grafana、Nightingale）用 `endpoint`
  字段声明主机，云服务类（Datadog、Flashcat）的模板固定厂商 HTTPS 主机。
- v1alpha1 sidecar descriptor 契约位于
  `schema/extensions-v1/notification-sidecar.schema.json`，样例为
  `examples/extensions/notification-sidecar.json`。它只允许 `notification` 扩展类和
  `notify.send`/`health` 能力，`egress.mode` 固定为 `brokered`，`installable` 固定为
  `false`；端点 allowlist、秘密引用、重试、限流和审计仍由宿主持有。当前 v1 CRP
  descriptor 不能声明该能力，也不能把 v1alpha1 descriptor 当作 CRP 归档安装。

当前限制：没有运行时加载器，没有 CRP 绑定，也没有 catalog/OTA 条目。在核心补齐
provider 适配、秘密存储和投递审计之前，不能把通知 provider 描述成可用能力。

## 交付状态

当前文件、策略和示例都是 `planned`、`descriptor-only`，未接入真实 Typesafe 客户端、
EDR 留观运行时、DuckDB 安装器或热加载。上线前仍需在 CheeseWAF 阶段看板补齐统一耐久审计、
租约/撤销、离线导入、兼容矩阵、回滚和生产接线证据。DuckDB 清单验签、文件内容验证、
SQL 模板审查、OS 沙箱及预算强制也尚未实现；宿主签章的真实私钥托管、验签、轮换和吊销
同样仍需由 CheeseWAF 运行时实现，schema 门禁不能证明运行时隔离或密码学验签已经生效。
通知 provider 包也仍停留在契约层：provider pack 的运行时加载、凭据引用解析、模板变量
替换和投递审计都不由本仓库交付，示例不能作为安装或运行证据。具体投递适配是否可用，
以 CheeseWAF 的阶段验收为准。
