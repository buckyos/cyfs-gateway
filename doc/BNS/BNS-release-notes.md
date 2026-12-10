# BNS 发布说明

## buckyos Issue #823：DID resolver 回答历史版本查询

`/1.0/identifiers` 的 `versionId`（exact）和 `versionTime`（closest，严格早于）不再返回 501，
改为从当前版本沿 `previous_version` 往回选版本，回答带 `selectedVersion` 和 `boundaryConfirmed`。
撤销标记和 lineage 起点之前的版本不算已发布。设备槽位的设备文档和父 Zone 文档按同一时间点取，
父 Owner 取当前版本，owner `valid_iat` 和 `min_document_iat` 盖住的旧设备文档查不到；
三份文档的版本写在 `slotVersions`。用途是给设备换过密钥后，按签名时间验证旧消息。
只读查询，不改存储，不需要迁移；旧客户端不发版本查询，不受影响。

## SN-Business Issue #48：设备类型映射和解析诊断

HTTP resolver 只在显式 `type=device` 时映射父 Zone 的设备槽位。`type=zone` 不再把设备正文当作 Zone 返回，
缺省查询也不触发父设备槽映射；独立登记名字的唯一 active 类型仍可作为缺省类型。
已登记独立子名字仍优先于父设备槽，既有设备、Zone 和 owner 的签名及关联校验保持有效。
缺省类型按当前 active 类型集合选择：唯一类型直接选择，多类型含 zone 时选 zone 并警告，
多类型无默认时返回 `400 ambiguousDocType`，不再固定查询 zone。
确定性的类型、身份、签名、Registry owner 不一致，以及正文解析或 hash 错误返回 `invalid` 和原因，
不发布错误正文，不把它们当成网络故障。直查路径与父设备槽映射执行相同的拒绝原则。

current metadata 使用文档 `iat` 与编码文档 hash；BNS 登记版本仅作 `registryVersion`。
未支持的 `versionId` / `versionTime` 明确返回 501，不再静默回答 current。
RTCP 在 device、zone 两次解析均失败时保留两段原因，仍拒绝 invalid / revoked 身份，
仍要求 AuthorityCurrent 本轮权威证据；不放宽缓存或 DNS bootstrap 策略。

Relay 的 `device.json` 由 SN-Business 的资产更新和 `security-update` 流程另行补齐。
真实 keep-tunnel 和公网 HTTPS 验收由 issue 发起者在资产推送完成后执行。
这些协议修正不单独证明现场的首个 device 查询已恢复；历史参数修正也不是 current 查询类型冲突的直接原因。
独立控制通道与 TrustedSnapshot/后台确认属于单独跟踪的机制边界，本 PR 不宣称 Relay 回流问题已经闭环。

## Issue #185：移除写路径中的全局名称扫描（新测试链）

注册、设置 owner 和转让只校验本名字的 owner 路径；显式 BNS owner 直接使用目标
authority set。其它名字的过期或释放不再阻塞无关用户，相关 Gas 不再随全局名称数增长。

Authority 更新用当前 lineage 已保存的非零认证密钥计数代替反向引用全表扫描：
一旦计数大于零，后续更新必须留下当前有效的认证 key，即使没有引用者也不能清空。
密钥轮换应原子地撤销旧 key 并添加新 key。旧 key 自然过期不会重置这一保护，但
仍可能导致实际授权不可用；本次没有新增恢复流程。独立 `updateAuthorityKeys` 入口
补齐 32 项批量上限，与原子入口一致。

暂不设置历史 KID 总量限制；root 重算仍为 O(K)，这是保留的已知长期 Gas 风险。
待目标链确定后，结合其交易/区块限制和边界测试另行处理。

存储布局、外部 ABI、事件及 authorityRoot 编码不变。计划在新测试链重新部署，
不操作现有主网合约。bns_dv、Backend/SN 无需协议代码修改；切换新链仍需更新链和
proxy 地址配置，并从新部署起建立索引。

## Beta 2.2：DID Resolver 文档版本语义修正

本次为 breaking change：BNS HTTP DID Resolver 的 `buckyos.documentVersion` 改为当前发布
文档的 `iat`，`didDocumentMetadata.versionId` 为同一值的字符串形式，与 name-client、
system-config 和 SN Resolver 一致。iat 统一通过 `name_client::document_iat` 提取（缺 `iat`
时可从 `exp - DEFAULT_EXPIRE_TIME` 推导）；无法取得时省略这两个字段，不回落到登记计数器。

BNS 自增登记号改放在可选字段 `buckyos.registryVersion` 中，为 0 时省略。WebUI 用它显示
登记版本和导航登记历史。旧客户端会忽略此未知字段，因此 bns-server 可以单独先发布，
无需与 buckyos-base 锁步升级。

bns-client 写路径 receipt 的 `document_version` 及 `STALE_DOCUMENT_VERSION` 检查继续采用
登记号语义，登记历史 API 的版本参数也保持不变。

### 升级操作与一次性影响

- 升级时清理 system-config 中 `resolver/cache/*` 前缀下的旧解析缓存，让后续解析重新填充。
  这是 system-config 的 KV 命名空间。旧 BNS 写入的 `state.document_version` 为登记号，
  无法通过 Zone Resolver 的 `document_version == document_iat` 检查。无需修改 buckyos 代码。
- 通过 `did:bns` 解析的已安装应用，在升级后首次检查时，版本值从登记号变为 iat，可能改变
  安装／升级指纹并提示一次“有更新”。这是本次语义修正的预期一次性影响。
