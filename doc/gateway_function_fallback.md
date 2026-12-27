# Gateway 纯函数过载保护与业务降级设计

**状态为提案。** 本文中的 `fallback` 配置、熔断器和策略指标均未实现。当前配置解析会拒绝这些新增字段。现有网关继续按[运行时错误分类](../src/components/cyfs-process-chain-wasm/README.md#执行错误与运行指标)返回 HTTP 状态码。

## 目标和职责

为可选的地理信息、排序、路由提示等函数提供显式降级。鉴权、签名验证、额度扣减和风控决策等关键调用保持失败即停止。独立部署的 Gateway 可直接实现这套策略，不依赖 BuckyOS 的用户或应用模型。

| 层次 | 职责 |
| --- | --- |
| `cyfs-process-chain` | 维护调用预算、值快照、`PureFunction` 契约，以及业务错误与执行错误的区别 |
| `cyfs-process-chain-wasm` | 执行准入、调度、超时、燃料和内存限制，记录真实调用结果与占用 |
| `cyfs-gateway-app-lib` | 根据配置选择需要包装的函数，校验策略，管理策略生命周期和结果统计 |
| `cyfs-gateway-lib` | 按协议处理仍向上传播的执行错误，保持 HTTP 前置、后置和 Dispatch 的约定 |
| 产品配置维护者 | 决定哪种业务可用什么默认值继续执行，审核鉴权等关键路径 |

第一阶段复用现有 `PureFunction::invoke_classified` 和 `FunctionErrorKind`。不需要修改插件 ABI、Wasm Runtime、DSL 语法、集合类型或核心执行器。

## 第一阶段建议

### 按注册名配置

同一导出可以同时绑定为强制调用和可选调用。模块级资源组仍约束二者合计的在途和执行数量。以下为拟议配置，不能直接加载到当前版本。

```yaml
function_modules:
  ranking:
    type: wasm
    abi: pc-v1
    file: ./ranking.wasm

functions:
  score_required:
    module: ranking
    export: score
  score_optional:
    module: ranking
    export: score
    fallback:
      on: [resource_rejected, worker_timeout]
      value: 0
```

示例假定 `score` 的正常返回类型为整数，且排序业务允许用 0 表示中性评分。控制配置的人决定是否配置 `fallback`，插件不能自行为自己开启。一个别名的策略会作用于所有调用它的链，关键链只引用受审查的强制别名。

- 省略 `fallback` 时直接注册原始函数，保持现有开销与行为。
- 首版 `on` 是非空且不重复的枚举列表。只接受 `resource_rejected` 和 `worker_timeout`。未知字段、未知条件、缺少 `value` 或重复条件均在配置加载时拒绝。
- 建议先支持静态标量，包括布尔值、i64、有限浮点数和字符串。显式 `false`、0 和空字符串均为有效值。首版拒绝 null、集合、表达式、其他函数和宿主句柄。校验字符串字节数不超过现有纯函数限制。
- pc-v1 没有返回值类型声明，宿主无法从 Wasm 签名推断业务类型。配置发布测试必须覆盖正常返回、降级值和业务拒绝三条路径，避免字符串 `"0"` 和整数 `0` 混用。

### 在函数返回边界做一次决定

建议在 [externals/functions.rs](../src/components/cyfs-gateway-app-lib/src/externals/functions.rs) 创建函数绑定后、注册前按需包装 `PureFunctionRef`。包装器转发 `check_arity`，保留 `invoke` 与 `invoke_classified` 两种调用入口，内部仅执行一次原始调用。可将通用包装器放在同一目录下，避免依赖 Wasm 专用类型。

| 原始结果 | 处理 |
| --- | --- |
| `Success(value)`，包括 false 和 null | 原样返回 |
| `FunctionResult::Error(value)` | 原样交给 DSL 的业务错误分支 |
| `global_concurrency`、`group_inflight`、`group_running`、`group_backlog` | 仅命中 `resource_rejected` 时返回配置值 |
| `worker_timeout` | 仅显式命中同名条件时返回配置值 |
| 其他现有及未来的执行错误 | 保留原错误类型和诊断，按原路径传播 |

策略只匹配宿主错误类型。即使插件错误文本或业务返回值等于某个拒绝码，也不能触发策略。执行器的调用预算和参数快照在包装器之前检查，失败直接退出。取消调用时不再产生降级值。不得重试原函数、重新执行整条链、追加新的队列或提前归还正在计算的任务名额。

命中策略时返回 `FunctionResult::Success(配置值)`，下游表达式继续计算。此时 HTTP 的最终状态由后续链决定。未命中时保留当前 429、503、504 或 500 映射。等到 HTTP Server 收到整条链的执行错误，已无法恢复到原表达式。特别是后置链中，上游可能已处理请求，重放会造成重复副作用。

### 生命周期与观测

与现有注册表一起构建并发布策略。热更新前校验完整配置，构建失败时不替换活动策略。旧执行器保留旧策略及计数，新一代从零开始。删除配置即可回到默认行为。

保留 Runtime 的原始拒绝与耗时。建议在已鉴权的控制端增加独立的可选策略统计，按注册名、有限的稳定原因码汇总，避免把请求内容、用户标识或插件错误文本用作维度。

- `fallback_total` 记录实际返回配置值的次数。`fallback_by_reason` 分解到原始拒绝或超时类型。
- 同一次组内拒绝可以同时增加 Runtime 的 `rejections.group_inflight` 和 Gateway 的 `fallback_total`。二者描述同一调用的不同结果，不能相加作为失败数。
- 超时降级时，Runtime 的 `running` 仍可能非零。需要结合 `execution`、`dropped_before_start` 与 `queue_wait` 分析实际负载。持续降级本身应能触发产品告警。

### 验收条件

1. 原配置无行为变化，关闭 Wasm 特性时不增加对 Wasm 的运行时依赖。
2. 同一导出的两个别名同时过载，强制别名保留错误，可选别名只对配置内的原因返回默认值。两者共享真实的资源上限。
3. 普通调用、嵌套表达式和后置链都只执行原函数一次。失败或降级都只消耗一次已有调用预算。
4. 验证假冒错误文本、业务错误、返回 false、非法 ABI、燃料耗尽、超时后仍在运行和调用方取消。任何未授权的失败都不能变成成功。
5. 热更新、回滚、移除策略和新旧请求交叠时，分别核对原始 Runtime 指标和降级指标。在实际 HTTP 混合流量中复核关键路由不发生隐式放行。

## 后续独立评估

若生产数据表明同一插件长期失效，再评估按策略绑定的熔断与半开探测。区分插件执行失败、排队超时和全局压力，避免系统过载导致所有插件同时熔断。短路调用需要单独计数，因为它并未进入 Runtime。服务级切换后端、缓存回退、重试幂等性和按租户配额另行设计。
