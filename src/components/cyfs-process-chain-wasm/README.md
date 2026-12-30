# Process-chain 纯函数与 Wasm 扩展

纯函数适合做路由选择、参数校验、字段转换和规则计算。脚本显式传入所需的值，函数返回计算结果或业务错误。读取请求、修改集合、选择是否转发等操作由 process-chain 执行。

[官方 Wasm 函数库](../../../cyfs-wasm-libs/README.md)提供 IP 网段分类、稳定灰度分组和采样，包含独立构建、离线包校验、显式注册配置、[网关 HTTP 实测](../../../cyfs-wasm-libs/benches/README.md)和[Inline 与 Worker 高并发对照](../../../cyfs-wasm-libs/benches/execution.md)。

参见 [DSL、Wasm、JS 性能对比](benches/extension_cost/results.md)、[专用 Worker 实测](benches/extension_cost/workers.md)和[真实网关 HTTP 混合负载测试](benches/gateway_mix/results.md)。

[指标采集开销](benches/extension_cost/metrics.md) · [第三方插件开发和校验](sdk/README.md) · [Gateway 降级设计提案，尚未实施](../../../doc/gateway_function_fallback.md)

## 分层

| 层 | 职责 |
| --- | --- |
| [cyfs-process-chain](../cyfs-process-chain/src/function.rs) | 定义 `PureFunction`、`FunctionValue` 和 `FunctionResult`。把函数接到现有命令和表达式中，负责值快照和可选的[执行预算](../cyfs-process-chain/src/chain/budget.rs)。 |
| [cyfs-process-chain-wasm](src/lib.rs) | 用 Wasmi 执行 Core Wasm，校验模块、绑定导出、编解码 pc-v1、管理资源。依赖 process-chain 的接口，可脱离网关使用。 |
| [cyfs-gateway-lib](../cyfs-gateway-lib/src/externals.rs) | `ProcessChainExternals` 保存已注册命令和执行限制，同一个配置版本的服务、协议栈和定时器可以共享它。 |
| [cyfs-gateway-app-lib](../cyfs-gateway-app-lib/src/externals/mod.rs) | 启动、重载和离线调试共用构建流程。公开的 `build_externals_from_raw_config` 返回注册表，网关同时保留指标句柄。JS 和纯函数分别加载，两个网关通过可选的 `wasm` feature 引入 Wasm 后端。 |
| [Rust 插件 SDK](sdk/src/lib.rs) | 在独立的 Cargo 工作区构建 wasm32 插件，仅需 Serde 和 MessagePack，不依赖网关或 BuckyOS。 |

`FunctionValue` 只用于函数边界。DSL 继续使用 `CollectionValue`，持久化格式不变。其他语言可直接实现 pc-v1，其他运行时也可以实现 `PureFunction`。原生 Rust 实现须自行遵守纯函数约定，Wasm 的资源限制仅适用于 Wasm 后端。

## 跑通示例

从仓库根目录运行。网关本身使用本机工具链，只有编译 [示例插件](sdk/examples/routing.rs) 需要 wasm32 目标。

```sh
cd src
rustup target add wasm32-unknown-unknown
module=components/cyfs-process-chain-wasm
demo=$(mktemp -d)
cp "$module/examples/gateway.yaml" "$module/examples/request.json" "$demo/"
cargo build --manifest-path "$module/sdk/Cargo.toml" --target-dir "$demo/build" \
  --release --example routing --target wasm32-unknown-unknown
cp "$demo/build/wasm32-unknown-unknown/release/examples/routing.wasm" "$demo/"
cargo run -p cyfs_gateway --features wasm -- debug \
  --config_file "$demo/gateway.yaml" --req_file "$demo/request.json" --repeat 2
```

[示例配置](examples/gateway.yaml) 从同一个模块绑定两个导出。`is_read` 判断请求方法，`choose_pool` 计算路由。在 [请求文件](examples/request.json) 中修改 `input.REQ` 即可观察不同分支。

| 方法 | 主机 | 路径 | `control_result.value` |
| --- | --- | --- | --- |
| GET | shop.example.org | /api/items | `api` |
| HEAD | shop.example.org | /cart | `web` |
| POST | shop.example.org | /api/items | `write` |
| GET | shop.example.org | bad | `invalid_path` |
| GET | outside.example.com | /api/items | `web` |

## 网关配置

使用 `cargo build -p cyfs_gateway --features wasm` 或 `cargo build -p web3_gateway --features wasm`。默认构建的两个网关均不链接 Wasm 后端。未启用 feature 时仍可使用 `js_externals` 和 `execution_budget`。若配置了 `function_modules`、`functions`、`function_concurrency`、`function_worker_threads` 或 `function_resource_groups`，网关会提示启用 Wasm。

```yaml
execution_budget:
  max_function_calls: 64
function_concurrency: 4
function_worker_threads: 2  # 可选，未分组且省略时使用 Tokio 阻塞线程池
function_modules:
  routing:
    type: wasm
    abi: pc-v1
    file: ./routing.wasm
    limits:
      memory_bytes: 4194304
      fuel: 1000000
      input_bytes: 65536
      output_bytes: 65536
      worker_timeout_ms: 1000

functions:
  route:
    module: routing
    export: choose_pool
  is_read:
    module: routing
    export: is_read
    execution: inline
```

- `function_modules` 声明模块文件和资源上限。文件路径按网关配置的基目录解析。每次加载配置时按模块 ID 编译一次，同一模块的多个导出共享编译结果。
- `functions` 只把显式列出的导出注册为命令，名称可以与导出名不同。名称以 ASCII 字母或下划线开头，后续允许字母、数字、下划线、连字符和点。不能与内置命令、网关命令或已注册的 JS 命令重名。
- `execution` 按函数选择，默认 `worker`。示例仅为可信的短函数 `is_read` 显式开启 `inline`。启用资源组后也可选择 `inline_or_worker`。第三方插件建议保留默认值。
- `function_worker_threads` 控制专用 Worker 池大小，包括接收回退任务的线程。设置后会在加载时建立专用线程池，同一运行时的所有模块和别名共用。上例允许总共 4 个调用在途，其中最多 2 个 Worker 同时计算。只有 Worker 调用时，2 个计算、2 个排队后，第 5 个调用立即被拒绝。`inline` 占用同一并发额度，直接在调用线程执行。启用资源组时，即使省略线程数也会创建专用池。
- 模块、ABI、导出签名和限制在加载时校验。更新文件后需触发网关配置重载。已链接的调用持有原模块引用，不会在一次计算中途替换模块。
- 同一份配置可同时包含 `js_externals` 和 `functions`。注册表会在加载前检查两者与网关命令之间的重名，加载全部成功才交给调用方。仍支持 Rust 类型别名 `JsExternalsManager` 和 `JsExternalsManagerRef`。

### 资源组与公平调度

按应用或信任边界分组。同一组内的所有模块、导出和别名共享额度，注册多个别名不会增加份额。组名由宿主在模块加载时绑定，函数参数不能改变归属。

```yaml
function_concurrency: 8
function_worker_threads: 2
function_resource_groups:
  builtin: { max_inflight: 4, max_running: 2, weight: 4 }
  shop:    { max_inflight: 3, max_running: 1, weight: 2 }
  default: { max_inflight: 1, max_running: 1, weight: 1 }
function_modules:
  routing:  { type: wasm, abi: pc-v1, file: ./routing.wasm, resource_group: builtin }
  pricing:  { type: wasm, abi: pc-v1, file: ./pricing.wasm, resource_group: shop }
  coupons:  { type: wasm, abi: pc-v1, file: ./coupons.wasm, resource_group: shop }
  language: { type: wasm, abi: pc-v1, file: ./language.wasm }
functions:
  route:  { module: routing, export: choose_pool }
  is_read: { module: routing, export: is_read, execution: inline_or_worker }
  price:  { module: pricing, export: price }
  coupon: { module: coupons, export: check }
  locale: { module: language, export: select_language }
```

| 参数 | 范围 | 行为 |
| --- | --- | --- |
| `max_inflight` | 必填，1 至 `function_concurrency` | 组内所有在途调用，含排队和执行。组或全局达到上限时立即拒绝 |
| `max_running` | 必填，1 至本组 `max_inflight` | 同时执行的调用数，包括 Inline。Worker 还受线程池大小约束 |
| `weight` | 1 至 65,535，默认 1 | 多个可运行组都在排队时的相对调度权重 |

例如 `shop` 有 3 个请求时，最多 1 个正在计算、2 个排队，第 4 个直接拒绝。即使 `shop` 先入队，另一个 Worker 也可以执行 `builtin` 或 `default` 的任务。给第三方组设置小于全局容量的上限，可以避免单个组占满全部名额。多个组的上限之和允许超过全局容量，此时仍可能共同占满全局名额。权重无法为尚未获准入队的请求预留资源。

- **启用方式**。省略 `function_resource_groups` 或提供空映射时沿用原路径。非空时所有 Worker 共用一个专用池，省略线程数时取 `min(4, function_concurrency)`。加载时拒绝空白组名、未知组、非法额度和未知配置字段。
- **未绑定的模块**。分组模式中使用同一 `default` 组。未显式定义该组时，两个上限均取全局并发上限，权重为 1。建议显式设置 `default` 的上限，防止漏填组名的模块占满资源。
- **队列**。组内按入队顺序取任务，组间使用[平滑加权轮询](src/resource.rs)。每次选择时给有积压且未达运行上限的组加上各自权重，选取累计值最大的组，再从它的累计值中扣除本次参与的总权重。空闲或已满的组保留原值，暂停累计。权重分配的是出队机会，实际 CPU 时间还取决于插件成本。运行中的计算不会被抢占。
- **失败与回收**。超限属于执行错误。取消排队或计算结束时归还名额。调用已开始后，即使调用方超时或取消，运行及在途额度仍保留到实际退出。额度按运行时独立计算，重载期间新旧配置分别生效。

### Inline 准入与排队

| `execution` | 有空闲运行名额且本组队列为空 | 本组运行已满或已有等待任务 |
|---|---|---|
| `worker`（默认） | 提交 Worker | 加入本组队尾 |
| `inline` | 调用线程直接执行 | 立即拒绝，返回 `group_running` 或 `group_backlog` |
| `inline_or_worker` | 调用线程直接执行 | 同一次调用转入本组 Worker 队尾 |

三种模式都先申请组内和全局在途名额，任一耗尽就立即拒绝。上表仅比较已取得在途名额的调用。独立宿主用 `WasmRuntime::with_resource_groups` 和 `WasmExecution::InlineOrWorker`。该模式依赖分组调度器，未配置非空资源组时会在绑定函数时报告错误。和普通 Worker 一样，回退路径需要带计时器的 Tokio 运行时。

在上例中，若 `builtin` 已有两个调用在运行，第三个 `is_read` 会进入本组队列。如果已有一个 `route` 在等待，`is_read` 即便遇到刚释放的运行名额也排在它后面。调度器在同一把锁下检查名额并入队，释放锁后才执行函数或异步等待。回退任务和普通 Worker 任务共用 FIFO 与组间权重。直接执行不消耗 Worker 调度机会，仍占本组运行名额。权重无法保证不同组占用相同的 CPU 时间或有相同的 HTTP 尾延迟。

回退只发生在开始计算之前，沿用同一个调用预算和两个在途名额。Worker 超时从提交开始，包含排队。直接执行仅受燃料、内存等限制。已经执行的调用遇到业务错误、陷阱或超时均不会再次执行。要吸收运行额度用尽时的突发，需要 `max_inflight > max_running` 并且全局仍有空间。排队越深，越需要同时观察延迟和拒绝率。参见 [net 和 rollout 三模式实测](../../../cyfs-wasm-libs/benches/fallback.md)。

### 一次执行的累计预算

配置中绑定了 Wasm 函数时，网关默认允许每个执行器分支累计调用 16 次纯函数。可将 `execution_budget.max_function_calls` 设为非负整数，0 会拒绝所有纯函数调用。仅在可信场景使用字符串 `"unlimited"` 关闭累计次数限制。单次 Wasm 调用的燃料和内存限制始终独立生效。

同一执行器中的所有纯函数、别名、表达式、子 block、跨 chain 调用和 `map` 迭代共享额度。进入纯函数命令时先扣一次，再复制参数。失败也计数。额度耗尽时返回执行错误。普通命令和 JS 外部命令不扣额度。每次新建顶层执行或调用 `fork()` 都获得完整额度，同一请求经过的多个独立 hook 各自计数。

## 在表达式中调用

```text
local read_only=$(call is_read $REQ.method);
eq $read_only true || return --from lib "write";
match-result $(route $REQ.host $REQ.path)
ok(pool)
    return --from lib $pool;
err(reason)
    return --from lib $reason;
end
```

`$(is_read $REQ.method)` 和 `$(call is_read $REQ.method)` 都可用于赋值、比较和嵌套调用。零参数写成 `$(serial)`。对于返回列表或映射的函数，可用 `capture --value data $(my_func ...)` 保留结构，再通过 `$data[0]` 等表达式取值。

- 成功返回 `false` 仍是命令执行成功。布尔分支用 `eq $(is_read $REQ.method) true` 显式比较。直接使用命令的 `&&` / `||` 判断执行状态。
- 插件返回业务错误时，`match-result` 的 `err` 分支可以取得错误值。
- 运行时故障包括越界、超时、非法编码和燃料耗尽。它们以执行错误向上传递，不会被转换为 `false` 或正常的业务错误。

## 执行错误与运行指标

在已授权的网关主机上执行 `cyfs_gateway function-metrics` 获取 JSON。查询其他控制端时，先用已有的 `login` 命令登录，再为查询传入相同的 `--server` 地址。命令调用需要鉴权的控制 RPC `get_function_metrics`，Rust 客户端可用 `GatewayControlClient::get_function_metrics()`。不需要额外的监听端口或配置。没有加载 Wasm 运行时时返回 `{"version":1,"wasm":null}`。

### HTTP 行为

HTTP Server 的前置链、后置链均按宿主错误类型返回状态码。响应包含 `Cache-Control: no-store` 和 `X-Cyfs-Function-Error`。普通 HTTP 的 JSON 正文只含稳定错误码，例如 `{"error":"group_inflight"}`。Dispatch 保留原有拒绝响应格式。响应不会包含函数参数、组名、DSL 源码或插件诊断文本。

| HTTP | 错误码 | 含义 |
| --- | --- | --- |
| 429 | `group_inflight` | 资源组的在途名额已用完，包含排队和执行中的调用 |
| 429 | `group_running`、`group_backlog` | Inline 触及组运行上限，或同组已有 Worker 等待，禁止插队 |
| 503 | `global_concurrency` | 全局在途名额已用完 |
| 504 | `worker_timeout` | Worker 等待超时，包含排队和计算时间 |
| 500 | `fuel_exhausted`、`memory_limit`、`guest_trap` | 燃料耗尽、资源增长受限或其他 Wasm 陷阱 |
| 500 | `invalid_input`、`invalid_output`、`call_budget` | 输入快照或编码失败、返回值违反 ABI 或超出执行器调用预算 |
| 500 | `worker_failure`、`runtime` | Worker 故障或其他运行时错误 |

429 表示共享组限额，无法推断某个客户端的独立配额。组内在途检查先于全局检查。网关无法预测何时有空位，不发送固定的 `Retry-After`。尤其是后置链失败时，上游可能已经处理了请求，调用方应根据幂等性决定是否重试。

插件返回的 `FunctionResult::Error` 仍交给 DSL 处理。原有 `invoke` 和 `execute_lib` 保留字符串错误接口，宿主可用 `invoke_classified` 和 `execute_lib_classified` 获取类型。已有纯函数如只实现 `invoke`，外层错误归为 `runtime`。普通 DSL 错误沿用原有行为。

### 快照与统计口径

独立使用时，可以保留 `let metrics = runtime.metrics();` 并按需调用 `metrics.snapshot()`。句柄只持有统计数据。网关返回 `version: 1`，其中 `wasm` 是当前运行时的快照。

- `runtime_id` 在同一进程中区分运行时。成功重建后从零计数，旧执行器继续使用旧运行时。进程重启、ID 改变或 `uptime_ms` 回退时应重建采样基线。需要历史记录时由采集端定期保存。
- `max_inflight`、`worker_threads`、`grouped` 表示全局上限、专用线程数（使用 Tokio 时为 null）和是否启用分组。每个 `groups.<组名>` 带有效的 `limits`，未分组调用计入 `default`。所有组共用同一份 `totals` 汇总。
- `calls` 从进入 Wasm 函数开始计数，包含准入拒绝。调用结束后只计入 `successes`、`business_errors`、`cancelled`、`rejections.<错误码>` 或 `failures.<错误码>` 之一。其中两个错误表分别对应 429/503 和 504/500。执行器预算、DSL 参数快照在进入 Wasm 前检查，失败时不会增加 Wasm 计数。
- `inflight`、`queued`、`running` 是当前持有名额、等待 Worker、实际执行的数量。调用方取消或超时后，已开始执行的任务继续占用名额直到退出。`dropped_before_start` 单独统计入队后未执行的任务，可与取消或超时重叠。
- `inline_fallbacks.group_running` 和 `inline_fallbacks.group_backlog` 分别统计因运行已满和已有等待任务而转入 Worker 的次数。两者同时满足时只计前者。组和全局均提供这两个累计值。回退计入排队计时，和最终成功、取消或失败可以重叠，不增加调用数或拒绝数。单独统计回退比例时应将该模式绑定到独立组，避免普通 Worker 的排队样本混入。
- `queue_wait` 从提交给 Worker 计至开始执行或移出队列，包含排队中取消和过期的任务。Inline 和直接拒绝没有排队样本。`execution` 统计实际工作耗时，包含实例化、编解码和插件运算，也包含执行失败和调用方超时后才完成的工作。两者均不含 HTTP 传输和其他 DSL 逻辑。

两个耗时分布都提供 `count`、`total_ns`、`max_ns` 和累计桶 `buckets`。每个桶计入耗时不超过对应 `bucket_upper_us` 上界的样本。超过最后一档的样本仍计入 `count`。取同一运行时的两次快照，当计数增量大于零时，区间均值（毫秒）为 `Δtotal_ns / Δcount / 1_000_000`。第一个满足 `Δbuckets[i] >= 0.99 × Δcount` 的上界可估算 P99 的上限。若没有命中，P99 超出最后一档。快照独立读取原子计数，在并发更新时各项可能短暂不一致，精确核对请等所有调用结束。

### 排查过载

先比较相邻快照里的拒绝增量。若只有某组的 `group_inflight` 上升，查看该组的 `queued` 和 `running`。若多组同时出现 `global_concurrency`，先查全局名额和线程占用。

再对照两个耗时分布。排队时间上升而执行耗时稳定时，检查 Worker 数、组权重及 `max_running`。执行耗时也在增加时，检查插件的计算量、输入大小和燃料消耗。超时和 `dropped_before_start` 同时上升说明有任务还没开始计算就离开了队列，单纯提高在途上限可能进一步增加等待。

当前 `worker_timeout_ms` 覆盖排队和计算。单独限制开始计算前的等待时间见 [Worker 排队时间预算提案](../../../doc/wasm_worker_queue_budget.md)，该能力尚未实现。

可用[真实网关校验脚本](benches/gateway_mix/README.md)对照 HTTP 返回和控制端增量。

## 嵌入其他 Rust 应用

```rust
use cyfs_process_chain::{FunctionResult, FunctionValue, HookPointEnv};
use cyfs_process_chain_wasm::{WasmLimits, WasmRuntime};

async fn bind(env: &HookPointEnv, bytes: &[u8]) -> Result<FunctionResult, String> {
    let runtime = WasmRuntime::new(4)?;
    let module = runtime.load(bytes, WasmLimits::default())?;
    env.register_pure_function("route", module.function("choose_pool")?)?;
    let is_read = module.function("is_read")?;
    env.register_pure_function("is_read", is_read.clone())?;
    is_read.invoke(vec![FunctionValue::String("GET".into())]).await
}
```

绑定应在链接 process-chain 之前完成。也可以直接调用 `module.function(...)` 返回的函数，省去网关配置和 DSL。若需要专用线程，改用 `WasmRuntime::with_dedicated_workers(4, 2)?`，两个参数依次为在途上限和专用线程数。复制运行时或绑定多个导出不会新建线程池。两种 Worker 路径都需要启用计时器的 Tokio 运行时。

独立应用可以先创建分组运行时，再用 `for_group` 取得共享同一引擎、线程池和额度的加载入口。已加载模块的归属不会随其他模块的加载而改变。

```rust
use cyfs_process_chain_wasm::{WasmLimits, WasmModule, WasmResourceGroup, WasmRuntime};

fn load_shop(pricing: &[u8], coupons: &[u8]) -> Result<(WasmModule, WasmModule), String> {
    let shop = WasmResourceGroup { max_inflight: 3, max_running: 1, weight: 2 };
    let runtime = WasmRuntime::with_resource_groups(8, 2, [("shop".into(), shop)].into())?;
    let group = runtime.for_group("shop")?;
    Ok((
        group.load(pricing, WasmLimits::default())?,
        group.load(coupons, WasmLimits::default())?,
    ))
}
```

独立使用 process-chain 时，默认没有累计次数上限。可在链接前设置策略，也可以通过 `ProcessChainLibExecutor::with_execution_limits` 为单个执行器及其后续 fork 指定策略。

```rust
use cyfs_process_chain::{ExecutionLimits, HookPointEnv};

let env = HookPointEnv::new("routing", Default::default())
    .with_execution_limits(ExecutionLimits { max_function_calls: Some(64) });
```

`ExecutionLimits` 只存策略，实时余额属于 `Context` 中的 `ExecutionBudget`。用 `context.budget().remaining_function_calls()` 查询余额，`None` 表示未计数。直接调用 `PureFunction::invoke` 不经过 DSL 执行上下文，由嵌入方自行管理累计次数。

## 插件协议 pc-v1

模块必须是 Core Wasm，导出一块名为 `memory` 的 wasm32 线性内存。V1 拒绝所有导入和 start 段，插件无法通过导入访问 WASI、时钟、随机数、文件、网络或宿主集合。模块可以有多个业务导出，每个业务导出使用相同的签名。

| 导出 | Wasm 签名 | 约定 |
| --- | --- | --- |
| `pc_alloc` | `(i32) -> i32` | 接收输入字节数，返回一段可写内存的起始偏移 |
| 每个业务函数 | `(i32, i32) -> i64` | 参数依次为输入偏移和长度。返回值的高 32 位为输出偏移，低 32 位为长度。偏移和长度按无符号数解释 |

1. 宿主将按位置排列的参数编码为一个 MessagePack 数组。零参数对应空数组。宿主调用 `pc_alloc`，检查范围并写入编码后的字节。
2. 宿主调用指定导出。插件在内存中生成一个 MessagePack 二元数组，`[true, value]` 表示成功，`[false, value]` 表示业务错误。两种结果中的 `value` 都可以是结构化数据。
3. 宿主校验输出范围和长度，解码为独立值，随后丢弃整个实例。插件可以复用本次调用的输入缓冲区。输出须在函数返回后仍可读，无需导出释放函数。

例如，单参数 `"GET"` 的输入为十六进制 `91 a3 47 45 54`，成功返回布尔值 `false` 的输出为 `92 c3 c2`。若输出起始偏移为 16，函数返回 `0x0000001000000003`。

支持的值为 null、布尔、i64 范围内的整数、有限浮点数、UTF-8 字符串、列表和字符串键的有序映射。宿主把可快照的内存列表和映射逐层复制，拒绝传入请求句柄、外部集合、Set、MultiMap、Any 等。请传 `$REQ.host` 等具体字段。输出拒绝重复键、非字符串键、二进制和扩展类型、非法 UTF-8、非有限数及尾随字节。

### Rust SDK

在目标为 `wasm32-unknown-unknown` 的 `cdylib` 中依赖 [sdk](sdk/Cargo.toml)。[独立模板与校验工具](sdk/README.md)可直接运行。普通 Rust 函数在导出时写出参数名，零参数使用空括号。原有元组函数仍直接填写函数名。

```rust
use cyfs_process_chain_wasm_sdk::export_functions;

fn is_read(method: &str) -> Result<bool, String> {
    Ok(matches!(method, "GET" | "HEAD"))
}

fn version() -> Result<i64, String> {
    Ok(1)
}

export_functions!(is_read(method), version());
```

SDK 以字段名编码返回的结构体，将 `Err(E)` 编码为业务错误，支持字符串及符合 pc-v1 值约定的结构化数据。pc-v1 的 Wasm 签名不携带业务参数类型。SDK 在调用时检查参数数量和类型，失败时返回业务错误 `invalid arguments`。

调用层次浅的插件可按[轻量构建指南](sdk/README.md)显式使用 `sdk/compact.toml`，减小加载到每个新实例的初始线性内存。请按插件验证 64 KiB 栈是否足够。

## 状态与资源边界

同一模块只共享引擎、链接器和已编译的代码。每次调用创建独立的 Store 和 Instance，重新初始化内存、可变全局变量和表。连续调用、并发调用以及陷阱后的调用都走相同路径。V1 不做实例池化。任何后续复用方案都必须保持与全新实例相同的可观察状态。

| 限制 | 默认值 | 生效范围 |
| --- | --- | --- |
| `function_concurrency` | 4 | 同一运行时所有模块的排队和执行总数，范围 1 到 256。满载立即拒绝 |
| `function_worker_threads` | 省略 | 无组时默认使用 Tokio 阻塞池，启用组时默认至多 4 个专用线程。指定时取 1 到 `function_concurrency` 之间的整数 |
| `function_resource_groups` | 空 | 按模块绑定[资源组](#资源组与公平调度)，共享在途和执行上限，组间加权调度 |
| `memory_bytes` | 4 MiB | 每实例线性内存，允许 64 KiB 到 64 MiB。初始内存还须不超过 2 MiB |
| `fuel` | 1,000,000 | 每次调用，包括分配和业务函数，范围 1 到 100,000,000。由 Wasmi 计量，与实际毫秒数无固定换算 |
| `input_bytes`、`output_bytes` | 各 64 KiB | 各自包含 MessagePack 封装，允许 1 到 65,536 字节 |
| `worker_timeout_ms` | 1,000 ms | worker 模式含排队的等待上限，允许 1 到 60,000 ms |
| 固定结构上限 | 深度 16，值 4,096 个 | 每组输入或单个输出。根值深度为 0 |
| 固定模块上限 | 文件 2 MiB，表元素 4,096，递归深度 128 | 单实例最多一块线性内存、一张表 |
| `execution_budget.max_function_calls` | 网关绑定 Wasm 时为 16，独立使用默认不限 | 每个执行器分支的所有纯函数共享 |

`worker` 默认通过 Tokio 的阻塞线程池运行计算。等待超时会尝试取消尚未执行的任务。专用池无分组时按先进先出顺序取任务，优先唤醒最近空闲的线程。每个任务仍然创建新实例。等待超时或调用方取消时会移除尚未出队的任务并释放名额，出队时再次检查截止时间和接收方。两种路径中已在执行的任务都受燃料和内存限制，直到实际退出才归还并发名额。超时无法强制停止已运行的计算。

配置重载时，旧执行器可继续使用原来的线程池。最后一个运行时、模块或函数引用释放后，空闲线程会退出，忙碌线程在当前计算结束后退出。新旧配置短时间内可能各有一个池和一套并发额度。线程池共享宿主 CPU，未为每个模块预留线程。

`inline` 同步占用当前线程，没有等待超时，仍受燃料、并发和内存限制。线性内存限制不涵盖宿主编译缓存、线程栈和编解码开销。

## 回归测试

在 `src/` 中运行。运行时测试使用内嵌 WAT，不需要安装 wasm32 交叉编译目标。

```sh
cargo test -p cyfs-process-chain -p cyfs-process-chain-wasm -p cyfs-gateway-app-lib \
  --features cyfs-gateway-app-lib/wasm --lib --tests -- --test-threads=1
cargo test -p cyfs-gateway-app-lib --no-default-features --lib -- --test-threads=1
```

分组测试从三个角度验证调度行为。

- [队列算法](src/resource.rs)分别模拟持续积压和每次只排一个任务的组。三个组始终可运行时，权重为 4、2、1，每 7 次取出任务的数量应分别为 4、2、1，连续检查 100 轮。
- [专用 Worker](src/group_tests.rs)先阻塞唯一的线程，分别向三组各提交 24 个任务，再释放线程。前 35 次应分别执行 20、10、5 个任务，最终全部执行完毕且组内顺序不变。另用两个线程验证慢组达到运行上限后，其他组仍可继续执行。
- [插件混合调用](tests/functions.rs)在两个线程上并发运行两组 Wasm。一个组反复耗尽燃料，两组的正常调用都必须成功，且每次读到全新实例的初始状态。

这些用例验证执行顺序、隔离和额度回收。可用[网关混合负载工具](benches/gateway_mix/README.md)在本机启动完整网关，对比不同资源组配置下的成功延迟、拒绝率、吞吐量、CPU 和 RSS。
