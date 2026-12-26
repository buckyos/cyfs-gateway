# Process-chain 纯函数与 Wasm 扩展

纯函数适合做路由选择、参数校验、字段转换和规则计算。脚本显式传入所需的值，函数返回计算结果或业务错误。读取请求、修改集合、选择是否转发等操作由 process-chain 执行。

参见 [DSL、Wasm、JS 性能对比](benches/extension_cost/results.md)、[专用 Worker 实测](benches/extension_cost/workers.md)和[本地复跑方法](benches/extension_cost/README.md)。

## 分层

| 层 | 职责 |
| --- | --- |
| [cyfs-process-chain](../cyfs-process-chain/src/function.rs) | 定义 `PureFunction`、`FunctionValue` 和 `FunctionResult`。把函数接到现有命令和表达式中，负责值快照和可选的[执行预算](../cyfs-process-chain/src/chain/budget.rs)。 |
| [cyfs-process-chain-wasm](src/lib.rs) | 用 Wasmi 执行 Core Wasm，校验模块、绑定导出、编解码 pc-v1、管理资源。依赖 process-chain 的接口，可脱离网关使用。 |
| [cyfs-gateway-lib](../cyfs-gateway-lib/src/externals.rs) | `ProcessChainExternals` 保存已注册命令和执行限制，同一个配置版本的服务、协议栈和定时器可以共享它。 |
| [cyfs-gateway-app-lib](../cyfs-gateway-app-lib/src/externals/mod.rs) | 启动、重载和离线调试共用 `build_externals_from_raw_config`。JS 和纯函数分别加载，两个网关通过可选的 `wasm` feature 引入 Wasm 后端。 |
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

使用 `cargo build -p cyfs_gateway --features wasm` 或 `cargo build -p web3_gateway --features wasm`。默认构建的两个网关均不链接 Wasm 后端。未启用 feature 时仍可使用 `js_externals` 和 `execution_budget`。若配置了 `function_modules`、`functions`、`function_concurrency` 或 `function_worker_threads`，网关会提示启用 Wasm。

```yaml
execution_budget:
  max_function_calls: 64
function_concurrency: 4
function_worker_threads: 2  # 可选，省略时使用 Tokio 阻塞线程池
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
- `execution` 按函数选择，默认 `worker`。示例仅为可信的短函数 `is_read` 显式开启 `inline`。第三方插件建议保留默认值。
- `function_worker_threads` 只影响 `worker` 的执行位置。设置后会在加载时建立专用线程池，同一运行时的所有模块和别名共用。上例允许总共 4 个调用在途，其中最多 2 个 Worker 同时计算。只有 Worker 调用时，2 个计算、2 个排队后，第 5 个调用立即被拒绝。`inline` 占用同一并发额度，直接在调用线程执行。只用 Inline 时可省略线程数。
- 模块、ABI、导出签名和限制在加载时校验。更新文件后需触发网关配置重载。已链接的调用持有原模块引用，不会在一次计算中途替换模块。
- 同一份配置可同时包含 `js_externals` 和 `functions`。注册表会在加载前检查两者与网关命令之间的重名，加载全部成功才交给调用方。仍支持 Rust 类型别名 `JsExternalsManager` 和 `JsExternalsManagerRef`。

### 一次执行的累计预算

配置中绑定了 Wasm 函数时，网关默认允许每个执行器分支累计调用 16 次纯函数。上例将额度调到 64。可将 `execution_budget.max_function_calls` 设为非负整数，0 会拒绝所有纯函数调用。仅在可信场景使用字符串 `"unlimited"` 关闭累计次数限制。单次 Wasm 调用的燃料和内存限制始终独立生效。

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

在目标为 `wasm32-unknown-unknown` 的 `cdylib` 中依赖 [sdk](sdk/Cargo.toml)。每个函数接收一个参数元组，单参数使用 `(T,)`，零参数使用 `[(); 0]`。在模块根部统一列出导出。

```rust
use cyfs_process_chain_wasm_sdk::export_functions;

fn is_read((method,): (String,)) -> Result<bool, String> {
    Ok(matches!(method.as_str(), "GET" | "HEAD"))
}

fn version(_: [(); 0]) -> Result<i64, String> {
    Ok(1)
}

export_functions!(is_read, version);
```

SDK 以字段名编码返回的结构体，将 `Err(String)` 编码为业务错误。pc-v1 的 Wasm 签名不携带业务参数类型。SDK 在调用时检查参数数量和类型，失败时返回业务错误 `invalid arguments`。

调用层次浅的插件可按[轻量构建指南](sdk/README.md)显式使用 `sdk/compact.toml`，减小加载到每个新实例的初始线性内存。请按插件验证 64 KiB 栈是否足够。

## 状态与资源边界

同一模块只共享引擎、链接器和已编译的代码。每次调用创建独立的 Store 和 Instance，重新初始化内存、可变全局变量和表。连续调用、并发调用以及陷阱后的调用都走相同路径。V1 不做实例池化。任何后续复用方案都必须保持与全新实例相同的可观察状态。

| 限制 | 默认值 | 生效范围 |
| --- | --- | --- |
| `function_concurrency` | 4 | 同一运行时所有模块的排队和执行总数，范围 1 到 256。满载立即拒绝 |
| `function_worker_threads` | 省略 | 省略时使用 Tokio 阻塞池。指定时取 1 到 `function_concurrency` 之间的整数 |
| `memory_bytes` | 4 MiB | 每实例线性内存，允许 64 KiB 到 64 MiB。初始内存还须不超过 2 MiB |
| `fuel` | 1,000,000 | 每次调用，包括分配和业务函数，范围 1 到 100,000,000。由 Wasmi 计量，与实际毫秒数无固定换算 |
| `input_bytes`、`output_bytes` | 各 64 KiB | 各自包含 MessagePack 封装，允许 1 到 65,536 字节 |
| `worker_timeout_ms` | 1,000 ms | worker 模式含排队的等待上限，允许 1 到 60,000 ms |
| 固定结构上限 | 深度 16，值 4,096 个 | 每组输入或单个输出。根值深度为 0 |
| 固定模块上限 | 文件 2 MiB，表元素 4,096，递归深度 128 | 单实例最多一块线性内存、一张表 |
| `execution_budget.max_function_calls` | 网关绑定 Wasm 时为 16，独立使用默认不限 | 每个执行器分支的所有纯函数共享 |

`worker` 默认通过 Tokio 的阻塞线程池运行计算。等待超时会尝试取消尚未执行的任务。专用池按先进先出顺序取任务，优先唤醒最近空闲的线程。每个任务仍然创建新实例。等待超时或调用方取消时会移除尚未出队的任务并释放名额，出队时再次检查截止时间和接收方。两种路径中已在执行的任务都受燃料和内存限制，直到实际退出才归还并发名额。超时无法强制停止已运行的计算。

配置重载时，旧执行器可继续使用原来的线程池。最后一个运行时、模块或函数引用释放后，空闲线程会退出，忙碌线程在当前计算结束后退出。新旧配置短时间内可能各有一个池和一套并发额度。线程池共享宿主 CPU，未为每个模块预留线程。

`inline` 同步占用当前线程，没有等待超时，仍受燃料、并发和内存限制。线性内存限制不涵盖宿主编译缓存、线程栈和编解码开销。

## 回归测试

在 `src/` 中运行。运行时测试使用内嵌 WAT，不需要安装 wasm32 交叉编译目标。

```sh
cargo test -p cyfs-process-chain -p cyfs-process-chain-wasm -p cyfs-gateway-app-lib \
  --features cyfs-gateway-app-lib/wasm --lib --tests -- --test-threads=1
cargo test -p cyfs-gateway-app-lib --no-default-features --lib -- --test-threads=1
```
