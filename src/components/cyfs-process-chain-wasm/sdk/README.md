# 第三方 Rust 插件 SDK

[插件模板](starter/) · [调用用例](starter/cases.json) · [pc-v1 协议与限制](../README.md#插件协议-pc-v1) · [原有元组写法](examples/routing.rs)

SDK 是独立的 Cargo 工作区。插件只依赖 SDK 和业务需要的 Rust 库，构建为 `wasm32-unknown-unknown` 的 `cdylib`。宿主校验程序在本机运行，无需启动 Gateway 或配置 BuckyOS。它也能校验其他语言生成的 pc-v1 插件。

## 从模板开始

以下命令从仓库根目录执行。按原样编译模板，然后把同一份产物交给宿主检查。

```sh
rustup target add wasm32-unknown-unknown
module=src/components/cyfs-process-chain-wasm
sdk="$module/sdk"
out=$(mktemp -d)
cargo test --manifest-path "$sdk/starter/Cargo.toml"
cargo build --manifest-path "$sdk/starter/Cargo.toml" --release \
  --target wasm32-unknown-unknown --target-dir "$out"
cargo run --manifest-path "$module/Cargo.toml" --example check_plugin -- \
  "$out/wasm32-unknown-unknown/release/route_plugin.wasm" "$sdk/starter/cases.json"
```

成功时输出 `pc-v1: 12 cases passed` 和文件路径。开发自己的插件时，复制 [starter](starter/) 目录，改包名，把 `Cargo.toml` 中的 `pc.path` 改为本地 SDK 目录的实际路径。例子把依赖名缩写为 `pc`，因此代码使用 `pc::export_functions`。若沿用 Cargo 默认依赖名，则使用 `cyfs_process_chain_wasm_sdk::export_functions`。

## 声明导出

```rust
use pc::export_functions;

fn version() -> Result<i64, String> {
    Ok(1)
}

fn is_read(method: &str) -> Result<bool, &'static str> {
    Ok(matches!(method, "GET" | "HEAD"))
}

fn choose_pool((host, path): (String, String)) -> Result<String, String> {
    if !path.starts_with('/') {
        return Err("invalid_path".into());
    }
    Ok(if host.ends_with(".example.org") { "api" } else { "web" }.into())
}

export_functions!(version(), is_read(method), choose_pool);
```

在插件根模块使用一次宏，将所有导出列在一起。`memory` 与 `pc_alloc` 为保留名。可在同一模块混用两种写法。

| Rust 参数 | 宏内声明 | pc-v1 输入 |
| --- | --- | --- |
| `fn version()` | `version()` | `[]` |
| `fn is_read(method: &str)` | `is_read(method)` | `["GET"]` |
| `fn split(path: &str, prefix: &str)` | `split(path, prefix)` | `["/api/1", "/api/"]` |
| `fn legacy((method,): (String,))` | `legacy` | `["GET"]` |
| `fn old_version(_: [(); 0])` | `old_version` | `[]` |

括号内的名字是本地参数绑定，按位置匹配。裸函数名保留原来的元组约定。参数可以借用当前调用的输入，返回的借用值会在输入缓冲区被替换前编码。每次调用都使用新实例，不应在两次调用间保留任何引用或状态。

### 类型和错误

- 参数需实现 Serde `Deserialize`，返回 `Result<T, E>` 的两侧均需实现 `Serialize`。结构体按字段名编码为映射，业务错误也可以携带结构化数据。参见[模板中的 route](starter/src/lib.rs)。
- pc-v1 支持空值、布尔、i64 范围内整数、有限浮点数、UTF-8 文本、列表和字符串键映射。用 `Option<T>` 表示可空值。`Ok(false)` 和 `Ok(None)` 都是成功值。
- 不要依赖 Serde 可序列化的全部类型。超出 i64 的无符号整数、非有限浮点数、二进制、扩展类型和非字符串键会被宿主拒绝。业务输入和输出还受[结构深度、值数量和字节限制](../README.md#状态与资源边界)约束。
- 缺少参数、多余参数或类型不匹配时返回 `[false, "invalid arguments"]`。调用方处理结构化业务错误时，也要考虑这个字符串。插件陷阱、宿主资源限制或非法返回值走执行错误通道。
- 不使用 WASI 或任何需要宿主导入的库。SDK 中的 `ABI` 常量为 `"pc-v1"`。业务参数类型未写入 Wasm 签名，插件改名、参数重排或返回类型变化应通过用例单独验证。

## 发布前校验

[官方库的发布规范](../../../../cyfs-wasm-libs/README.md#发布规范-v1)包含多导出模块的完整示例。打包工具调用 `check_plugin <module.wasm> <cases.json> --package-limits '<JSON>'`，按给定的 WasmLimits 运行，报告初始内存并要求每个业务函数导出至少有一个成功用例。仅传前两个参数时仍使用宿主默认限额，允许只测试一部分导出。

[check_plugin](../examples/check_plugin.rs) 接收一个 Wasm 文件和一个非空 JSON 数组。每个用例指定导出名、参数数组以及唯一的预期分支。每个业务导出至少覆盖一个有效输入，另覆盖空值、边界、参数错误和业务拒绝。

```json
[
  {"export":"is_read","args":["POST"],"expect":{"ok":false}},
  {"export":"route","args":[{"path":"relative","tags":[]}],"expect":{"err":{"code":"invalid_path"}}}
]
```

用例在同一个已编译模块上串行运行，每次经真实 `WasmRuntime` 的 Worker 路径和默认资源限制。宿主验证模块导入、内存、ABI 签名、MessagePack 编解码和实际返回值。未列出的业务导出不会被调用。任何执行错误、找不到导出、预期分支或数值不符都会以非零状态退出。它不会自动采用生产配置中的自定义燃料和内存额度。

开发时可在原生 `#[cfg(test)]` 中直接调用 Rust 函数，也可以用 `pc_exports::is_read(b"\x91\xa3GET")` 得到编码后的返回字节。原生测试不会导出 C 符号或解引用 wasm32 指针。[固定字节测试](tests/abi.rs) 可用来对照其他实现。内存指针、栈、编译后导入等仍需用真实产物检查。

在仓库根目录运行 `python3 -B src/components/cyfs-process-chain-wasm/sdk/verify.py` 可完成 SDK 自测、文档示例、模板测试、两种栈配置的构建和真实调用，以及错误预期和缺失导出的反向检查。脚本使用 Python 标准库，需已安装上述 wasm32 目标。

## 轻量构建

默认构建保留工具链默认栈大小。对于调用层次浅、局部数据少的插件，可以显式传入 [compact.toml](compact.toml)，将 Wasm 线性内存中预留的栈设为 64 KiB。

从仓库根目录分别编译同一示例，用独立输出目录保留两个产物。

```sh
rustup target add wasm32-unknown-unknown
sdk=src/components/cyfs-process-chain-wasm/sdk
out=$(mktemp -d)
cargo build --manifest-path "$sdk/Cargo.toml" --release --example routing \
  --target wasm32-unknown-unknown --target-dir "$out/default"
cargo build --manifest-path "$sdk/Cargo.toml" --release --example routing \
  --target wasm32-unknown-unknown --target-dir "$out/compact" --config "$sdk/compact.toml"
```

产物位于各输出目录的 `wasm32-unknown-unknown/release/examples/routing.wasm`。使用网关的[离线调试示例](../README.md#跑通示例)时，替换其中的 `routing.wasm` 即可验证。自有插件可复制 `compact.toml` 到应用仓库，在编译最终插件时加 `--config ./compact.toml`。仅添加 SDK 依赖不会改变应用链接参数。

## 选择栈大小

- 先比较相同工具链、优化等级下两个产物的初始内存页数。每页为 64 KiB，初始内存还包括静态数据等，不能从文件大小推算。基准的 `phases.initial_pages` 记录该值，若实验版没有减小，检查 `RUSTFLAGS` 和 `CARGO_ENCODED_RUSTFLAGS` 是否覆盖了配置。
- 用真实插件覆盖最大输入、最深调用、较大局部数组、错误处理和序列化路径，核对返回内容、燃料耗尽及异常。若余量不明，恢复默认构建或增大配置中的字节数，例如 131072。不要把 64 KiB 当作通用安全上限。
- 该参数只影响 Wasm32 目标。它不会修改宿主线程栈、引擎递归深度、运行时内存和燃料上限，也不需要调整 ABI 或开放宿主接口。两个版本都按调用创建新实例。
