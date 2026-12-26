# Rust 插件的轻量构建

[pc-v1 接口和服务端限制](../README.md#插件协议-pc-v1) · [两个路由函数](examples/routing.rs) · [基准插件](examples/policy.rs)

应用用 `wasm32-unknown-unknown` 编译一个 `cdylib`，通过 `export_functions!` 导出纯函数。默认构建保留工具链默认栈大小。对于调用层次浅、局部数据少的插件，可以显式传入 [compact.toml](compact.toml)，将 Wasm 线性内存中预留的栈设为 64 KiB。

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
