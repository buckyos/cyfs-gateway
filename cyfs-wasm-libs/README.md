# CYFS Wasm 函数库

这组可选的 Core Wasm 函数库使用 [pc-v1](../src/components/cyfs-process-chain-wasm/README.md#插件协议-pc-v1) 和 [Rust SDK](../src/components/cyfs-process-chain-wasm/sdk/README.md)。它们可以在独立的 process-chain 宿主中运行。Gateway 只读取本地模块和显式注册配置，默认构建不引入这些库。

| 函数库 | 适用场景 | 导出 |
|---|---|---|
| [cyfs.net](libs/net/README.md) | IPv4、IPv6、网段匹配与小规模最长前缀分类 | 8 个，见 [net 清单](libs/net/manifest.yaml) |
| [cyfs.rollout](libs/rollout/README.md) | 稳定分桶、灰度比例、加权变体与独立采样 | 4 个，见 [rollout 清单](libs/rollout/manifest.yaml) |

[HTTP 基准与资源开销](benches/README.md) · [Inline 与 Worker 对其他请求的影响](benches/execution.md) · [分发工具](tools/package.py) · [边界测试](tools/check_limits.py)

## 构建与校验

使用支持 2024 edition 的 Rust、Python 3.11+ 和 PyYAML 6。以下命令在本目录执行。Python 依赖可装在单独虚拟环境，网关运行时不依赖 Python。首次构建需要预备 rustup 目标和 Cargo 依赖。依赖已缓存时可设置 `CARGO_NET_OFFLINE=true`。

```sh
rustup target add wasm32-unknown-unknown
python3 -m pip install -r tools/requirements.txt
cargo test --locked --workspace -- --test-threads=1
python3 -B -m unittest discover -s tools
python3 -B tools/package.py build
python3 -B tools/package.py verify target/dist/*.zip
python3 -B tools/check_limits.py target/dist/*.zip
```

`build net` 和 `build rollout` 可独立发布单个库，`build --out <目录>` 可指定输出位置。工具使用本工作区的 Cargo.lock、Release 优化和 SDK 的 [64 KiB 栈配置](../src/components/cyfs-process-chain-wasm/sdk/compact.toml)。打包前按清单建议限额在真实 Wasmi 宿主上运行每个导出。任何用例失败都不写出该库的新包。

只编译插件时执行以下命令，无需构建网关或宿主。

```sh
cargo build --locked --release --target wasm32-unknown-unknown \
  --config ../src/components/cyfs-process-chain-wasm/sdk/compact.toml
```

校验程序默认从仓库的原生工作区构建。离线机器只需复制 `tools/package.py`、`tools/manifest.py` 和预先为本平台编译的新版 `check_plugin`，准备好 Python 和 PyYAML 后用 `--checker` 跳过原生构建。每个 ZIP 的 SHA-256 另存为同名的 `.zip.sha256` 文件。`verify` 发现此文件时会额外核对整包摘要与文件名。先从可信渠道核对摘要和发布者，再加载包。包内摘要和同渠道下载的校验文件只能检查内容一致性。

```sh
(cd target/dist && sha256sum -c *.zip.sha256)
python3 -B tools/package.py --checker ../src/target/release/examples/check_plugin verify target/dist/*.zip
```

## 接入 Gateway

在仓库的 `src/` 下使用 `cargo build --release -p cyfs_gateway --features wasm` 构建网关。将两个验证过的 ZIP 解压至配置目录的 `wasm/` 下，保留包根目录。每个 `example.yaml` 提供完整的注册片段，路径以该片段单独放在模块旁为例。合并时按 Gateway 配置基目录修改路径，只选需要的绑定。以下配置仅启用两个导出。

```yaml
function_resource_groups:
  official: {max_inflight: 4, max_running: 2, weight: 1}
function_modules:
  net:
    type: wasm
    abi: pc-v1
    file: ./wasm/cyfs-net-1.0.0/net.wasm
    resource_group: official
    limits: {memory_bytes: 2097152, fuel: 1000000, input_bytes: 8192, output_bytes: 1024}
  rollout:
    type: wasm
    abi: pc-v1
    file: ./wasm/cyfs-rollout-1.0.0/rollout.wasm
    resource_group: official
    limits: {memory_bytes: 2097152, fuel: 1000000, input_bytes: 8192, output_bytes: 1024}
functions:
  net.ip_in_cidr: {module: net, export: ip_in_cidr}
  rollout.hit: {module: rollout, export: hit_v1}
```

示例为应用的路由选择 block，假设已有经宿主确认的来源 IP 和非空用户标识。先按路径过滤，再做两次有界计算。

```text
starts-with $REQ.path "/checkout/" || return --from lib "stable";
eq $(net.ip_in_cidr $REQ.source_ip "10.0.0.0/8") true || return --from lib "stable";
eq $(rollout.hit "checkout-v2" $AUTH_principal 500) true && return --from lib "canary";
return --from lib "stable";
```

- `eq` 判断返回的布尔值。需要区分插件业务错误时使用 `match-result`。运行时拒绝、超时和资源耗尽按宿主执行错误处理。
- 配置维护者控制资源组、限额和别名，默认使用 Worker。同一模块多个导出共享编译结果，每次调用新建实例。仅传入所需字段，避免循环中逐条调用。
- 可信短函数可在上面的分组配置中单独覆盖绑定，例如 `rollout.hit: {module: rollout, export: hit_v1, execution: inline_or_worker}`。本组有运行名额且无人等待时直接执行，否则转入本组 Worker 队尾。在途已满仍会拒绝。详见[准入与公平调度](../src/components/cyfs-process-chain-wasm/README.md#inline-准入与排队)和[三种模式的 HTTP 对照](benches/fallback.md)。
- 应用升级时解压到新的版本目录，先校验新包和路由用例，再切换注册路径并重载。保留旧包和旧配置，回滚时一起恢复并重载。无需在线下载、自动发现或新增网关配置字段。

## 发布规范 v1

每个领域一个独立版本、一个模块，可以导出多个函数。通用代码仅在构建时链接，例如 [common](common/src/lib.rs) 的严格映射解码。新增官方库时在 `libs/<name>/` 建立 `cyfs-wasm-<name>` 包，库名为 `<name>`，类型为 `cdylib`，加入本工作区并更新锁文件。提供清单、说明和固定向量，在边界脚本中加入最大输入用例。

### 清单

源清单由库作者维护，构建工具补充 `artifact`。发布清单与 `example.yaml` 的作用不同，前者用于发布检查，后者供管理员选取配置。Gateway 本身不解析清单。

| 字段 | v1 约定 |
|---|---|
| `schema_version` | 整数 1，表示分发格式 |
| `id`、`version`、`description` | `<vendor>.<name>`、三段数字的独立版本、功能说明。官方库使用 cyfs 前缀，版本与 Cargo 包一致 |
| `runtime` | `{type: wasm, abi: pc-v1}`，表示宿主协议 |
| `artifact` | 仅在发布包中写入，含 `file: <name>.wasm` 和 64 位小写十六进制 `sha256` |
| `exports[]` | 原始 `name`、建议的 `binding: <name>.<alias>`、有序 `params: [{name, type}]` 和 `returns`。各标识符分段以小写字母开头，后续允许小写字母、数字和下划线 |
| 类型 | `bool`、`int`、`float`、`string`、`list`、`map`，可加 `?` 表示可空。集合内部约定及业务错误由库文档和向量说明 |
| `recommended_limits` | 分发工具接受 64 KiB 到 2 MiB 内存，1 到 100 万 Fuel，输入和输出各 1 到 65536 字节。管理员可独立设置运行时额度 |

保留现有导出的参数、业务错误和计算语义。增加兼容导出时提升次版本，破坏性变更提升主版本。需要长期保留结果的算法另用版本化导出，例如 `bucket_v1`。改变算法须新增导出和固定向量，由管理员显式迁移绑定。

### 离线包

每个 `<vendor>-<name>-<version>.zip` 使用同名顶层目录，固定条目顺序、时间戳与普通文件权限，使用 ZIP_STORED。单文件最多 2 MiB，整个包最多 8 MiB。相同输入字节可重复打包。跨 Rust 工具链的 Wasm 字节可能不同。

| 文件 | 内容 |
|---|---|
| `<name>.wasm` | 无宿主导入的 Core Wasm 模块 |
| `manifest.yaml`、`example.yaml` | 完整清单与显式注册片段 |
| `cases.json` | 1 到 256 个 [SDK 用例](../src/components/cyfs-process-chain-wasm/sdk/README.md#发布前校验)，每个业务导出至少一个成功用例，另覆盖错误、边界和历史兼容性 |
| `README.md`、`LICENSE`、`NOTICE`、`THIRD-PARTY.txt` | 接口说明、许可和依赖声明 |

校验工具从包中读取固定成员，核对摘要、绑定、成功用例的顶层参数和返回类型，再比较实际导出并在宿主中运行用例。它不会执行包内脚本。离线包没有内置发布者签名，第三方包还需要来源审查和独立的业务验收。
