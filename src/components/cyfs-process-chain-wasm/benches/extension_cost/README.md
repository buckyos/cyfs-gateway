# Process-chain 扩展性能对比

[DSL、Wasm、JS 对比](results.md) · [原始记录](samples.jsonl) · [专用 Worker 对照](workers.md) · [Worker 记录](workers.jsonl)

[运行指标采集开销](metrics.md) · [10 轮成对记录](metrics.jsonl) · [采集开销复跑脚本](metrics.py)

## 复跑

需要 Linux 的 `/proc/self/smaps_rollup`、Python 3.12+、Rust 和 `wasm32-unknown-unknown` 目标。以下命令从仓库根目录运行。每次使用新的输出路径，脚本会拒绝覆盖旧数据。

```sh
rustup target add wasm32-unknown-unknown
bench=src/components/cyfs-process-chain-wasm/benches/extension_cost
out=$(mktemp -d)
python3 "$bench/run.py" --out "$out/samples.jsonl"
python3 "$bench/summarize.py" "$out/samples.jsonl" > "$out/medians.tsv"
```

需要加入另一个本地版本的 DSL 和 JS 时，在 `run.py` 命令后追加 `--ref codex/process-chain-perf`。仅使用可信的本地 Git 引用。脚本把指定提交的 process-chain 源码导出到临时工作区，复制同一份基准代码和当前 Cargo 锁文件，独立构建对照程序。它不会切换分支或修改对照工作区。未提供 `--ref` 时，报告只有当前版本的六组数据。

有缓存时可以设置 `CARGO_NET_OFFLINE=true`。快速预检可追加 `--rounds 1 --count 512 --micro 256 --stress 2048`。正式对比应保留多轮采样，在空闲机器上运行，并核对开头记录的 CPU、可用核、工具链、依赖版本和工作区状态。

仅复核随仓库保存的数据时，无需构建。运行 `python3 "$bench/summarize.py" "$bench/samples.jsonl"` 即可按顺序查看链调用、独立探针、逐轮压力测试和跨轮压力汇总。

### 专用 Worker 对照

在上面的命令中设好 `bench` 和 `out` 后执行以下命令。`--workers` 和 `--ref` 互斥。

```sh
python3 "$bench/run.py" --workers --out "$out/workers.jsonl"
python3 "$bench/summarize.py" "$out/workers.jsonl" > "$out/workers.tsv"
```

同一个 Release 二进制使用 4 个 Tokio 运行时线程和 4 个在途名额，比较默认 Tokio 阻塞池、2 个专用线程、4 个专用线程。每种策略测两种栈大小，同样覆盖 3 种输入、1 和 4 并发。阶段探针仅跑短路由，`dispatch` 让两种调度路径执行相同的空任务，包含获取名额、等待超时设置和结果传递。它与旧版基准中直接调用 `spawn_blocking` 的 `offload` 探针口径不同。

Worker 对照沿用下面的压力流程，在最后一张内存快照之后单独再跑一轮相同规模的持续调用。此时主线程约每毫秒提交一个独立的 Tokio 任务，`companion` 记录从提交到首次被轮询的延迟。计时不含定时器唤醒前的等待，也不含回收任务结果。此指标只能反映该环境下执行器调度的变化，不能推断 HTTP 请求延迟。

## 对比对象

- DSL 直接调用 `ends-with`、`starts-with` 和短路返回。32 条规则只读一次路径。
- JS 使用已有的 JS 外部命令接口，返回 `{state, result}`。一个脚本和一个 JS 工作线程在同一轮内复用。
- Wasm 用 [Rust SDK 插件](../../sdk/examples/policy.rs)，走 `pc-v1`、MessagePack、默认的燃料和内存限制。每次调用重新实例化。Inline 在当前任务同步执行，Worker 经受限的 Tokio 阻塞线程池执行。默认允许 4 个在途任务，每个执行器分支最多 16 次纯函数调用。
- 同一插件额外编译一个使用 [SDK 小栈配置](../../sdk/compact.toml)的版本。只给该构建设置链接参数，不修改 SDK、引擎或网关默认值。栈空间、模块文件大小、初始线性内存和运行时内存上限是四个不同的量。

单独验证小栈插件时，可在仓库根目录运行以下命令。给其他插件选值前要覆盖最深调用路径和最大输入。不同插件的栈需求可能差异很大。

```sh
sdk=src/components/cyfs-process-chain-wasm/sdk
cargo build --manifest-path "$sdk/Cargo.toml" \
  --release --example policy --target wasm32-unknown-unknown --target-dir "$out/guest-small" \
  --config "$sdk/compact.toml"
```

## 负载与口径

[工作负载](workload.rs)按照固定顺序轮换 8 组 Host 和 Path。4 组命中，2 组域名正确但路径不匹配，2 组域名不匹配。短路由检查域名后缀和 `/api/` 前缀。长路径沿用相同规则，将路径填充到 4,096 个 ASCII 字节。32 条前缀规则按顺序匹配 `/svc00/` 到 `/svc31/`，命中索引为 0、10、21、31。每次检查返回控制层级和字符串内容，出错会中止。DSL 可以在域名不匹配时跳过路径读取，两个外部命令按值取齐参数后再做判断。

每种组合每轮一个新进程，种子固定并逐轮打乱顺序。各进程用 4 个 Tokio 运行时线程，1 或 4 个闭环调用者，每个调用者完成一个请求才发下一个。每个调用者预热 256 次，正式一组总计 16,384 次。延迟从 `fork()` 开始，包含注入预制的只读 REQ、执行链和验证结果。输入构造、网络收发和 HTTP 解析不计入。并发吞吐按总完成量除以整组耗时计算，不是延迟倒数。

| 指标 | 定义 |
| --- | --- |
| 加载和首次调用 | 从内存中的程序到初始化、注册、解析和链接完成。文件读取单独排除。首次调用另计，均不混入热执行 |
| P50、P95、P99 | 每组对全部调用按耗时排序取最近秩。汇总取各轮分位数的中位数 |
| CPU µs/次 | Linux 进程 CPU 时钟增量除以完成量，包括后台线程。并发时可能超过单次墙钟延迟 |
| 消耗核数 | 进程 CPU 时间与本组墙钟时间之比 |
| 常驻内存 | 记录加载前、预热后、整组完成后的进程 RSS 和匿名内存，以及进程高水位和线程数。包含运行时、分配器和测量开销，无法据此推出单次分配量 |
| 统计范围 | `summarize.py` 校验每组样本量，并按轮次汇总。原始记录含各轮指标，无逐请求内容 |

## 分段测量和压力

[阶段探针](wasm.rs)用每组的第一条命中输入，预热 128 次，再测 4,096 次。依次测空时钟、宿主 MessagePack 编码和解码、新 Store 和 Instance 的完整创建及销毁、直接 Inline 调用、空任务的 `spawn_blocking` 加超时等待、直接 Worker 调用。前五项校验线程 ID。同步测量放在第一次异步调度前，避免恢复任务的线程和分配器状态变化。各探针独立计时，有重叠，不能相加推导端到端延迟。直接调用仍包含插件内的反序列化、计算和返回值编码。分段接口仅在开启 `bench-internals` 时编译。

每轮用全新进程分别对两种栈配置做压力测试。通过 `PureFunction::invoke` 调用真实插件，排除 DSL。先用 4 个调用者持续发送 4 KiB 请求，按 8 批记录成绩和内存。再用 32 个调用者在屏障后同时发起一波调用，每波等待全部完成后再开始下一波。并发上限是同时在途的调用数，允许同一波内先完成的调用释放名额。拒绝单独计数，成功延迟只包含已接收调用。

随后使用同一运行时加载[异常测试模块](../../tests/functions.wat)，依次模拟燃料耗尽、内存增长越限、非法输出范围和输出超限。每次异常后都调用一个同时修改全局变量和线性内存的函数，校验只能读到初始状态。最后再次执行 1,024 次真实插件请求。进程独立设 180 秒上限。该负载用于评估在途限制与故障恢复，无持续到达率假设。
