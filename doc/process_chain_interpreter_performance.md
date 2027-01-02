# Process-chain 执行器的作用域、变量查找与异步分配

2026-12-24，在 `codex/process-chain-perf` 上对比 [P1](process_chain_allocation_performance.md) 和 P2。两版都包含静态模板预编译、静态标量复用和固定转发返回值预生成。使用同一批脚本重新采集基线，表中变化只计入 P2。

从同一已链接库派生并执行固定 `forward`，每次从 1.073 µs 降到 0.674 µs，耗时下降 37.3%。主机和路径匹配后转发的脚本从 58 次分配降至 15 次，累计申请量从 12903 字节降至 4354 字节。两项链接基准耗时增加，外层 Future 也更大。

下一阶段的[共享状态与 HTTP 请求初始化](process_chain_request_performance.md)记录了固定转发并发尾延迟的复测，以及请求头别名和网关前后置脚本的分层基准。

## 代码与语义

|提交|改动|保留的行为|
|---|---|---|
|`f212083e`|为 P1 增加 4 个作用域测试、12 个分配场景和 13 个 Criterion 场景|运行时与 `67d9b8d5` 相同，在修改前跑通 237 项库测试，保留旧版基准程序用于反向复测|
|`9ad27586`|[作用域管理器](../src/components/cyfs-process-chain/src/chain/env_manager.rs)的克隆共享一份跟踪信息和策略，第一次访问块变量时才创建块环境。[变量表](../src/components/cyfs-process-chain/src/chain/env.rs)在第一次写入时初始化，直接保存具体的内存映射|克隆共享，派生作用域独立。策略在派生时复制。父环境、外部提供者的作用范围和优先级保持不变|
|`f306847f`|循环上溯父级。[内存映射读取](../src/components/cyfs-process-chain/src/collection/mem.rs)复用相同的具体实现，作用域内省去异步 trait 调用的装箱|每层先查本地再查外部。外部已处理但值为空时停止上溯。访问器执行前释放读锁，允许重入和连续访问器|
|`a1e88248`|[语句执行](../src/components/cyfs-process-chain/src/block/exec.rs)在结构化分支和表达式组的递归位置装箱，参数求值在嵌套集合的递归位置装箱。链接好的块借用原 ID 记日志|普通命令仍经过原有执行器，保留错误位置、短路、嵌套控制流和异步取消行为|
|`7302b4e5`|[变量求值](../src/components/cyfs-process-chain/src/block/linker.rs)让普通根变量直接访问选定的作用域，复杂表达式单独装箱。补测 12 层条件分支、嵌套集合和严格默认值|继续按跟踪层级读取。动态路径、转义、`??`、可选访问和严格缺失策略沿用原有规则|
|`77123a77`|增加 P2 分配预算|运行时代码与 `7302b4e5` 相同，复测各项分配结果一致|

没有更改脚本语法、持久化数据、网关协议、Cargo 依赖或锁文件。没有跨请求缓存变量值。

## 分配成本如何变化

每格为每次操作的 **分配器调用数 / 申请字节数**。调用数包括分配与扩容。字节数累计申请大小，扩容按新块的完整大小计入。计数器只在单线程运行时的测量区间工作。每个场景预热 12 次后执行 256 次，独立运行 3 轮，表中取各列中位数。

|场景|P1|作用域按需创建|逐层查询|按需装箱|P2|
|---|---:|---:|---:|---:|---:|
|`fork`|19 / 1200|5 / 480|5 / 480|5 / 480|5 / 480|
|`fork_block`|7 / 448|1 / 112|1 / 112|1 / 112|1 / 112|
|`fork_chain`|12 / 784|2 / 256|2 / 256|2 / 256|2 / 256|
|`env_parent`|7 / 982|5 / 726|1 / 22|1 / 22|1 / 22|
|`var_hook`|9 / 1670|7 / 1414|2 / 654|1 / 22|1 / 22|
|`return_only`|34 / 3541|14 / 2485|14 / 3013|10 / 1400|10 / 1120|
|`flat_read`|41 / 5086|19 / 3774|14 / 3030|10 / 1417|10 / 1137|
|`nested`|81 / 9826|59 / 8514|54 / 11866|26 / 7693|26 / 5173|
|`forward`|34 / 4554|14 / 3498|14 / 3714|11 / 2733|11 / 2453|
|`route`|58 / 12903|34 / 11335|24 / 10095|15 / 4794|15 / 4354|
|`template_32`|386 / 95221|302 / 85973|142 / 62693|74 / 34456|74 / 31616|

- `fork` 从 19 次降到 5 次。用两个全局变量模拟请求输入后，`fork_with_inputs` 也从约 29 次降到约 15 次。首次写入仍会初始化所在作用域的存储。
- `env_parent` 从当前链向上查两层读取同一个字符串，最终只申请返回的 22 字节字符串。相同路径的 `env_missing` 从 6 次降至 0 次。这里单测 `Env::get`，完整脚本缺失变量时仍可能为诊断分配内存。
- `route` 连续执行无捕获主机匹配、路径匹配和固定转发。相同输入下，单测连续模板匹配，从 1 条到 32 条，P1 每多一条增加 11 次调用，P2 每条增加 2 次，分别对应读取自有字符串和执行异步命令。
- `nested` 在逐层查询阶段虽然少了分配，申请量却从上一阶段的 8514 字节升到 11866 字节。按需装箱并压缩普通变量所需状态后降至 5173 字节。因此验收同时比较调用次数、申请量和时间。

### Future 的大小与兼容性

使用 `size_of_val` 测量外层 Future，单位为字节。

|入口|P1|作用域按需创建|逐层查询|按需装箱|P2|
|---|---:|---:|---:|---:|---:|
|`execute_lib`|632|584|584|1152|1152|
|`evaluate_string`|72|72|72|704|424|
|`Env::get`|16|16|216|216|216|
|`EnvManager::get`|272|272|472|472|472|
|`evaluate_list`|136|136|136|768|488|

去掉无条件装箱后，部分异步状态会存进外层 Future。上表不包含 Box 指向的对象，也不能用来直接推算栈峰值、任务总内存或 RSS。尤其是 `execute_lib` 从 632 增至 1152 字节，`evaluate_string` 从 72 增至 424 字节。涉及大量挂起任务或小栈线程的部署仍需单独验证。

Rust 调用方可以继续对 `Env::get` 和 `CommandArgEvaluator::evaluate` 使用 `.await`。原先由 `async_recursion` 生成的具体返回类型包含 `Pin<Box<dyn Future...>>`。若外部代码显式要求这个类型或依赖 `Unpin`，升级时需在相应边界检查并按需固定 Future。

## 运行时间

Linux x86_64，4 个可用逻辑 CPU，rustc 1.101.0，Cargo bench 优化构建。分配计数、Criterion 计时和并发压测分进程运行。两组对照先按 P1、P2 顺序，再按 P2、P1 顺序测量。每个版本每轮每场景预热 1 秒、测量 3 秒、50 个样本。主列是两轮 Criterion 回归斜率的算术平均，百分比从未舍入的数值计算，负值表示耗时下降。

|场景|P1 µs|P2 µs|耗时变化|第一轮 / 第二轮变化|
|---|---:|---:|---:|---:|
|`fork`|0.438|0.203|-53.8%|-53.2% / -54.4%|
|`fork_block`|0.235|0.119|-49.5%|-49.7% / -49.2%|
|`fork_chain`|0.322|0.147|-54.5%|-54.3% / -54.6%|
|`env_read`|0.256|0.075|-70.7%|-71.0% / -70.3%|
|`arg_read`|0.367|0.161|-56.2%|-56.2% / -56.1%|
|`return_only`|1.042|0.588|-43.6%|-44.1% / -43.1%|
|`flat_read`|1.439|0.699|-51.4%|-51.5% / -51.4%|
|`path_read`|1.569|0.935|-40.4%|-40.4% / -40.4%|
|`coalesce`|2.444|1.575|-35.5%|-34.9% / -36.2%|
|`write_read`|2.071|1.334|-35.6%|-35.1% / -36.1%|
|`grouped`|1.189|0.741|-37.7%|-38.1% / -37.2%|
|`nested`|2.734|1.343|-50.9%|-51.3% / -50.5%|
|`many_lines`|2.692|1.638|-39.2%|-42.3% / -35.8%|
|`path_hit`|1.719|0.907|-47.2%|-48.1% / -46.3%|
|`eight_matches`|5.885|3.118|-47.0%|-46.2% / -47.9%|
|`path_capture`|4.147|3.127|-24.6%|-24.6% / -24.6%|
|`append`|2.062|1.040|-49.6%|-49.4% / -49.7%|
|`pipeline`|5.886|3.716|-36.9%|-37.1% / -36.7%|
|`exec_dynamic`|2.897|1.513|-47.7%|-47.4% / -48.1%|
|`link_pipeline`|30.842|31.251|+1.3%|+1.0% / +1.6%|
|`forward/single`|1.073|0.674|-37.3%|-36.8% / -37.7%|
|`forward/dynamic`|2.274|1.593|-29.9%|-29.7% / -30.2%|
|`forward/map`|2.441|1.774|-27.3%|-28.6% / -26.0%|
|`forward/round_robin`|1.472|1.063|-27.8%|-27.9% / -27.7%|
|`forward/group`|3.260|2.823|-13.4%|-11.1% / -15.7%|
|`forward/link_group`|12.921|13.533|+4.7%|+3.6% / +5.9%|

前三个 `fork` 项只派生并释放上下文。`env_read` 从链环境查到父级字符串，`arg_read` 通过变量参数读取。`link_pipeline` 和 `forward/link_group` 单测链接。其他脚本从已链接库派生新执行器并执行。每个脚本在计时前检查控制流和返回值。

24 个执行和底层操作场景在两轮里都更快。简单规则和重复执行收益较大，双捕获和转发组仍需创建业务结果，收益相对较小。链接基准两轮都略慢。主机匹配、路径重写、调用子链的 `pipeline` 每次链接增加约 0.41 µs，每次执行节省约 2.17 µs。强制分组的转发脚本每次链接增加约 0.61 µs，每次执行节省约 0.44 µs。两种脚本在本次测量中分别执行一次和两次就能抵消额外链接时间。

## 并发吞吐和尾延迟

使用 4 个 Tokio 工作线程，分别启动 1 或 4 个闭环任务，每任务预热 128 次，再同步执行 50,000 次请求。吞吐统计到最后一个任务结束。每轮合并所有任务的单次耗时，计算 p50 和 p99。以下各项分别取两种运行顺序、每种顺序 3 轮的中位数。只测解释器到生成转发决策，不包含网关解析、排队和真实上游 I/O。

|脚本|并发任务|吞吐 千次/s（P1 → P2）|吞吐变化|p50 µs（P1 → P2）|p99 µs（P1 → P2）|p99 变化|
|---|---:|---:|---:|---:|---:|---:|
|`forward`|1|894.7 → 1340.4|+49.8%|1.0650 → 0.7050|1.3050 → 0.8000|-38.7%|
|`forward`|4|1893.3 → 1930.8|+2.0%|2.0200 → 1.7450|2.6850 → 2.5300|-5.8%|
|`route`|1|366.7 → 639.1|+74.3%|2.5100 → 1.4600|5.8850 → 4.6100|-21.7%|
|`route`|4|959.8 → 1256.5|+30.9%|3.9550 → 2.6350|7.4300 → 3.9400|-47.0%|

固定转发的 4 任务吞吐在不同批次间波动较大。另用同一组程序跑 12 对独立复测，奇数对先跑 P1，偶数对先跑 P2。逐对计算相对变化后取中位数，因此数值与上表的两组中位数之比可能不同。改善次数只统计严格改善，持平不计入。

|脚本|任务数|吞吐变化中位数|吞吐变化范围|吞吐提升对数|p99 变化中位数|p99 改善对数|
|---|---:|---:|---:|---:|---:|---:|
|`forward`|1|+50.0%|+46.6% 至 +60.2%|12/12|-35.1%|12/12|
|`forward`|4|+7.5%|-3.3% 至 +19.7%|11/12|+2.8%|4/12|
|`route`|1|+74.9%|+65.1% 至 +79.9%|12/12|-32.4%|12/12|
|`route`|4|+54.1%|+44.6% 至 +105.9%|12/12|-51.4%|12/12|

4 个任务时，`route` 在两种测法下的吞吐和 p99 都改善，12 对追加复测也都同向，但收益幅度会随批次变化。对于只返回固定目标的 `forward`，追加复测的吞吐变化中位数为 +7.5%，p99 变化中位数为 +2.8%，只有 4 对的 p99 降低。与首批 6 轮的 p99 结果方向相反。这里不能认定固定转发的并发尾延迟有稳定收益，固定转发占比高的部署应在真实流量下关注这一指标。

## 正确性与回归检查

- [作用域和外部变量](../src/components/cyfs-process-chain/src/test/test_env.rs)覆盖 16 层父环境、外部接管空值、错误传播、动态移除、16 个任务并发首次写入、访问器重入读写。[上下文](../src/components/cyfs-process-chain/src/chain/context.rs)覆盖克隆、派生作用域和策略快照。[脚本测试](../src/components/cyfs-process-chain/src/test/test_precompile.rs)覆盖嵌套条件和分组、递归集合、短路、严格模式以及跨请求复用。原有取消测试继续通过。
- 解释器库 239 项通过，命令行目标 240 项通过，其中 239 项与库重叠。Lint 12 项通过。Clippy 检查未产生新增代码警告，保留 6 条原有代码警告。Release 模式下网关定向回归 109 项、Web3 SNI 1 项、TCP 和 RTCP 补充测试 4 项、DNS 24 项与 TUN 1 项通过。未执行整个工作区的集成测试。
- [解释器](../src/components/cyfs-process-chain/benches/process_chain_runtime.rs) 94 项、[转发](../src/components/cyfs-gateway-lib/benches/forward.rs) 6 项、JSON 4 项 Criterion 基准试跑通过。计时覆盖 26 个场景，每组 50 个样本，逐组由迭代次数和原始时间重算斜率。
- [分配基准](../src/components/cyfs-gateway-lib/benches/process_chain_allocations.rs)共 38 项。`--check` 对单次空请求、跨层读取、多行脚本和 1、8、32 条匹配做预算检查。`--test` 缩短到 8 次并检查相同预算。两种模式都要求空对照不分配。预算以分配和扩容的总次数计算，不用机器相关的耗时做硬门槛。
- 预算还依赖 Rust 编译器和 Tokio 等依赖的实现。升级工具链后如果失败，应先检查各阶段的分配明细。每次单独测量的操作有重叠，不能从请求总数里直接扣除所有子项。

## 复测命令

在仓库的 `src/` 目录中运行。测试分支可使用 `77123a77`，对照版本使用 `f212083e`，两者命令相同。比较时用不同的 `tag`，保留同一工具链和锁文件，所有构建结束后串行计时。完整复测先运行旧版再运行新版，第二轮交换顺序。单独复测某一步时可使用上表中的对应提交。

```bash
cargo test --locked -p cyfs-process-chain -- --test-threads=1
cargo test --locked -p cyfs-process-chain-lint -- --test-threads=1
cargo test --locked --release -p cyfs-gateway-lib --lib --test web3_sni -- \
  collections:: global_process_chains:: forward:: test_process_chain_http_server_ \
  test_post_hook_point_adds_header test_create_server_without_hook_point \
  test_factory test_udp_factory chain_error_body_has_no_source_location web3_sni \
  --test-threads=1
cargo test --locked --release -p cyfs-gateway-lib --lib --test web3_sni -- \
  test_tcp_stack_source_vars_ test_tcp_stack_untrusted_proxy_header_is_not_parsed \
  test_rtcp_on_new_tunnel_hook_point_rejects_source_device --test-threads=1
cargo test --locked --release -p cyfs-dns -p cyfs-tun --lib -- --test-threads=1
cargo clippy --locked -p cyfs-process-chain --profile test --all-targets --no-deps

cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- --test
cargo bench --locked -p cyfs-gateway-lib --bench forward -- --test
cargo bench --locked -p cyfs-gateway-lib --bench json_map -- --test
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load

tag=current
cases='^command_args/(fork|fork_block|fork_chain|env_read|arg_read|return_only|flat_read|path_read|coalesce|write_read|grouped|nested|many_lines|path_hit|eight_matches|path_capture|append|pipeline|exec_dynamic|link_pipeline)$'
cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 3 \
  --save-baseline "$tag" "$cases"
cargo bench --locked -p cyfs-gateway-lib --bench forward -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 3 \
  --save-baseline "$tag" '^forward/'
```

[并发基准](../src/components/cyfs-gateway-lib/benches/process_chain_load.rs)的 `--test` 模式仅执行每任务 32 次。重复采样可直接运行 Cargo 输出的已构建程序。对照时保存两版程序并按上文顺序运行。分配计数只覆盖当前线程，不能把该计数器直接用于多线程执行结果。

## 分配明细

每列取三轮中位数，分配与扩容各列保留小数。部分场景运行 256 次时会多记录一次分配，表中可出现 0.004 的差异。空对照、底层操作和完整请求各自独立测量。

|操作|P1 分配 + 扩容|P2 分配 + 扩容|总调用变化|P1 字节|P2 字节|
|---|---:|---:|---:|---:|---:|
|`control`|0 + 0|0 + 0|—|0|0|
|`fork`|19 + 0|5 + 0|-73.7%|1200|480|
|`fork_block`|7 + 0|1 + 0|-85.7%|448|112|
|`fork_chain`|12 + 0|2 + 0|-83.3%|784|256|
|`fork_with_inputs`|29.004 + 0|15.004 + 0|-48.3%|1810.25|1235.25|
|`env_direct`|3 + 0|1 + 0|-66.7%|342|22|
|`env_parent`|7 + 0|1 + 0|-85.7%|982|22|
|`env_missing`|6 + 0|0 + 0|-100.0%|960|0|
|`literal_owned`|2 + 0|1 + 0|-50.0%|142|22|
|`two_args`|3 + 0|3 + 0|—|77|77|
|`var_hook`|9 + 0|1 + 0|-88.9%|1670|22|
|`return_only`|34 + 0|10 + 0|-70.6%|3541|1120|
|`flat_read`|41 + 0|10 + 0|-75.6%|5086|1137|
|`path_read`|43 + 0|13 + 0|-69.8%|5262|2137|
|`coalesce`|61 + 0|23 + 0|-62.3%|7841|3628|
|`write_read`|55 + 0|22 + 0|-60.0%|7656|2739|
|`grouped`|37 + 0|12 + 0|-67.6%|4221|2024|
|`nested`|81 + 0|26 + 0|-67.9%|9826|5173|
|`many_lines`|58 + 0|18 + 0|-69.0%|17237|4896|
|`static_args`|37 + 0|12 + 0|-67.6%|4021|1672|
|`mixed_args`|48 + 0|15 + 0|-68.8%|5771|1774|
|`forward`|34 + 0|11 + 0|-67.6%|4554|2453|
|`forward_dynamic`|52 + 2|21 + 2|-57.4%|6530|2781|
|`route`|58 + 0|15 + 0|-74.1%|12903|4354|
|`path_dynamic`|66 + 1|25 + 1|-61.2%|9037|3056|
|`host_hit`|45 + 0|12 + 0|-73.3%|6401|2068|
|`path_positional`|67 + 0|34 + 0|-49.3%|8835|4550|
|`path_named`|67 + 0|34 + 0|-49.3%|8844|4607|
|`path_both`|94 + 1|55 + 1|-41.1%|11762|7205|
|`rewrite`|67 + 0|29 + 0|-56.7%|10141|3952|
|`append`|55 + 1|13 + 1|-75.0%|7402|1717|
|`predicates`|67 + 0|16 + 0|-76.1%|9814|2665|
|`exact_1`|45 + 0|12 + 0|-73.3%|6406|2073|
|`template_1`|45 + 0|12 + 0|-73.3%|6406|2073|
|`exact_8`|122 + 0|26 + 0|-78.7%|26461|8744|
|`template_8`|122 + 0|26 + 0|-78.7%|26461|8744|
|`exact_32`|386 + 0|74 + 0|-80.8%|95221|31616|
|`template_32`|386 + 0|74 + 0|-80.8%|95221|31616|
