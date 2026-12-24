# Process-chain 参数求值与模板捕获的分配开销

本次在 `codex/process-chain-perf` 上接续[静态模板与命令参数预编译](process_chain_template_performance.md)。日期为 2026-12-24。两版都已完成上一轮预编译，下面只计算本轮带来的变化。

固定 `forward` 从 1.520 降到 1.076 µs，下降 29.2%。连续 8 次路径匹配从 9.179 降到 5.879 µs，下降 36.0%。主机和路径匹配后转发的脚本每请求从 93 次分配、5 次扩容降至 58 次分配、0 次扩容。分组转发的链接耗时增加 5.7%，每请求执行耗时下降 16.0%。

P2 的[作用域、变量查找与异步分配](process_chain_interpreter_performance.md)复测了相同的网关脚本，另有逐步分配明细。

## 本轮范围

P0 先给旧实现加上相同脚本、输出断言和测量程序，提交为 `65f2cab7`，运行时代码与 `b35370c0` 相同。先在旧版上通过 231 项解释器库测试和 21 项网关转发测试，再依次改动运行时。

|提交|改变|需要保留的行为|
|---|---|---|
|`0f9469b1`|链接时准备外部命令的全静态标量参数。混合参数中的标量直接构造，字符串只读命令和比较命令借用常量。无捕获的正则走 `is_match`|动态参数仍从左到右求值，`oneof` 仍短路，严格类型转换和报错时机不变。命令继续收到原始参数，列表和映射按请求创建|
|`cdaf767b`|按分隔符逐段匹配。按需保存位置或命名捕获的切片。在递归成功返回时收集，再恢复位置顺序。改写时直接拼接输出|保留 UTF-8 边界、贪婪顺序、空段、`**` 和延迟报错。写入脚本环境时才复制相应值|
|`8ac12ff8`|链接时合并 `append` 的连续静态字符串前缀。首个动态参数求值后，按已知文本长度预留空间|其余参数逐个求值，保留 `treat_as_str` 的类型显示和嵌套命令语义|
|`d2a6ea35`|只为通过校验且不带选项的单个固定上游准备返回串，检查实际参数相符后复制返回|单目标权重按现有规则解析。变量、上游集合、轮询、强制分组走原流程，非法单地址仍到执行时才报错|

P1 把额外的静态标量和预格式化文本留在各自的已链接命令上，生命周期跟随执行器。未测量大量规则同时驻留时的常驻内存。动态值仍持有独立所有权，跨 `await` 不借用请求环境的锁。未引入全局缓存、新依赖或配置开关，Beta2.2 的持久化格式和协议保持不变。

## 分配测量

在网关 crate 单独构建 `process_chain_allocations`，覆盖脚本核心和真实的 `Forward`。用线程局部计数器包装系统分配器，只有当前线程 Tokio 运行时的测量区间启用计数。预热 12 次后每轮 256 次，共 3 轮，表中取各列中位数。除单独标明的底层操作外，每次从已链接执行器 `fork`、执行并丢弃结果。计数时关闭日志。环境准备、预热、脚本结果校验和 CSV 输出均在计数区间外。

每行以一次操作为单位。次数列按 `alloc`（含零初始化）与 `realloc` 分列。申请字节按每次申请的大小求和，扩容计入新块的完整大小。这个指标不能推算存活内存、峰值内存或实际复制字节数。原始 CSV 中的 `max_request_bytes` 为最大单次申请。每个场景单独测量，不能把子操作次数简单相加。

|操作|基线分配 + 扩容|P1 分配 + 扩容|总调用变化|基线字节|P1 字节|
|---|---:|---:|---:|---:|---:|
|`control`|0 + 0|0 + 0|—|0|0|
|`fork`|19 + 0|19 + 0|—|1200|1200|
|`fork_block`|7 + 0|7 + 0|—|448|448|
|`literal_owned`|2 + 0|2 + 0|—|142|142|
|`two_args`|5 + 0|3 + 0|-40.0%|317|77|
|`var_hook`|9.004 + 0|9.004 + 0|—|1670.25|1670.25|
|`return_only`|34 + 0|34 + 0|—|3541|3541|
|`static_args`|43 + 0|37 + 0|-14.0%|4475|4021|
|`mixed_args`|50 + 0|48 + 0|-4.0%|6003|5771|
|`forward`|43 + 2|34 + 0|-24.4%|4974|4554|
|`forward_dynamic`|53 + 2|52 + 2|-1.8%|6642|6530|
|`route`|93 + 5|58 + 0|-40.8%|14639|12903|
|`path_dynamic`|80 + 2|66 + 1|-18.3%|9645|9037|
|`host_hit`|57 + 2|45 + 0|-23.7%|7109|6401|
|`path_positional`|80 + 1|67 + 0|-17.3%|9379|8835|
|`path_named`|80 + 1|67 + 0|-17.3%|9304|8844|
|`path_both`|111 + 1|94 + 1|-15.2%|12395|11762|
|`rewrite`|87 + 2|67 + 0|-24.7%|10992|10141|
|`append`|62 + 0|55 + 1|-9.7%|7824|7402|
|`predicates`|73 + 0|67 + 0|-8.2%|10131|9814|
|`exact_1`|46 + 1|45 + 0|-4.3%|6526|6406|
|`template_1`|59 + 1|45 + 0|-25.0%|7014|6406|
|`exact_8`|130 + 8|122 + 0|-11.6%|27421|26461|
|`template_8`|234 + 8|122 + 0|-49.6%|31325|26461|
|`exact_32`|418 + 32|386 + 0|-14.2%|99061|95221|
|`template_32`|834 + 32|386 + 0|-55.4%|114677|95221|

`static_args` 和 `mixed_args` 都执行测试外部命令再返回，区别在于主机名来自字面量或变量。`two_args` 单独测量生成自有参数列表。仅应用第一步时固定 `forward` 已从 43 次分配和 2 次扩容降至 38 次分配和 2 次扩容，准备好返回串后进一步降至 34 次分配。混合 `append` 首次改成顺序拼接时每次发生 3 次扩容，预留容量后仍需要 1 次，原版为 0 次。

`--check` 启用同一进程内的相对预算，`--test` 使用 8 次执行并启用同样的检查。分配和扩容合计后，固定 `forward` 相对 `return_only` 每次最多多 1 次，`static_args` 最多多 4 次。1、8、32 条规则的无捕获模板相对同长度的逐段字面量匹配，每个请求最多多 1 次。空对照必须保持零分配。相对预算可以发现局部回退，公共路径一起变慢或一起增加分配时仍需对照历史结果。

## 两轮耗时对照

第一轮先测基线，第二轮先测 P1。每个版本每轮每个场景预热 1 秒、测量 3 秒、采集 50 个样本。表中 µs 为两轮 Criterion 线性回归斜率的算术平均，变化按未舍入值计算，负值表示耗时下降。每个样本组的原始迭代次数、耗时和 95% 置信区间见配套数据。计时程序使用正常分配器，不带计数器。小幅差异需结合两轮方向判断。

|场景|基线 µs|P1 µs|耗时变化|第一轮 / 第二轮变化|
|---|---:|---:|---:|---:|
|`path_hit`|2.120|1.672|-21.1%|-21.4% / -20.9%|
|`path_miss`|1.819|1.632|-10.3%|-12.1% / -8.5%|
|`host_hit`|2.249|1.729|-23.1%|-23.8% / -22.4%|
|`eight_matches`|9.179|5.879|-36.0%|-34.6% / -37.3%|
|`literal_match`|1.718|1.248|-27.3%|-26.3% / -28.4%|
|`path_dynamic`|3.203|2.614|-18.4%|-17.8% / -19.0%|
|`host_dynamic`|3.166|2.604|-17.8%|-17.6% / -18.0%|
|`named_only`|3.191|2.763|-13.4%|-13.2% / -13.6%|
|`positional_only`|3.222|2.734|-15.1%|-15.1% / -15.2%|
|`path_capture`|4.630|4.080|-11.9%|-12.1% / -11.7%|
|`rewrite_path`|3.727|2.941|-21.1%|-21.1% / -21.1%|
|`rewrite_host`|3.798|3.030|-20.2%|-19.5% / -21.0%|
|`rewrite_dynamic`|5.505|4.768|-13.4%|-14.8% / -12.0%|
|`predicates`|2.792|2.598|-6.9%|-5.1% / -8.7%|
|`regex_test`|1.299|1.185|-8.8%|-8.6% / -9.0%|
|`append`|2.068|2.040|-1.3%|-1.1% / -1.5%|
|`exec_dynamic`|2.868|2.805|-2.2%|-3.6% / -0.7%|
|`replace_ignore_case`|3.037|3.024|-0.4%|+0.5% / -1.3%|
|`pipeline`|6.933|5.812|-16.2%|-16.7% / -15.7%|
|`link_pipeline`|30.413|30.704|+1.0%|+2.9% / -1.0%|
|`forward/single`|1.520|1.076|-29.2%|-29.4% / -29.0%|
|`forward/dynamic`|2.287|2.273|-0.6%|+1.1% / -2.3%|
|`forward/map`|2.585|2.441|-5.6%|-5.3% / -5.8%|
|`forward/round_robin`|1.776|1.461|-17.7%|-18.2% / -17.2%|
|`forward/group`|3.755|3.153|-16.0%|-16.5% / -15.6%|
|`forward/link_group`|12.477|13.189|+5.7%|+6.3% / +5.1%|

- `pipeline` 包含主机匹配、路径重写、调用辅助链和拼接。它与下文的转发脚本 `route` 是两个不同场景。`link_pipeline` 的两轮变化方向相反。
- `forward/link_group` 对预先解析好的转发组脚本重复链接。两轮都变慢，平均增加 0.711 µs。对应的 `forward/group` 每次执行平均节省 0.602 µs。按本机测值，同一组规则复用两次即可抵消这部分额外链接耗时。频繁重载时还要考虑同时驻留的新旧执行器。
- `forward/dynamic`、`replace_ignore_case` 的两轮变化方向均不一致。`append` 合计少调用 6 次分配器，耗时仅下降 1.3%。这些场景暂不判定有明显的耗时收益。

## 并发测量

在单独的 `process_chain_load` 进程中使用 4 个 Tokio 工作线程，分别启动 1 或 4 个闭环任务。每个任务预热 128 次，同步起跑，连续执行 50,000 次。吞吐按所有任务的请求数除以最后一个任务结束前的时间计算。单次耗时包括 `fork`、`execute_lib`、结果销毁和期间的调度等待。每轮把所有任务的延迟合并后取分位数。两种测量顺序各跑 3 轮，表中每项取 6 轮的中位数。

|脚本|并发任务|吞吐 千次/s（基线 → P1）|吞吐变化|p50 µs（基线 → P1）|p99 µs（基线 → P1）|p99 变化|
|---|---:|---:|---:|---:|---:|---:|
|`forward`|1|652.7 → 911.0|+39.6%|1.4700 → 1.0500|1.7100 → 1.2850|-24.9%|
|`forward`|4|1522.5 → 1899.7|+24.8%|2.4750 → 2.0100|3.2400 → 2.6500|-18.2%|
|`route`|1|244.6 → 367.3|+50.1%|3.8200 → 2.5150|8.0100 → 5.9150|-26.2%|
|`route`|4|678.8 → 949.1|+39.8%|5.2350 → 3.9805|10.2495 → 8.0750|-21.2%|

`route` 依次执行无捕获的 `match-host`、`match-path` 和固定 `forward`。这些场景只计算转发决策，不包含请求解析、排队、网络连接或真实上游 I/O。并发结果受主机调度影响，适合做同机对照，不能直接作为网关线上吞吐或尾延迟的承诺。

## 公共解释器开销

- 固定 `forward` 和仅执行 `return` 都需要 34 次分配，但前者每次合计申请 4554 字节，后者 3541 字节。单测 `fork` 仍有 19 次分配、1200 字节，`fork_block` 有 7 次、448 字节。
- 无捕获模板与同长度的字面量规则均从 1 条时的 45 次增长至 32 条时的 386 次，表中这条脚本每增一条规则仍多 11 次分配。相同分配次数并不代表相同的 CPU 耗时。
- `size_of_val` 测得 `execute_lib` 和 `evaluate_string` 的外层 Future 在两版均为 632 和 72 字节。它看不到 Box 指向的对象。仍使用原有异步递归接口，动态变量求值和请求作用域初始化留待 P2 单独定位。下一步可分别拆测 `fork`、常用变量读取和递归调用边界，同时观察深层嵌套、取消与并发隔离。

## 测试与复现

新增用例覆盖动态参数逐个按源码顺序求值且各执行一次、外部命令收到的类型和源码、可变集合隔离、`oneof` 短路、Unicode 贪婪捕获、空段和重复 `**`、严格模式、8 层嵌套、32 个并发执行器以及等待中的命令替换被取消。网关覆盖固定地址、带权地址、跨请求复用、分组、动态目标和选择状态。

- 解释器库 233 项通过。命令行目标 234 项通过，其中 233 项与库重叠，另有 1 项 REPL 测试。`cyfs-process-chain-lint` 12 项通过。解释器 Clippy 检查通过，仍有原有的 6 条代码警告。
- Release 模式下，网关定向测试 109 项、Web3 SNI 1 项、DNS 24 项、TUN 1 项通过。未运行全工作区集成测试。
- 解释器 81 个、网关转发 6 个、JSON 4 个 Criterion 场景试跑通过，其中本轮对照计时 26 个。分配基准 26 个场景和并发基准 4 组均完成。

复测环境为 Linux x86_64，4 个可用逻辑 CPU，rustc 1.101.0，Cargo 锁文件未变。在仓库的 `src/` 目录执行。对照时分别使用 `65f2cab7` 和 `d2a6ea35`，用不同名称保存 Criterion 基线。后续 `8273b07b` 和 `74dc95cf` 只增加相对预算检查与正确性测试，使用 `--check` 复测的 26 行统计与 P1 结果逐行一致。基线版本只输出分配统计，不强制 P1 预算。

```bash
cargo test --locked -p cyfs-process-chain -- --test-threads=1
cargo test --locked -p cyfs-process-chain-lint -- --test-threads=1
cargo test --locked --release -p cyfs-gateway-lib --lib --test web3_sni -- \
  collections:: global_process_chains:: forward:: test_process_chain_http_server_ \
  test_post_hook_point_adds_header test_create_server_without_hook_point \
  test_factory test_udp_factory chain_error_body_has_no_source_location web3_sni \
  --test-threads=1
cargo test --locked --release -p cyfs-dns -p cyfs-tun --lib -- --test-threads=1
cargo clippy --locked -p cyfs-process-chain --profile test --all-targets --no-deps

cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- --test
cargo bench --locked -p cyfs-gateway-lib --bench forward -- --test
cargo bench --locked -p cyfs-gateway-lib --bench json_map -- --test
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load

tag=current
cases='^command_args/(host_hit|host_dynamic|path_hit|path_dynamic|path_miss|path_capture|rewrite_path|rewrite_dynamic|rewrite_host|pipeline|link_pipeline|predicates|append|literal_match|named_only|positional_only|regex_test|eight_matches|exec_dynamic|replace_ignore_case)$'
cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 3 \
  --save-baseline "$tag" "$cases"
cargo bench --locked -p cyfs-gateway-lib --bench forward -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 3 \
  --save-baseline "$tag" '^forward/'
```

[分配基准](../src/components/cyfs-gateway-lib/benches/process_chain_allocations.rs)和[并发基准](../src/components/cyfs-gateway-lib/benches/process_chain_load.rs)使用[同一组网关输入](../src/components/cyfs-gateway-lib/benches/support/mod.rs)，计数和计时分进程运行。两者都在测量前校验控制流层级与具体返回值。`--test` 可分别缩短到 8 次和每任务 32 次执行。Criterion 场景位于[解释器基准](../src/components/cyfs-process-chain/benches/process_chain_runtime.rs)和[网关转发基准](../src/components/cyfs-gateway-lib/benches/forward.rs)。复测时先完成构建，再串行测量，避免编译任务争用 CPU。
