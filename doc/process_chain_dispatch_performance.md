# Process-chain 的命令分派与异步分配

2026-12-25，分支 `codex/process-chain-perf`。以 [P3.1](process_chain_request_performance.md) 为对照，只在基线上补了用例和测量工具。目标是缩短每次请求从已链接命令到返回结果的路径。下文把纯解释器、HTTP Handler 和本机 TCP 分开测量。

单线程执行固定单目标 `forward` 时，每请求的分配器调用从 11 次降至 9 次，申请字节从 2453 降至 725，累计申请量降低 70.4%。分派负载中固定转发吞吐提高 8.5%，动态地址提高 10.2%，两级路由提高 5.8%，三者 12 轮均改善。动态 `return` 和单独执行 `accept` 的吞吐分别下降 3.3%、2.1%。本机 TCP 两级转发吞吐变化为 −0.1%，未观察到稳定的端到端收益。

动态返回的分派对照、分层测量与候选方案见 [P3.3 实验记录](process_chain_dynamic_research.md)。

## 执行路径和兼容边界

|提交|改动|
|---|---|
|`c5dae896`|在 P3.1 的 `06e3299a` 上增加脚本语义测试、[分派场景](../src/components/cyfs-gateway-lib/benches/support/mod.rs)和 `--dispatch` 模式，用作基线|
|`583e4544`|[控制命令](../src/components/cyfs-process-chain/src/cmd/control.rs)、动作和[纯标量比较](../src/components/cyfs-process-chain/src/cmd/match_.rs)在链接时准备结果|
|`c32fa68f`|[外部命令](../src/components/cyfs-process-chain/src/cmd/external.rs)可选择同步完成，网关的 [Forward](../src/components/cyfs-gateway-lib/src/cmds/forward.rs) 仅在命中已准备的固定单目标时启用|
|`97aba506`|通过 [CommandExecutor::dispatch](../src/components/cyfs-process-chain/src/cmd/cmd.rs) 一次取得结果或原有的异步 Future，省去动态命令先探测再调用的第二次虚分派|
|`34d3c5e9`|`return`、`error`、`exit` 和 `break` 共用动态求值实现，省去运行时的可选参数分支|
|`15e48b54`|在[表达式执行处](../src/components/cyfs-process-chain/src/block/exec.rs)直接分派，合并一层异步函数，出错时保留命令和表达式两层诊断|
|`04be50e0`|在块、行、表达式序列内只返回控制结果、短路结果或最后结果，减少跨 `await` 保留的临时值|
|`b4dd0e8d`|为新增的全部 11 种分派场景设定分配预算，未改运行时代码|
|`26d1e789`|针对首轮 Criterion 观察到的退化，补测实时映射池和双节点轮询的分配开销|
|`a597a774`|只读选择时借用已准备的节点和 URL，复用映射池的节点数组，按准确长度生成单目标决策字符串|

- 链接阶段只处理省略的返回值、不可变标量、`accept/reject/drop` 以及所有参数均为固定标量的 `eq/ne/oneof`。比较复用原有类型规则、`--loose` 和 `--ignore-case`。执行时仍按控制流决定哪些命令被访问，不跨语句消除代码。字符串结果保持独立所有权。
- 变量、命令替换、列表和映射仍按请求求值。混合参数的 `oneof` 保留从左到右的短路。无后续用途的中间结果在执行下一项前释放。如果这个结果持有某个自定义集合的最后一个引用，其 `Drop` 可能更早发生。扩展应在需要的作用域内自行持有资源。
- 原有 `exec` 入口和异步插件实现可以继续使用。解释器只在执行到具有固定标量参数的外部命令时调用 `try_exec_ready`。默认返回 `None`。实现若返回 `None`，应保证没有副作用，之后会执行一次异步方法。返回 `Some(Err(_))` 直接走已有错误处理。自定义插件的同步分支应只做短时、非阻塞工作。
- 固定 `forward` 仍核对参数数量与包含权重的原始目标。匹配时跳过外层命令和内层插件的两次装箱，仍需复制返回的决策字符串。动态地址、轮询、映射、分组和参数不符时使用原来的异步逻辑。没有更改脚本语法、配置、持久化或转发协议。
- 轮询和 IP 哈希仍按请求选择，不缓存选中的目标。纯映射池直接使用本次请求解析的节点数组，混用固定列表和映射池时才复制固定列表并按原顺序追加。需要转交所有权的分组计划仍使用自有节点。

## 测量方法

使用 Linux x86_64、KVM 虚拟机的 4 个逻辑 CPU、Rust 1.101.0 和 Cargo bench 优化构建。没有绑核。各轮以相同输入交替运行不同版本。表内绝对值为各版本的中位数。变化百分比是同一轮里先算 `最终版 / 基线 - 1`，再取所有轮的中位数，因此可能与两列中位数直接相除不同。括号为改善轮数 / 总轮数，持平不计入改善。吞吐越高越好，延迟和分配越低越好。

[负载基准](../src/components/cyfs-gateway-lib/benches/process_chain_load.rs)和[分配基准](../src/components/cyfs-gateway-lib/benches/process_chain_allocations.rs)是不同进程。计时使用系统默认分配器。解释器场景先解析、链接并校验结果，每次计入 `fork()`、`execute_lib()` 和结果销毁，截止到生成转发决策。每次请求单独计时，单轮延迟分位数汇总该轮所有工作线程的样本。短场景会受到读时钟、调度和代码布局影响。

## 分配和异步状态

单线程预热 12 次后测 256 次，取 3 轮中位数。每个数值单元格依次列出每请求的分配与扩容总次数、累计申请字节。扩容按新块大小计入，未测常驻内存。`forward_map` 和 `forward_round_robin` 的左列来自补充优化前的 `26d1e789`，其余均以 P3.1 为基线。

|操作|P3.1|P3.2|
|---|---:|---:|
|`fork`|5 / 480|5 / 480|
|`flat_read`|10 / 1137|10 / 1137|
|`many_lines`|18 / 4896|9 / 696|
|`dispatch_return`|10 / 1120|9 / 696|
|`dispatch_dynamic_return`|10 / 1137|10 / 1137|
|`dispatch_forward`|11 / 2453|9 / 725|
|`dispatch_call`|11 / 2453|9 / 725|
|`dispatch_dynamic_forward`|23 / 2781|20 / 2735|
|`dispatch_route`|15 / 4354|13 / 2626|
|`dispatch_eq8`|18 / 4896|9 / 696|
|`dispatch_ne8`|18 / 4896|9 / 696|
|`dispatch_oneof8`|18 / 5024|9 / 696|
|`dispatch_dynamic_eq8`|26 / 5056|25 / 4632|
|`dispatch_accept`|10 / 715|9 / 699|
|`http_request`|6 / 741|6 / 741|
|`http_map`|14 / 1781|14 / 1781|
|`http_register`|40 / 4157|40 / 4157|
|`http_return`|106 / 23357|105 / 22933|
|`http_route`|115 / 26386|114 / 25962|
|`http_pre_post`|158 / 30061|157 / 29637|
|`forward_map`|28 / 3245|24 / 3071|
|`forward_round_robin`|20 / 2650|13 / 2485|

`execute_lib` 的 Future 大小依次为 1080、976、920 字节，后两次变化分别来自合并异步层和精简循环。最终比 P3.1 缩小 14.8%。这是编译器为状态机保留的大小，不能重复计入每请求节省的堆分配。动态比较中的 1 次分配节省来自最后的固定 `return`，每次动态比较仍需求值。

`--check` 以同进程测量的分配器调用次数为参照。固定返回相对 `fork` 最多增加 4 次。固定动作、固定单目标转发、显式 `call forward` 和三组纯标量比较不超过固定返回。动态返回、两级路由、动态转发和八次动态比较分别最多增加 1、4、11 和 16 次。实时映射池和双节点轮询分别最多增加 15 和 4 次。共运行 57 个测量场景，所有新增场景都有预算断言。

## 单线程分派

`--dispatch` 使用一个独立线程和单线程 Tokio，预热 128 次，测 40,000 次。基线、`04be50e0` 和最终版以 6 种顺序各测两轮。固定转发直接使用目标 URL，`dispatch_call` 显式调用带权重的单目标，`dispatch_route` 先匹配主机与路径。名称以 8 结尾的场景连续执行八个比较，再执行固定返回。此处只比较完整脚本的费用，不能把八次常量比较的结果外推到动态路由。

|场景|并发|千次/s|吞吐变化|p50 ns|p50 变化|p99 变化|
|---|---:|---:|---:|---:|---:|---:|
|`dispatch_return`|1|1640.0 → 1657.2|+0.9% (9/12)|570.0 → 560.0|-0.9%|+3.0%|
|`dispatch_dynamic_return`|1|1384.9 → 1339.3|-3.3% (0/12)|670.0 → 695.0|+3.0%|+5.2%|
|`dispatch_forward`|1|1493.1 → 1624.3|+8.5% (12/12)|630.0 → 580.0|-7.9%|-8.7%|
|`dispatch_call`|1|1495.5 → 1613.2|+7.6% (12/12)|620.0 → 575.0|-8.0%|-7.1%|
|`dispatch_dynamic_forward`|1|611.5 → 675.5|+10.2% (12/12)|1570.0 → 1415.0|-9.6%|-9.0%|
|`dispatch_route`|1|700.4 → 741.1|+5.8% (12/12)|1360.0 → 1290.0|-5.1%|-5.0%|
|`dispatch_eq8`|1|616.8 → 915.1|+48.4% (12/12)|1560.0 → 1045.0|-33.1%|-33.8%|
|`dispatch_ne8`|1|597.0 → 917.0|+52.9% (12/12)|1610.0 → 1040.0|-35.4%|-36.2%|
|`dispatch_oneof8`|1|540.5 → 917.5|+69.9% (12/12)|1790.0 → 1040.0|-41.8%|-41.4%|
|`dispatch_dynamic_eq8`|1|389.5 → 394.1|+1.6% (11/12)|2470.0 → 2425.0|-2.0%|-0.8%|
|`dispatch_accept`|1|1700.9 → 1666.4|-2.1% (1/12)|550.0 → 560.0|+1.8%|+3.8%|

精简循环对重复命令最有帮助。在此前 `04be50e0` 的 12 轮实验中，相对 `15e48b54`，三组固定比较吞吐再提高 9.2% 至 9.5%，八次动态比较提高 3.2%。固定转发吞吐基本持平。对于单个 `accept`，本来只需一个很小的装箱，省下 16 字节后耗时反而略增。最终对照中动态返回的 p50 中位数增加 25 ns，12 轮吞吐均下降。同批的 `04be50e0` 该项吞吐已经下降 2.8%，最后的网关选路优化与它相比持平。这两个短脚本需要继续跟踪。

## 并发和 HTTP

- 默认模式在 4 个 Tokio 工作线程上启动 1 或 4 个任务，每个任务预热 128 次，测 50,000 次，基线及最终版交替顺序测 16 轮。
- `--threads` 使用独立 OS 线程，每个线程独立运行 Tokio，预热 128 次。纯脚本每线程测 40,000 次，HTTP Handler 每线程测 8,000 次，交替顺序测 10 轮。`http_route` 由 Host 和路径匹配后返回固定 302 重定向，`http_pre_post` 还执行后置脚本。`duplex_route` 通过进程内 Hyper HTTP/1.1 连接发送 8,000 次请求。
- `--loopback` 使用 `127.0.0.1:0`，客户端、服务和上游在同一单线程运行时内。每个场景在同一客户端连接预热 20 次，测 300 次，交替顺序测 12 轮。前两项校验 302 和 Location。后两项访问 HTTP 上游并校验 200、响应体和路径，每轮每个版本每项均观察到 300 个新上游连接。

|场景|并发|千次/s|吞吐变化|p50 ns|p50 变化|p99 变化|
|---|---:|---:|---:|---:|---:|---:|
|`forward`|1|1498.5 → 1595.9|+6.1% (15/16)|620.0 → 580.0|-6.5%|-6.3%|
|`forward`|4|2532.3 → 2642.1|+4.5% (12/16)|1500.0 → 1425.0|-4.7%|-2.5%|
|`route`|1|682.9 → 723.1|+5.7% (14/16)|1360.0 → 1280.0|-5.8%|-3.5%|
|`route`|4|1527.5 → 1480.3|+1.3% (9/16)|2455.5 → 2470.0|-2.0%|-4.3%|
|`thread_forward`|1|1485.2 → 1613.4|+8.5% (10/10)|630.0 → 575.0|-9.4%|-9.6%|
|`thread_forward`|4|2801.5 → 2839.6|+1.2% (6/10)|1345.0 → 1304.5|-2.2%|+1.6%|
|`thread_route`|1|698.5 → 736.1|+5.9% (9/10)|1365.0 → 1295.0|-5.5%|-5.0%|
|`thread_route`|4|1342.8 → 1310.7|-1.4% (4/10)|2820.0 → 2865.0|+1.4%|-3.7%|
|`http_return`|1|146.9 → 146.8|+0.5% (6/10)|6570.0 → 6540.0|-0.2%|-1.7%|
|`http_return`|4|518.7 → 538.5|+2.3% (6/10)|7115.0 → 6965.0|-2.3%|-4.2%|
|`http_route`|1|117.4 → 117.5|+0.6% (6/10)|8195.0 → 8125.0|-0.7%|+0.9%|
|`http_route`|4|425.9 → 432.5|+4.6% (8/10)|8765.0 → 8685.5|-1.1%|-3.4%|
|`http_pre_post`|1|87.2 → 88.8|+2.1% (7/10)|11050.0 → 10810.0|-1.8%|-1.9%|
|`http_pre_post`|4|301.8 → 315.3|+0.8% (6/10)|11890.0 → 11920.0|+0.3%|-1.1%|
|`duplex_route`|1|73.0 → 70.4|-3.0% (3/10)|13360.0 → 13725.0|+1.2%|+3.5%|
|`tcp_return`|1|41.9 → 41.6|-1.1% (3/12)|23110.0 → 23315.5|+1.0%|+4.0%|
|`tcp_route`|1|36.4 → 36.1|-0.3% (5/12)|26754.5 → 26789.5|-0.1%|+1.1%|
|`tcp_forward`|1|7.8 → 7.7|-0.5% (3/12)|125255.5 → 125494.5|+0.4%|+2.2%|
|`tcp_route_forward`|1|7.4 → 7.4|-0.1% (5/12)|130445.0 → 130820.0|+0.1%|-0.4%|

四个 Tokio 任务的固定转发吞吐提高 4.5%，p99 降低 2.5%。四个独立线程的两级路由吞吐下降 1.4%，p99 降低 3.7%。四线程 HTTP Handler 路由吞吐提高 4.6%，但单线程只有 0.6%。HTTP 重定向只省掉脚本返回时的一次分配，回环转发还包含建连和上下游 I/O。高并发和回环结果受虚拟机调度影响，不能据此推算生产容量。

## Forward 独立复核

[Criterion 的 forward 基准](../src/components/cyfs-gateway-lib/benches/forward.rs)只到生成决策，`link_group` 单独测链接。每次预热 0.4 秒，目标测量时间 1 秒，30 个样本，5000 次重采样。在 `04be50e0` 第一批 4 轮观察到映射池耗时增加 3.3%，再测 4 轮后合计 8 轮中有 7 轮偏慢，中位数增加 3.0%。补充选路优化后，重新交替运行 P3.1 与最终版各 8 轮，以下只列这组最终对照。

|场景|纳秒/次|耗时变化|
|---|---:|---:|
|`dynamic`|1555.8 → 1381.3|-10.8% (8/8)|
|`group`|2621.1 → 2645.3|+1.3% (2/8)|
|`link_group`|13244.0 → 13414.2|+1.4% (1/8)|
|`map`|1721.3 → 1536.6|-10.6% (8/8)|
|`round_robin`|1006.3 → 785.4|-21.8% (8/8)|
|`single`|611.6 → 529.7|-13.8% (8/8)|

固定单目标、动态单目标、实时映射池、双节点轮询在 8 轮中都更快。映射池相对 P3.1 的耗时从首轮实验的 +3.0% 变为最终的 −10.6%。双节点轮询减少了预编译节点列表和 URL 的复制，耗时降低 21.8%。这组脚本没有真实上游 I/O。分组转发执行和分组链接分别增加 1.3% 和 1.4%，不能把普通选路的改善推广到分组模式。链接发生在加载脚本时，执行成本才会随请求量累加。

## 验证范围

- 在运行时改动前先验证新增的 3 项解释器测试和 8 项转发相关测试。最终 [分派回归](../src/components/cyfs-process-chain/src/test/test_dispatch.rs)覆盖标量类型、缺省值、控制作用域、集合隔离、短路、空序列、动态输入、`break`、异步挂起、插件回退和完整错误诊断。网关补测已准备命令收到不同目标、不同请求使用不同映射池，以及固定节点和映射池的合并顺序。
- 解释器库 250 项、命令行目标 251 项、lint 12 项通过，库和命令行有重复用例。Clippy 执行完成，6 处已有警告位于解析器、exec 命令与 TCP 示例。
- 网关 Release 定向回归 170 项及 Web3 SNI 集成测试 1 项通过。覆盖 HTTP 请求映射与服务、转发、全局链及部分 TCP/RTCP 钩子。未运行整个工作区集成测试。
- Criterion 试跑通过解释器 94 项、转发 6 项、JSON 4 项，负载试跑包括进程内连接和本机 TCP。

## 复测命令

在工作树的 `src/` 下执行。各版本先分别编译并保存可执行文件，计时阶段串行运行，避免同时编译。仅 `--loopback` 模式需要本机回环套接字。

```bash
cargo test --locked -p cyfs-process-chain -- --test-threads=1
cargo test --locked -p cyfs-process-chain-lint -- --test-threads=1
cargo test --locked --release -p cyfs-gateway-lib --lib --test web3_sni -- \
  collections:: global_process_chains:: forward:: server::http_server::tests:: server::server::tests:: \
  test_factory test_udp_factory chain_error_body_has_no_source_location web3_sni \
  test_tcp_stack_source_vars_ test_tcp_stack_untrusted_proxy_header_is_not_parsed \
  test_rtcp_on_new_tunnel_hook_point_rejects_source_device --test-threads=1
cargo clippy --locked -p cyfs-process-chain --profile test --all-targets --no-deps
cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- --test
cargo bench --locked -p cyfs-gateway-lib --bench forward --bench json_map -- --test
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load -- --test --loopback
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load -- --dispatch
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load -- --threads
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load -- --loopback
cargo bench --locked -p cyfs-gateway-lib --bench forward -- \
  --noplot --sample-size 30 --warm-up-time 0.4 --measurement-time 1 --nresamples 5000
```
