# Process-chain 首轮性能优化与回归基线

整个优化分支相对本轮起点的[完整网关回归、nginx 对照及里程碑结果](gateway_milestone.md)已单独记录。

后续的静态模板、调用目标和 `forward` 参数优化见[第二轮基准与回归结果](process_chain_template_performance.md)。

2026-12-24，Linux x86_64，4 vCPU，Rust 1.101.0，Criterion 0.5.1。分支从 `d8b7684f` 开始。取本机 release 构建，串行测量，每组 50 个样本。下表为 Criterion 线性回归给出的单次耗时估计，单位为微秒。降幅按未舍入的估计值计算。

## 解释器热执行

每轮复用已链接的库，计时包括 `fork`、脚本执行和结果销毁。预热 3 秒，测量至少 8 秒。各列依次使用以下版本。

* `6fb8dfe8` 修正测试夹具，保留原始执行器。
* `19dd85dd` 只在执行错误时构造命令文本，在表达式链和 `match-result` 中借用源码。
* `a4b15a7a` 再加静态点路径预解析、根键直读和静态路径段借用。中间列留空的用例只比较首尾两版。

|基准用例|原版|只改诊断|再加变量优化|总耗时降幅|
|---|---:|---:|---:|---:|
|`empty_return/S`|1.665|—|1.056|36.6%|
|`var_read_flat/S`|3.892|2.265|1.890|51.5%|
|`var_read_path/S`|5.032|3.081|2.404|52.2%|
|`list_path_read/S`|6.271|4.134|3.583|42.9%|
|`route_prefix_pipeline/S`|15.387|—|6.912|55.1%|
|`first_ok_first_success/S`，3 项|9.926|—|3.201|67.8%|
|`first_ok_first_success/L`，16 项|19.250|3.401|3.185|83.5%|
|`first_ok_last_success/L`，16 项|50.519|—|16.300|67.7%|
|`if_elif_pipeline/L`|22.461|10.573|8.226|63.4%|

`first-ok` 示例原先在入口前顺序运行了候选 block。修正后入口先运行并退出整个 lib，首项命中的开销基本不随未执行分支数量增长。每个执行样本在计时前检查预期的返回值及控制层级。计时区传完整结果给 `black_box`，避免额外字符串转换。历史记录使用旧口径，请从修正后的夹具重新建基线。

变量计划由本次链接的 manager 持有，多个请求只共享不可变语法。每次仍从当前环境和集合读值。普通点路径在链接时拆分，动态下标、可选访问、默认值、转义和列表索引仍按原路径求值。没有新增持久化字节码、协议或配置选项。这里没有量化大规模脚本的冷启动时间和计划占用的内存。

## 路由集合

`f04d95f5` 与 `f30e54b0` 分别为新增基准后的原实现和缓存实现。每组预热 1 秒，测量至少 4 秒。临时文件位于 Linux tmpfs。路由数是合成参数，读操作对应节点服务查询常见的 6 次访问。文件中增加的是本次没有查询的 `routes`，命中对象保持不变。

|基准用例|原版|优化后|耗时降幅|
|---|---:|---:|---:|
|只读集合 6 次访问，50 条|313.582|128.518|59.0%|
|只读集合 6 次访问，900 条|3420.099|182.669|94.7%|
|可写集合 `len + contains_key + get`，50 条|52.428|0.572|98.9%|
|可写集合 `len + contains_key + get`，900 条|931.514|0.567|99.9%|

* 只读集合仍会每次重读文件。同一个集合管理器内相同源路径共享一份原文及已解析的 JSON，内容精确相同才复用，命中时按引用定位 selector。超过 4 MiB 的输入仍正常解析，读完后不长期保留。该阈值限制的是单个源文件的原文大小，解析树的内存会额外增加。
* 空文件、文件消失、损坏内容、无效 selector 保持原行为。坏数据不能返回旧授权结果。并发读取可能在首次加载或改写时重复解析。脚本拿到的嵌套集合仍各自独立。可写集合只克隆命中的值，全量遍历和 dump 仍保留快照语义。
* 这些数值只适用于所测的稳定文件和操作组合。它们不能预测端到端 QPS、尾延迟、缓存更新频繁时的收益或真实磁盘耗时。

## 服务与部署脚本

常驻服务用 `create_service_chain_executor` 连接空输出流，保留 `echo` 日志和返回值。需要检查输出的调试入口仍用 `create_process_chain_executor`。同一执行器连续派生 64 次，断言服务内存输出保持为空，调试端保留全部 64 行。此项验证的是缓冲区长度，未测长期 RSS。

Web3 的五个同目标域名合并成一个 `oneof`。集成测试加载 `src/web3-gateway/web3_gateway.yaml` 内实际的路由段，直接注入探测结果，在 QA 调用前检查转发目标、控制层级和未命中的查询域名。五个命中、普通未命中、大小写未命中和嵌套子域名都在测试中。没有访问外部 SN 或发起 TLS 握手。

另用原版网关的 `debug --repeat` 在同一组主机名和相同转发目标下单独比较判断逻辑。首项命中从 15.37 到 15.59 µs，末项命中从 28.15 到 15.53 µs，未命中从 26.06 到 16.85 µs。取 5 轮差分中位数，包含调试输入输出开销。此项只衡量规则合并，与上面的 Rust 基准口径不同。

## 正确性覆盖

本轮按用例去重，共通过 304 个测试。包括 212 个解释器测试、12 个 lint 测试、54 个网关库定向测试、1 个 Web3 路由集成测试、24 个 DNS 测试和 1 个 TUN 双请求隔离测试。TUN 测试只创建处理器，不依赖真实网卡。解释器 55 个和 JSON 4 个基准场景均通过试运行。上表计时覆盖其中的 13 个场景。

这轮使用本地组件测试，没有执行整个工作区的全部测试，也没有部署到线上。仓库兼容基线为 Beta2.2，本轮没有改动已发布的存储或协议格式。

## 复测

在 `src/` 中运行。跨版本比较应在各自独立的 checkout 中使用同一工具链、Cargo 锁文件和基准过滤器，分别设置 `CRITERION_HOME`，避免上轮残留样本。这里的脚本基准和集合基准分属两个 crate，可独立复现。新 checkout 首次解析依赖可用 Cargo 自动生成锁文件，此后加 `--locked`。

```bash
cargo test -p cyfs-process-chain --lib -- --test-threads=1
cargo test -p cyfs-process-chain-lint -- --test-threads=1
cargo test --release -p cyfs-gateway-lib --lib --test web3_sni -- \
  collections:: global_process_chains:: test_post_hook_point_adds_header \
  test_process_chain_http_server_redirect test_process_chain_http_server_error \
  test_create_server_without_hook_point test_factory test_udp_factory \
  chain_error_body_has_no_source_location web3_sni --test-threads=1
cargo test --release -p cyfs-dns -p cyfs-tun --lib -- --test-threads=1

cargo bench -p cyfs-process-chain --bench process_chain_runtime -- --test
cargo bench -p cyfs-gateway-lib --bench json_map -- --test

FILTER='execute_fork_hot/(empty_return/S|var_read_flat/S|var_read_path/S|list_path_read/S|route_prefix_pipeline/S|first_ok_first_success/[SL]|first_ok_last_success/L|if_elif_pipeline/L)$'
cargo bench -p cyfs-process-chain --bench process_chain_runtime -- \
  --noplot --save-baseline current "$FILTER"
cargo bench -p cyfs-gateway-lib --bench json_map -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 4 --save-baseline current
```

上线前还应在隔离服务上按实际文件大小、更新频率与并发度观察解析次数、CPU、进程内存和 p99，覆盖同长度原地写入、原子替换、撤权与恢复。上述修改可以按提交分开回退。
