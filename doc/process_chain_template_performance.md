# Process-chain 静态模板与命令参数预编译

2026-12-24，分支 `codex/process-chain-perf`。本轮接续[首轮性能优化](process_chain_performance.md)，将可重复使用的解析结果保存在已链接的命令上。释放旧执行器时，相应的预编译数据一起释放。未引入全局缓存、磁盘字节码、新依赖或配置开关。Beta2.2 的持久化格式与对外协议保持不变。

下一轮见[参数求值与模板捕获的分配开销](process_chain_allocation_performance.md)，涵盖分配计数、双向对照计时和并发复测。

## 适用范围

|命令|链接时完成|执行时保留|
|---|---|---|
|`match-path`、`match-host`|拆分固定模式，解析片段、捕获名和 `**`|读取输入，处理大小写、贪婪匹配和请求内的捕获结果|
|`rewrite-path`、`rewrite-host`|分别编译固定的匹配模式和替换模板，任一侧动态都允许另一侧复用|按原顺序求值，只在匹配成功后渲染和写回|
|`exec`、`invoke`、`goto`|拆分固定的库、链和块标识，`goto` 还复用内部的 `invoke` 执行器|从当前上下文查找调用目标，求实参值，保留作用域和控制流|
|`replace -i`|转义固定的搜索文本，编译大小写不敏感的正则|保留原有 Unicode 小写判断、动态搜索文本和替换值语义|
|网关 `forward`|复用已校验的 clap 参数、位置索引和可确定的内联上游节点|读取动态 URL、集合、哈希键、源 IP 和失败状态，执行轮询与选择，生成新的转发决策|

内置命令只将 `Literal` 和 `StringLiteral` 当作静态字符串。`TypedLiteral` 仍经过调用方的类型转换策略。变量、字符串插值和命令替换继续在请求中求值。无效的静态模式、替换模板或目标标识回退到原执行阶段解析，避免未执行分支报错。替换模板有错误时，仍按片段顺序处理，前面的未知捕获可先于后面的语法错误出现。`replace -i` 若超过正则编译限制，命中后会返回命令错误，消除了原有的 `unwrap` 崩溃路径。

`ExternalCommand::prepare` 是可选的链接扩展。默认只调用一次原有 `check`，沿用原命令。`forward` 使用与 `check` 相同的校验逻辑，单个错误 URL 仍在执行时失败。每个调用点持有独立的解析结果，共享原命令的轮询计数器和选择器。非字符串参数遵循原来的源文本占位规则。单独的动态 URL 可以复用位置索引，可能成为选项的字符串以及其他改变解析输入的字符串回到原 clap 解析路径。未缓存请求内容、选择结果或转发组的编码结果。

## 实测结果

组合脚本每次执行从 8.63 降到 7.01 微秒，下降 18.8%。五个 `forward` 执行场景的耗时下降 63.4% 到 73.7%，其中固定单 URL 从 5.59 降到 1.54 微秒。固定 `replace -i` 命中从 85.03 降到 3.14 微秒，代价集中在链接阶段。

单位为微秒。每轮使用 Criterion 的线性回归斜率作为每次操作耗时，主列为两轮斜率的算术平均值。变化按未舍入值计算，负数代表耗时下降。第一轮先测基线，第二轮先测优化版。两轮之间的差异可以帮助判断小幅波动，不能据此推断生产环境的吞吐量或尾延迟。

### 脚本执行

每次从同一已链接的库 `fork`，执行脚本并销毁返回值。输入放在共享父环境，局部变量在各请求内单独创建。计时前断言控制流层级和具体返回值。组合脚本依次匹配主机、改写路径、执行辅助链并拼接结果。

|场景|原版 µs|优化后 µs|耗时变化|第一轮 / 第二轮变化|
|---|---:|---:|---:|---:|
|`match-path` 命中|2.851|2.116|-25.8%|-26.3% / -25.2%|
|`match-path` 未命中|2.459|1.794|-27.1%|-29.4% / -24.7%|
|`match-path` 同时输出位置和命名捕获|5.269|4.644|-11.9%|-11.2% / -12.5%|
|`match-host` 双捕获模式|2.815|2.246|-20.2%|-21.6% / -18.8%|
|`rewrite-path` 带 `**` 尾段|4.797|3.816|-20.5%|-22.0% / -18.9%|
|`rewrite-host`|4.396|3.748|-14.8%|-15.4% / -14.1%|
|`exec --chain`|2.398|2.295|-4.3%|-5.2% / -3.4%|
|`invoke --chain`|2.808|2.670|-4.9%|-5.1% / -4.8%|
|`goto --chain`|2.741|2.573|-6.2%|-5.9% / -6.4%|
|主机匹配、路径重写、`exec` 组合|8.626|7.005|-18.8%|-19.4% / -18.2%|
|`replace -i` 固定文本命中|85.030|3.137|-96.3%|-96.3% / -96.3%|
|`replace -i` 固定文本未命中|2.626|2.629|+0.1%|+0.8% / -0.6%|

### 动态参数对照

|场景|原版 µs|优化后 µs|耗时变化|第一轮 / 第二轮变化|
|---|---:|---:|---:|---:|
|`match-path` 动态模式|3.226|3.221|-0.1%|-3.2% / +3.2%|
|`match-host` 动态模式|3.149|3.171|+0.7%|+0.0% / +1.4%|
|`rewrite-path` 模式和替换均动态|5.576|5.520|-1.0%|-2.3% / +0.3%|
|`exec` 动态目标|2.796|2.850|+1.9%|+0.4% / +3.5%|
|`replace -i` 动态搜索文本命中|85.734|85.568|-0.2%|-1.7% / +1.3%|

动态 `exec` 两轮分别增加 0.4% 和 3.5%，平均耗时增加约 1.9%。第一轮两版的 95% 置信区间有重叠。当前只能确认该场景未获得固定目标的收益，动态调用占比高的配置应单独复测。动态 `match-path` 和 `rewrite-path` 的差异在两轮之间改变方向。

### 网关转发决策

从真实的 `Forward` 外部命令取得返回值。固定地址、变量地址、集合和轮询场景校验目标 URL。分组场景会解码并检查候选地址及重试次数。校验发生在计时外，基准不发起真实连接。

|场景|原版 µs|优化后 µs|耗时变化|第一轮 / 第二轮变化|
|---|---:|---:|---:|---:|
|`forward` 单个固定 URL|5.591|1.542|-72.4%|-72.3% / -72.5%|
|`forward` 单个变量 URL|6.283|2.301|-63.4%|-63.6% / -63.1%|
|`forward` 读取单节点上游集合|7.378|2.569|-65.2%|-65.9% / -64.4%|
|`forward` 两节点轮询|6.782|1.786|-73.7%|-73.7% / -73.6%|
|`forward` 两节点强制分组和重试|10.932|3.904|-64.3%|-63.4% / -65.1%|

### 链接成本

输入是已加载的脚本。每次链接同一个 hook point 并释放结果，包含该阶段创建的命令执行器，不含 XML 加载。

|场景|原版 µs|优化后 µs|耗时变化|第一轮 / 第二轮变化|
|---|---:|---:|---:|---:|
|链接组合脚本|27.110|30.684|+13.2%|+10.8% / +15.5%|
|链接含固定 `replace -i` 的脚本|11.141|87.924|+689.2%|+675.0% / +703.6%|
|链接带重试的 `forward` 分组脚本|12.559|12.709|+1.2%|+5.0% / -2.4%|

组合脚本每次链接增加 3.57 微秒，每次执行节省 1.62 微秒。按这组输入粗估，同一脚本执行约 3 次即可覆盖新增的链接成本。`replace -i` 的链接样本从 11.14 增至 87.92 微秒，一次热执行命中节省 81.89 微秒，超过新增的 76.78 微秒链接时间。很少命中的规则仍会承担编译成本。该估算基于预热后的执行样本，未测冷启动第一次请求。

预编译对象会随每个调用点驻留。未测常驻内存、并发争用、热更新期间新旧执行器并存的峰值，也没有执行生产流量回放。发布前宜用真实规则数量和配置更新频率检查加载时间、峰值内存、请求 CPU 与 p99。现有外层 `call` 解析器对首个参数为长选项的写法有限制，集合基准采用已有语法 `forward round_robin --map $POOL`。

## 正确性与回退

本轮按测试名去重后通过 372 个用例。解释器库 225 个，命令行重复运行这些用例并额外覆盖 1 个 REPL 测试。另有 lint 12 个、网关库定向测试 108 个、Web3 路由集成测试 1 个、DNS 24 个和 TUN 1 个。没有运行整个工作区全部测试。解释器 Clippy 检查通过，仍有原有解析器、示例和工作区清单等告警。

* 补注册 `test_invoke.rs` 中已有的 5 个测试，新增覆盖严格类型转换、错误时机与优先级、空尾段和重复 `**`、Unicode、跨请求切换模式与调用目标、正则元字符转义的测试。详见 [test_precompile.rs](../src/components/cyfs-process-chain/src/test/test_precompile.rs)。
* [网关命令测试](../src/components/cyfs-gateway-lib/src/cmds/forward.rs)覆盖不同调用点共享轮询、分组重新排序、动态 URL 和非法选项、集合刷新、哈希键变化、非字符串目标、单 URL 延迟报错。网关回归还覆盖本地 HTTP 转发和 WebSocket 升级。
* [解释器基准](../src/components/cyfs-process-chain/benches/process_chain_runtime.rs)的 74 个场景、[转发基准](../src/components/cyfs-gateway-lib/benches/forward.rs)的 6 个场景和原 JSON 基准的 4 个场景均通过试跑。表中计时仅覆盖本轮新增的 25 个场景。
* 模板解析与共享工具在 `8fb52f4b`，调用目标在 `052dc100`，`replace -i` 在 `baf94bd0`，外部命令扩展和 `forward` 在 `71a945ee`。可逐项回退。若要回退共享工具，先回退调用目标和 `replace -i`。

## 复测

Linux x86_64、4 vCPU、Rust 1.101.0、Criterion 0.5.1。使用同一 Cargo 锁文件和 release 配置，关闭脚本日志，Tokio 单线程运行。每个场景预热 1 秒，至少测量 3 秒，50 个样本。串行测量期间未同时进行 Cargo 构建。对照用例在改动运行时代码前先通过测试与基准校验。

* `926bfc75` 是模板、调用目标与网关的基线，在 `81ca18ce` 上只增加测试和基准。`replace` 相关的 4 个场景在 `e982db84` 补充，单独使用修改 `replace` 前的版本对比。第一轮按各项变更分别测量，第二轮使用合并全部优化的 `71a945ee`。
* 以下命令从 `src/` 执行。若新检出尚无锁文件，先用 Cargo 生成，并在对比版本间保持一致。两边都先编译，再串行运行基准。可用 `CRITERION_HOME` 分目录保存各轮数据。对比 `926bfc75` 时筛选 `^command_args/` 中不含 `replace` 的场景，`e982db84` 仅测 `^command_args/(link_)?replace_`。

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

cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 3 \
  --save-baseline current '^command_args/'
cargo bench --locked -p cyfs-gateway-lib --bench forward -- \
  --noplot --sample-size 50 --warm-up-time 1 --measurement-time 3 \
  --save-baseline current '^forward/'
```
