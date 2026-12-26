# cyfs-process-chain 性能测试设计与执行计划

网关级回归见[双版本与 nginx 基准](../../../../benches/gateway/README.md)和[合并主干复测](../../../../doc/gateway_main_crosscheck.md)。建议在解释器微基准以外复跑跨版本脚本、TCP 分片与字节流检查，并分别保留计划发送前等待、实际往返和恢复时间。

本文档用于规划 `cyfs-process-chain` 的性能测试方法、基准矩阵、执行节奏与报告输出方式。

这不是一份“先跑几个 benchmark 看看”的临时笔记，而是面向后续长期演进的性能基线方案。目标是让新命令、新控制流能力和 JS external 扩展都能被稳定纳入回归分析，而不是每次只凭感觉判断是否变慢。

- crate: `cyfs-process-chain`
- status: draft, implementation-ready
- updated: `2026-04-23`

## 1. 文档目标

本计划要解决的不是单一命令快不快，而是以下几个工程问题：

1. 把 `process-chain` 的真实执行成本拆开测清楚：
   - parse
   - link
   - request hot path execute
2. 为当前项目里已经存在的典型脚本形态建立稳定 baseline，而不是只做脱离上下文的 micro-benchmark。
3. 为后续优化提供统一的判断口径：
   - 慢在冷启动还是热执行
   - 慢在变量解析还是命令组合
   - 慢在 built-in 还是 JS external
4. 让 benchmark 用例尽量复用现有测试中已经稳定的脚本形态，避免文档和实现脱节。

## 2. 基于当前实现的性能分层

从当前代码路径看，`cyfs-process-chain` 的性能必须至少拆成以下几层。

### 2.1 Parse 层

这层对应脚本从文本进入内部结构的成本，核心路径包括：

- `ProcessChainXMLLoader::load_process_chain_lib(...)`
- `ProcessChainJSONLoader::load_process_chain_lib(...)`
- `BlockParser::parse(...)`

这层主要覆盖：

- XML/JSON 解析
- block 文本拆行
- typed literal 识别
- `if/case/for/match-result` 语法树构建
- `ListLiteral` / `MapLiteral` 结构化字面量解析

### 2.2 Link 层

这层对应“已经 parse 完成的脚本”进入可执行态的成本，核心路径包括：

- `ProcessChainManager::link(...)`
- `ProcessChain::link(...)`
- `BlockCommandLinker::link(...)`
- `CommandParserFactory` 查找 parser
- external command 自动重写为 `call <name> ...`

这层主要覆盖：

- 命令 parser 解析
- executor 绑定
- 正则、模板、路径 matcher 等 link-time 校验和预处理
- 链式 script clone + link 的固定成本

### 2.3 Execute 层

这层对应请求热路径上的重复执行成本，核心路径包括：

- `HookPointExecutor::execute_lib(...)`
- `HookPointExecutor::prepare_exec_lib(...)`
- `ProcessChainLibExecutor::execute_lib(...)`
- `ProcessChainExecutor::execute_chain(...)`
- `BlockExecuter::execute_block(...)`
- `BlockExecuter::execute_expression_chain(...)`
- `CommandArgEvaluator::evaluate(...)`

这层主要覆盖：

- env lookup / path traversal
- command arg 求值
- expression chain 短路
- control flow 分支
- `capture` / `match-result` / `first-ok` 等结果编排
- helper / exec / invoke 的跨 block 或跨 chain 调用

### 2.4 JS External 层

这层需要单独看，不应和纯 built-in case 直接混在一个基线里。核心路径包括：

- `HookPointEnv::register_js_external_command(...)`
- `BlockCommandLinker` 对 external command 的 `call` 重写
- `src/js/exec.rs` 中的 JS 执行与结果封装

这层需要至少区分：

- JS command register/load 成本
- JS external hot execute 成本
- typed result wrapper 转换成本

## 3. 设计原则

### 3.1 冷启动和热路径必须分开

以下三类数字绝不能混在一个 benchmark 里：

1. parse
2. link
3. execute

如果把它们混在一起，最终只能得到一个“总耗时”，无法指导优化。

### 3.2 第一阶段优先测真实脚本组合

`process-chain` 的开销热点通常不在孤立命令本身，而在命令组合与数据流转：

- `strip-prefix + split + append`
- `parse-uri + parse-query + query-get + build-uri`
- `case when`
- `first-ok`
- `match-result`

所以第一阶段要优先建立组合基线；单条命令 micro-bench 只在必要时补充。

### 3.3 benchmark fixture 必须贴近现有项目脚本

优先从已有测试脚本演化基准，而不是重新发明一套“实验室脚本”。当前最适合复用的来源是：

- `src/test/test_string_match_commands.rs`
- `src/test/test_first_ok.rs`
- `src/test/test_match_result.rs`
- `src/test/test_case.rs`
- `src/test/test_invoke.rs`
- `src/test/test_collection_literal.rs`
- `src/test/test_js_external.rs`

### 3.4 热执行 benchmark 必须做到 link once, execute many

对热路径 benchmark：

- parse/link 必须在 benchmark iteration 外完成
- iteration 内只保留真正要测的 execute 路径

否则热路径数字会被冷启动成本污染。

### 3.5 stateful 场景必须显式隔离迭代

当前执行器里：

- `ProcessChainLibExecutor::execute_lib(self)` 会消费 executor
- `ProcessChainLibExecutor::fork()` 会创建新的执行上下文
- `Context::fork_block()` / `fork_chain()` 会复用或派生不同层级 env

因此任何会写 env 或 collection 的 benchmark，都必须在每轮迭代里重新拿到隔离态，推荐做法是：

- 基于一个预先准备好的 `ProcessChainLibExecutor`
- 每轮调用 `fork()`
- 然后执行 `execute_lib()`

## 4. 第一阶段测试边界

### 4.1 纳入第一阶段

第一阶段优先覆盖以下内容：

- 语言层：
  - 变量读取
  - path 访问
  - command arg 求值
  - `if/case/match-result/first-ok`
  - List/Map literal 与字段访问
- 运行时层：
  - `link_hook_point(...)`
  - `prepare_exec_lib(...)`
  - `execute_lib(...)`
  - `execute_chain(...)`
- 扩展层：
  - JS external 最小调用
  - JS external typed map/set result

### 4.2 暂不作为第一阶段核心目标

以下内容不放入第一阶段 baseline：

- 网关 HTTP/TCP 收发本身的开销
- DNS/TLS/网络 I/O
- file/json backend 持久化吞吐
- 大规模 collection 持久化读写
- REPL 交互性能
- 整个网关服务的端到端 QPS

这些内容可以后续做补充场景，但不应污染 `process-chain core runtime` 的基线。

## 5. 基准类型定义

建议把 benchmark 明确拆成以下类型。

### 5.1 T0: `parse_only`

目标：

- 只测脚本文本到 `ProcessChainLibRef` 的成本

建议实现：

- 直接调用 `ProcessChainXMLLoader::load_process_chain_lib(...)`
- 不把 `HookPoint::add_process_chain_lib(...)` 混进去

适用场景：

- 大脚本 parse 成本
- 复杂 block 语法成本
- typed literal / collection literal 密集场景

### 5.2 T1: `link_only`

目标：

- 只测已 parse 脚本的 link 成本

建议实现：

- 先创建 `HookPoint`
- 先完成 `load_process_chain_lib(...)`
- iteration 内只测 `hook_point_env.link_hook_point(&hook_point)`

适用场景：

- rewrite/match/template/regex 预处理成本
- external command 绑定成本
- 大脚本多 block link 成本

### 5.3 T2: `prepare_exec_only`

目标：

- 单独测请求级执行前准备成本

建议实现：

- 先完成 link，拿到 `HookPointExecutor`
- iteration 内只测 `prepare_exec_lib(lib_id)`

适用场景：

- 评估“每次请求重新准备执行器”的固定开销

### 5.4 T3: `execute_api_hot`

目标：

- 测用户最直接会走到的公开执行路径

建议实现：

- 先完成 link
- iteration 内调用 `HookPointExecutor::execute_lib(lib_id)` 或 `execute_chain(lib_id, chain_id)`

特点：

- 包含 `prepare_exec_lib(...)`
- 更贴近公开 API 视角

### 5.5 T4: `execute_fork_hot`

目标：

- 测尽可能接近纯 runtime 的热执行成本

建议实现：

- benchmark 外先创建 `base_exec = linked.prepare_exec_lib(lib_id)?`
- iteration 内执行 `base_exec.fork().execute_lib().await`

特点：

- 不再重复 lib 查找
- 不重复 link
- 只保留每轮请求必要的上下文隔离和脚本执行

### 5.6 T5: `js_register_and_execute`

目标：

- 把 JS external 的 register/load 和 hot execute 分开测

建议拆成两个 benchmark：

- `js_register_only`
- `js_execute_hot`

## 6. 推荐 benchmark 框架与组织方式

### 6.1 第一阶段采用 Criterion

建议在 crate 下新增：

```text
src/components/cyfs-process-chain/benches/
  process_chain_runtime.rs
  common/
    mod.rs
```

推荐原因：

- 统计结果稳定，适合做长期回归
- 支持 warm-up / sample size / baseline compare
- 适合输出 change %
- 比手写 `Instant::now()` 循环更可靠

### 6.2 Cargo 配置建议

建议在 `src/components/cyfs-process-chain/Cargo.toml` 中增加 benchmark 入口：

```toml
[dev-dependencies]
criterion = { version = "0.5", features = ["async_tokio"] }

[[bench]]
name = "process_chain_runtime"
harness = false
```

说明：

- 如果 workspace 已经引入 Criterion，可按 workspace 版本统一
- 这里不强制写死版本，以上仅作为推荐起点

### 6.3 Tokio runtime 建议

对于当前第一阶段 benchmark，建议使用：

- `tokio::runtime::Builder::new_current_thread()`

原因：

- 减少 runtime 调度噪音
- 当前基准主要测脚本执行，不需要额外并发吞吐

如果后续要测真正依赖并发 I/O 的 external 场景，再单独切到 multi-thread runtime。

## 7. 目录与 helper 设计

建议把 bench helper 显式做成小型夹具层，不要直接在 benchmark body 里堆初始化代码。

### 7.1 推荐 helper

建议至少抽出以下 helper：

- `build_hook_point_from_xml(lib_id, xml) -> HookPoint`
- `build_hook_point_env(case_name) -> HookPointEnv`
- `register_js_commands(env, commands) -> Result<(), String>`
- `link_executor(env, hook_point) -> HookPointExecutorRef`
- `prepare_base_exec(linked, lib_id) -> ProcessChainLibExecutor`
- `black_box_result(ret)`

### 7.2 helper 的约束

- 不要在 helper 里初始化 `simplelog`
- 不要在 helper 里创建每轮唯一的临时目录
- 不要在 helper 里隐式修改全局 logger 级别
- 所有输入都要固定

### 7.3 数据目录策略

`HookPointEnv::new(...)` 需要 `data_dir`，但第一阶段大部分 benchmark 不需要真实文件 I/O。

因此建议：

- 每个 benchmark case 创建一个固定目录
- 在整个 benchmark 进程生命周期内复用
- 不在 iteration 内做 `create_dir_all`

否则会把文件系统噪音带进结果。

## 8. benchmark 环境规范

所有正式 benchmark 都应满足以下要求。

### 8.1 编译配置

- 只看 `release`
- 建议运行前设置 `CARGO_INCREMENTAL=0`
- benchmark 报告中必须写明 commit 和 build profile

### 8.2 日志

当前项目里的测试通常会初始化 `simplelog`，但 benchmark 不应该这样做。

建议：

- benchmark 进程不初始化 logger
- 并显式设置 `log::set_max_level(log::LevelFilter::Off)` 或至少保持 `Error`

否则 `BlockExecuter`、`ProcessChainExecutor` 等路径上的 `log!` 会明显污染结果。

### 8.3 机器环境

建议报告中至少记录：

- CPU 型号
- 核数 / 线程数
- 内存大小
- OS / kernel
- governor / power mode
- 是否在物理机还是虚拟机

正式对比时建议：

- 同一台机器
- 同一电源模式
- 关闭明显后台任务
- 不与其他高负载 benchmark 并行

### 8.4 重复执行

每轮正式报告建议：

- 同一套 benchmark 连续跑 3 次
- 以 Criterion 结果为主
- 人工报告里记录 3 次中的中位表现，而不是只截一次最好的数字

## 9. 输入规模分层

只做一个输入规模通常不够，因为很多命令是非线性扩展的。第一阶段建议统一使用 `S/M/L` 三档。

| 维度 | S | M | L |
| --- | --- | --- | --- |
| path segments | 4 | 12 | 32 |
| query pairs | 4 | 16 | 64 |
| `first-ok` candidates | 3 | 8 | 16 |
| `case when` branches | 3 | 8 | 16 |
| list/map literal entries | 4 | 16 | 64 |
| JS typed map keys | 4 | 16 | 64 |
| JS typed set items | 4 | 16 | 64 |

补充约束：

- `S` 要贴近典型网关请求
- `M` 用于观察常规扩容趋势
- `L` 用于找出明显非线性热点

并不是每个 case 都必须做满三档，但每类热点至少要有一个支持规模放大的 case。

## 10. 第一阶段 benchmark 矩阵

下面的矩阵按优先级排序，并尽量映射到当前已有测试语义。

### 10.1 P0: 基础基线

| case | 类型 | 主要测量路径 | 参考来源 | 说明 |
| --- | --- | --- | --- | --- |
| `parse_empty_return_xml` | T0 | XML parse + `BlockParser::parse` | 新增最小脚本 | parse 下限 |
| `link_empty_return_lib` | T1 | `ProcessChainManager::link` | 新增最小脚本 | link 下限 |
| `prepare_exec_empty_return` | T2 | `prepare_exec_lib` | 新增最小脚本 | 每次执行准备成本 |
| `execute_empty_return_api` | T3 | `HookPointExecutor::execute_lib` | 新增最小脚本 | 公开 API 热路径下限 |
| `execute_empty_return_fork` | T4 | `fork + execute_lib` | 新增最小脚本 | 尽量接近纯 runtime 下限 |
| `var_read_flat` | T4 | `CommandArgEvaluator::evaluate_var_expression` | 参考 `test_var.rs` | 单层变量读取 |
| `var_read_path` | T4 | env path traversal | 参考 `test_var.rs` | 嵌套 map path |
| `list_path_read` | T4 | list index path traversal | 参考 `test_list.rs` / `test_var.rs` | List path 成本 |

### 10.2 P1: 与网关脚本最相关的组合

| case | 类型 | 参考来源 | 核心组合 | 优先级 |
| --- | --- | --- | --- | --- |
| `route_prefix_pipeline` | T4 | `test_string_match_commands.rs` | `strip-prefix + split --skip-empty + append` | P1 |
| `host_classify_pipeline` | T4 | `test_string_match_commands.rs` | `parse-authority + oneof/match-host` | P1 |
| `uri_query_pipeline` | T4 | `test_string_match_commands.rs` | `parse-uri + parse-query + query-get + build-uri` | P1 |
| `match_capture_pipeline` | T4 | `test_string_match_commands.rs` | `match-path --capture + --capture-named + path read` | P1 |
| `first_ok_success` | T4 | `test_first_ok.rs` | `first-ok` 第 2 个候选成功 | P1 |
| `first_ok_all_fail` | T4 | `test_first_ok.rs` | `first-ok` 全失败 | P1 |
| `case_when_pipeline` | T4 | `test_case.rs` | `case when` 多分支判定 | P1 |
| `match_result_flow` | T4 | `test_match_result.rs` | `match-result + branch scope restore` | P1 |

### 10.3 P1: 结构化值与调用

| case | 类型 | 参考来源 | 核心组合 | 优先级 |
| --- | --- | --- | --- | --- |
| `literal_and_access` | T4 | `test_collection_literal.rs` | map/list literal + path access | P1 |
| `invoke_helper_return` | T4 | `test_invoke.rs` | helper/invoke + typed payload read | P1 |
| `capture_status_value` | T4 | `capture.rs` 与相关测试模式 | `capture --value --status --ok` | P1 |
| `map_reduce_external_vars` | T4 | `map.rs` / `test_collection.rs` | `map` 遍历中读取 `__key/__value` external env | P1 |

### 10.4 P2: JS external

| case | 类型 | 参考来源 | 核心组合 | 说明 |
| --- | --- | --- | --- | --- |
| `js_register_bool` | T5 | `test_js_external.rs` | `register_js_external_command` | 冷路径，不与 built-in 混比 |
| `js_execute_bool` | T4/T5 | `test_js_external.rs` | 最小 JS bool/classify | 最小 external hot call |
| `js_execute_map_result` | T4/T5 | `test_js_external.rs` | JS typed map result | 关注 wrapper 转换 |
| `js_execute_set_result` | T4/T5 | `test_js_external.rs` | JS typed set result | 关注 wrapper 转换 |

## 11. case 设计细则

### 11.1 `route_prefix_pipeline`

建议脚本形态：

- 输入 `REQ.path`
- 执行 `strip-prefix`
- 执行 `split --skip-empty`
- 读取 `$parts[0]` / `$parts[1]`
- `append` 输出结果

原因：

- 这是最接近路由前缀解析的组合
- 同时覆盖字符串处理、list 生成、list path 读取

### 11.2 `host_classify_pipeline`

建议脚本形态：

- `parse-authority` 或 `parse-uri`
- 再做 `match-host` 或 `oneof`
- 最终输出一个短字符串结果

原因：

- 这类脚本经常出现在网关 host 路由与站点分类场景

### 11.3 `uri_query_pipeline`

建议脚本形态：

- `parse-uri`
- `parse-query`
- `query-get`
- `build-uri`

原因：

- 覆盖 typed map / multimap 构造
- 覆盖 URI parser 和 query parser
- 覆盖结构化值回写为字符串

### 11.4 `first_ok_*`

至少保留三种子场景：

- 第一个候选成功
- 最后一个候选成功
- 全部失败

原因：

- `first-ok` 的成本和短路位置强相关
- 只测一种场景会误导结论

### 11.5 `case_when_pipeline`

建议为同一语义保留两套脚本：

- `case when`
- 等价的 `if / elif`

原因：

- 这样才能判断 `case when` 的实现是否带来额外分支开销

### 11.6 JS external case

JS external 至少要有两类输出：

- 标量/布尔结果
- typed map/set 结果

不要只测布尔结果；否则看不到 wrapper 转换成本。

## 12. benchmark 实现建议

### 12.1 推荐的最小代码骨架

```rust
use criterion::{black_box, criterion_group, criterion_main, Criterion};

fn bench_execute_empty_return(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let fixture = rt.block_on(async { build_empty_return_fixture().await });
    let base_exec = fixture.linked.prepare_exec_lib("empty_return_lib").unwrap();

    let mut group = c.benchmark_group("execute_fork_hot");
    group.bench_function("empty_return/S", |b| {
        b.to_async(&rt).iter(|| {
            let exec = base_exec.fork();
            async move {
                let ret = exec.execute_lib().await.unwrap();
                black_box(ret.value_ref().clone());
            }
        });
    });
    group.finish();
}
```

### 12.2 结果消费

必须确保 benchmark 真的消费结果，避免优化器把执行体裁掉：

- `black_box(ret.value_ref().clone())`
- 必要时校验返回值类型或固定字段

### 12.3 不要在 iteration 内做的事情

以下内容默认都应该在 iteration 外：

- 创建 `HookPoint`
- 创建 `HookPointEnv`
- 注册 parser context / JS command
- `load_process_chain_lib(...)`
- `link_hook_point(...)`，除非该 case 本身就是 T1
- 创建目录
- 构造超大输入字符串

## 13. Criterion 参数建议

第一阶段建议按 benchmark 类型设置不同参数。

### 13.1 热路径组

建议：

- `warm_up_time = 3s`
- `measurement_time = 8s`
- `sample_size = 50`
- `noise_threshold = 0.03`

适用：

- T3 / T4

### 13.2 冷路径组

建议：

- `warm_up_time = 1s`
- `measurement_time = 5s`
- `sample_size = 20`

适用：

- T0 / T1 / T2

原因：

- 冷路径本身更慢，不需要过大 sample
- 重点是稳定比较，不是追求超高采样数

## 14. 结果指标与回归门槛

### 14.1 正式报告必须包含

- `median ns/op`
- `ops/sec`
- 相对 baseline 的 change %
- 输入规模档位
- benchmark 类型 `T0/T1/T2/T3/T4/T5`

### 14.2 推荐回归门槛

第一阶段建议使用如下工程口径：

| 级别 | 建议处理 |
| --- | --- |
| `< 5%` | 视为正常波动，除非重复出现 |
| `5% ~ 10%` | 需要检查是否由输入、环境或实现变化引起 |
| `> 10%` | P0/P1 case 必须解释原因 |
| `> 15%` | 若为热路径 P0/P1，默认视为需要阻断或回滚优化前确认 |

补充说明：

- 对 JS external 可以稍微放宽，但也不建议长期接受双位数退化
- 冷路径与热路径不要用同一门槛做机械判断，热路径更重要

## 15. 建议的 benchmark 命令

### 15.1 跑单个 bench 文件

```bash
cd src
cargo bench -p cyfs-process-chain --bench process_chain_runtime
```

### 15.2 只跑某个 case

```bash
cd src
cargo bench -p cyfs-process-chain --bench process_chain_runtime -- route_prefix_pipeline
```

### 15.3 保存 baseline

```bash
cd src
cargo bench -p cyfs-process-chain --bench process_chain_runtime -- --save-baseline main-local
```

### 15.4 与 baseline 对比

```bash
cd src
cargo bench -p cyfs-process-chain --bench process_chain_runtime -- --baseline main-local
```

说明：

- 是否使用 `cargo bench` 还是 `cargo criterion`，可以按本地工具链决定
- 但 baseline 名称和报告格式需要统一

### 15.5 网关 HTTP 路由长期对照

```bash
cd src
cargo test --locked -p cyfs-gateway-lib --test process_chain_http_rate -- --test-threads=1
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load -- --http4
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_rate -- --workers 4 --runs 24000 --rate 200000,320000,380000 --case http_route,http_dynamic_return,http_dot_route
```

- 先用 `--http4` 记录闭环吞吐和分位数。再对两个版本使用相同到达率，保留每轮 CSV。首轮可用 `--test` 试跑，正式比较至少覆盖普通负载与接近饱和的负载。到达率是所有线程的总和，`--runs` 是每个线程的请求数。
- `process_chain_http_rate` 在进程内按计划到达时间分派，每个工作线程独立排队，空闲时忙等。同一请求的实际开始时间减计划时间得到 `wait`，执行与释放耗时为 `service`，两者之和为 `total`。三组分位数分别计算。记录实际完成速率和总耗时超过 100 µs 的请求数。
- 观察总延迟达到或超过 p99.9 的全部请求。记录样本数 `tail_count`、按线程编号排序的计数 `tail_by_worker` 和单个线程的最高占比 `tail_peak_pct`。并列值全部计入。单轮样本少时，集中度不适合用于判断调度问题。
- 比较时交叉轮换版本顺序，记录 CPU 范围、中位数、分散程度和异常轮次。高负载下若吞吐变好而总延迟变差，延长采样窗口，核对等待分布和线程集中度。该测试不含网络，也不能代替生产流量回放。参见 [HTTP 初始化和尾延迟对照](../../../../doc/process_chain_http_initialization.md)。

### 15.6 真实 HTTP 长连接积压与恢复

```bash
cd src
cargo test --locked -p cyfs-gateway-lib --test process_chain_http_connections -- --test-threads=1
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --test --burst-rate 100000
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --protocol h1 --connections 16 --runs 32768 --rate 75000,110000,140000
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --protocol h2 --connections 2 --streams 8 --runs 32768 --rate 50000,75000,100000
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --protocol h2 --connections 2 --streams 8 --runs 49152 --rate 40000 --burst-rate 115000 --case http_route,http_dynamic_return,http_dot_route
```

- 真实 TCP 回环使用临时端口和预热后的同一批连接。HTTP/1.1 每连接一个在途请求，HTTP/2 使用明文先验协议，每连接最多 `--streams` 个并发流。网关和客户端各用独立 Tokio 运行时，默认 4 和 3 个线程，另有一个忙等发压线程。请根据可用 CPU 和负载扫描确定普通、临界和过载档，示例速率仅供复现。
- `--runs` 为每个场景的**总请求数**。固定轮转投递，累积等待并追赶所有计划到达。默认匀速，指定 `--burst-rate` 后只改变中间三分之一请求的到达速率。每轮单独保存 CSV。先确认协议、在途数、全程和突发期间的实际完成速率和发压延迟，再对照不同连接数、流数和脚本。
- `total` 从计划到达到收完并校验响应。对同一批总延迟达到 p99.9 的请求，比较 `tail_client_queue_pct` 等各段累计时间占比，结合连接与网关线程集中度解读。不要相加不同阶段的分位数。Linux 有可用计数器时另报网关线程 CPU 和可运行等待时间。
- 对每个关键档位追加一次 `--no-handler-timing`，去掉请求标识和服务端计时包装。此时 `handler_timing=0`，处理器、入口、响应三段及网关线程集中度留空，客户端计时及回环响应验证仍保留。不要混合两个模式的样本。
- 默认以最老未完成请求年龄 1 ms 为积压起点，降至 0.5 ms 计为恢复。分别记录逐连接峰值到恢复的 p90、全局降速到恢复的 `cooldown_ns`、窗口结束时未恢复数及停压后排空时间 `drain_ns`。未恢复样本的时长留空。跨轮同时检查恢复比例和时长。用相同总并发上限、相同到达计划交替测试两个版本。见[长连接实测和原型评估](../../../../doc/process_chain_http_connections.md)。

### 15.7 调度隔离和角色对照

```bash
cd src
cargo test --locked --release -p cyfs-gateway-lib --test process_chain_http_connections -- --test-threads=1
for mode in free producer group worker
do
    cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --protocol h2 --connections 2 --streams 8 --workers 4 --clients 3 --affinity "$mode" --runs 49152 --rate 40000 --burst-rate 115000 --no-handler-timing
done
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --protocol h1 --connections 16 --workers 4 --clients 2 --affinity worker --cpu-order 2,3,4,5,6,7,0 --runs 49152 --rate 60000 --burst-rate 165000 --no-handler-timing
```

- 默认 `free` 沿用启动进程的 CPU 范围。Linux 可用 `producer` 单独隔离发压线程，两个工作池共享其余选中 CPU。`group` 进一步把网关与客户端分开，`worker` 还把每条工作线程固定在一个 CPU 上。可用 `--cpu-order` 按网关、客户端、发压线程的顺序指定互不重复且允许的 CPU 编号，缺省从当前允许范围依次选取。需要工作线程总数加一个 CPU，示例使用 8 个可用 CPU。这里控制的是亲和性，其他进程仍可占用这些 CPU。
- 先对照相同到达计划、连接数和并发上限下的总 p99.9、`roundtrip_p999_ns`（提交至收到并校验响应）、实际完成速率与降速恢复率。按角色比较 CPU 时间、可运行等待及 Tokio 忙碌时间和停放次数。缺失字段留空。若需检查 I/O 调度，可单独改变 `--gateway-interval` 或 `--client-interval`，对应各自 Tokio 运行时的 `event_interval`，默认沿用 Tokio 设置。
- 上述命令只演示单次运行。正式复测请交替顺序、轮换 CPU 归属，在不同的客户端和网关线程预算下复核。分段打点与 perf 采样另跑。详见[调度隔离与积压恢复研究](../../../../doc/process_chain_http_isolation.md)。

### 15.8 HTTP 请求元数据与内存分配

```bash
cd src
cargo test --locked --release -p cyfs-gateway-lib --test process_chain_http_metadata -- --test-threads=1
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_load -- --http4
```

- 在独立测试进程里核对 HTTP/1.1 Host 和 HTTP/2 authority。脚本改写请求头后，访问、拒绝与错误日志应保持原始值并隐藏查询参数。校验内部服务收到的来源字段、派发目标、原始凭据，以及派发拒绝响应中的目标。
- 联合比较 `http_return`、`http_rich_metadata`、`http_no_addresses`、`http_full_info` 和前后置钩子。统计 alloc 与 realloc 之和、每次操作申请字节和单次最大申请。标准错误上的 `future_bytes http_serve` 是入口 Future 实际大小，可用于识别未执行的异步分支影响。大小与架构、编译器、特性有关，不设跨平台字节阈值。
- 依据 15.6 和 15.7 复测长连接高负载。硬件计数单独运行，按角色汇总用户态事件，除以完成并校验的请求数。每种布局保留未恢复的轮次，分开报告固定路由、动态返回和内部转交。详见[请求元数据与环境初始化对照](../../../../doc/process_chain_http_metadata.md)。

### 15.9 请求日志与按需派发目标的回归

```bash
cd src
cargo test --release --locked -p cyfs-gateway-lib --test process_chain_http_metadata -- --test-threads=1
cargo test --release --locked -p cyfs-gateway-lib --lib -- the_access_log_never_shows_a_query named_inbox --test-threads=1
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --case http_route --protocol h1 --connections 16 --streams 1 --workers 4 --clients 3 --affinity worker --runs 131072 --rate 140000 --no-handler-timing
for n in 2 4
do
    cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --case http_dynamic_return --protocol h2 --connections "$n" --streams "$((16 / n))" --workers 4 --clients 3 --affinity worker --runs 49152 --rate 40000 --burst-rate 115000 --no-handler-timing
done
```

- 用 `http_rich_metadata_info` 与 `http_rich_metadata` 对照日志打开和关闭的分配。前者完整格式化访问记录，不写磁盘。日常固定返回与 `http_host_with_port`、`http_principal_redirect`、`http_dispatch_reject` 一起看。前两种对照分别覆盖带端口的 Host 和已验证主体的普通重定向，最后一种需要规范化原始目标。
- 上面命令用于复跑单个负载点。版本对照请先构建各版本，再按 15.7 的方法串行计时，交替版本顺序、轮换 CPU，保留所有窗口。H1 同时检查计划到达至完成和提交至完成的 p99.9、线程可运行等待和停压排空时间。H2 两种布局都要报告降速时未完成请求数、恢复时间、未恢复轮数和 100 ms 内恢复率。100 ms 仅用于诊断，尚未设定产品 SLA。
- H1 复核窗口可将 `--runs` 分别设为 65536 和 524288，其他参数保持一致。H2 如需定位往返长尾，单独移除 `--no-handler-timing` 再测。该模式会增加请求 ID 与计时成本，与无插桩结果分开报告。
- CSV 末尾的 `roundtrip_tail_count` 包含所有提交至完成时间达到往返 p99.9 的请求，含并列值。`roundtrip_tail_ingress_pct`、`roundtrip_tail_handler_pct`、`roundtrip_tail_response_pct` 分别为这批请求在进入处理器前、处理器内、返回客户端校验完成前的累计时间占比。无处理器时间戳时仅输出计数。原有 `tail_*` 仍按计划到达至完成选择尾部请求，两个集合可能不同。
- 见[按需日志与派发目标实测](../../../../doc/process_chain_http_lazy_targets.md)，包括分步验证和 24 轮同机对照。

### 15.10 协议驱动与单连接积压

```bash
cd src
cargo test --release --locked -p cyfs-gateway-lib --test process_chain_http_connections -- --test-threads=1
details=$(mktemp -d)
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --case http_route --protocol h1 --connections 16 --workers 4 --clients 3 --affinity worker --runs 524288 --rate 140000 --no-handler-timing --connection-details "$details/h1.csv"
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_http_connections -- --case http_dynamic_return --protocol h2 --connections 4 --streams 4 --workers 4 --clients 3 --affinity worker --runs 49152 --rate 40000 --burst-rate 115000 --no-handler-timing --connection-details "$details/h2.csv"
```

- 可选的 `--connection-details` 仅写入新文件，标准输出保持原有 75 列。每个场景每条连接一行，统计在计时结束后计算。按 `connection`（从 0 开始）追踪最长连续超阈值请求数、峰值未完成数、最大总延迟及对应的计划到达时刻。阈值沿用 `--threshold-us`，默认 1 ms。连续请求按计划顺序统计。
- H1 在每条连接的最大总延迟处向前找连续忙期。检查 `busy_ns` 是否等于未被前序响应覆盖的发压滞后、额外提交间隙、实际往返三者之和。`capped_rtt_peak_ns` 将单次往返截到阈值，`immediate_submit_peak_ns` 去掉额外提交间隙。两次都从头回放原始入队时刻并重算全连接最大总延迟，互相独立。H2 并发完成不符合串行假设，最后 8 列留空。
- 同时看所有连接的未完成数峰值、全局未完成数峰值和尾部连接集中度。改变连接数会改变 H1 并发上限。比较 H2 时固定总流并发上限，另测降速前后、无突发的往返 p99.9 和降速恢复。见[协议驱动与调度长尾实测](../../../../doc/process_chain_http_driver.md)。

### 15.11 请求来源共享和延迟扩展

```bash
cd src
cargo test --locked --release -p cyfs-gateway-lib --lib -- request_map_shares_sources test_http_req_map_ test_http_source_vars_ --test-threads=1
cargo test --locked --release -p cyfs-gateway-lib --test process_chain_http_sources --test process_chain_http_metadata -- --test-threads=1
cargo bench --locked -p cyfs-gateway-lib --bench process_chain_allocations -- --check
```

- 在同一次运行里比较 `alloc_per_op + realloc_per_op`。固定重定向和没有地址的请求，相对 `http_register` 的上限分别为 +30、+15。完整来源 `http_full_info` 相对固定重定向为 +27。使用同一份完整输入的 `http_source_lookup` 和 `http_source_handoff` 相对 `http_full_info` 分别为 +12、+13。固定、动态、前后置及路由的相对预算继续生效。
- `http_source_lookup` 混用 REQ 点路径和环境别名拼接返回值。`http_source_handoff` 调用本地服务，回传接收到的请求扩展并逐项检查六个字段。这里包括构建请求与 StreamInfo 的开销。分配和计时分开运行。
- 延用 15.10 的命令，同一组 CPU 上交替运行新旧版本，每组至少覆盖一轮 CPU 布局及其相反版本顺序。H1 每秒 14 万次、每轮 524,288 请求，分别测 16 和 24 条连接。H2 对照 2×8 和 4×4 两组连接数与每连接流数，额外去掉 `--burst-rate` 并改成 `--runs 32768` 测稳定到达。新一轮换用不同的明细文件名。
- H1 同时看总 p99.9、实际往返 p99.9、峰值未完成数、最长连续慢请求数和停压排空。H2 分开比较实际往返 p99.9、降载时未完成数、恢复时间和未恢复轮数。不得将 `cooldown_censored=1` 记作 0 或把收尾排空时间当作降载恢复时间。见[来源共享实测](../../../../doc/process_chain_http_sources.md)。

### 15.12 JS 外部命令的注册、调用和 HTTP 转交

```bash
cd src
cargo test --locked --release -p cyfs-process-chain -- --test-threads=1
cargo test --locked --release -p cyfs-gateway-lib --test process_chain_js_handoff --test process_chain_http_sources --test process_chain_http_metadata -- --test-threads=1
cargo bench --locked -p cyfs-process-chain --bench process_chain_runtime -- 'phase3/js_' --noplot
cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --test
cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --runs 8192 --clients 1,8
cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --clients 8 --runs 262144 --case native,registered
cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --clients 8 --runs 65536 --case bool,env,glob
cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --clients 8 --runs 16384 --case equal,rotate8,rotate64
```

- 先用 Release 复核链接后释放注册环境、显式停止、阻塞线程池、脚本异常、跨 fork 旧句柄和 HTTP 前后置转交。Criterion 的 `js_register_only`、`js_execute_hot` 分别测冷注册和热调用。Map/Set 结果的转换与单个布尔值分开看。
- 新基准的 `--case` 支持逗号分隔。先看 `native` 和 `registered` 两组同一条内置规则，再单独看 JS 的 `bool`、`equal`、`env`、`glob`、`rotate8` 和 `rotate64`。每组预热 128 次，`--runs` 是各组所有客户端合计的计时样本数。每个客户端至多 1 个未完成请求，每次重新 fork 并校验返回值。四个 Tokio 工作线程共享同一 JS 执行线程。
- 交替运行各版可执行文件，至少覆盖一轮正逆序。保留每窗吞吐、p50、p99、p99.9 和最大值，报告各窗中位数及同轮变化。闭环包含跨线程排队与唤醒，不能外推固定到达率的恢复时间。用 `perf stat` 单独测编译好的可执行文件，固定一种 case 和并发数，注明启动、预热与采样范围。见 [JS 使用盘点和实测](../../../../doc/process_chain_js.md)。

### 15.13 JS 运行时统计

使用 [运行时统计说明](../../../../doc/process_chain_js_stats.md) 的计量口径。在 `src` 下运行

```bash
cargo test --locked --release -p cyfs-process-chain -- --test-threads=1
cargo test --locked --release -p cyfs_gateway --test test_js_runtime_stats -- --test-threads=1
cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --test --js-stats
for clients in 1 8
do
    cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --runs 65536 --clients "$clients"
    cargo bench --locked -p cyfs-process-chain --bench process_chain_js -- --runs 65536 --clients "$clients" --js-stats
done
```

- 正确性要求包括默认关闭、已注册但未调用、正常假值、异常和返回格式错误、排队与取消、并发快照、控制鉴权以及重载后的代次隔离。仅把测量窗口中完成的执行计入 `js_calls`。原生路由及仅注册 JS 时该列必须为 0。
- 统计关闭时维持原有 CSV 列。加 `--js-stats` 后检查调用数、错误、异常、平均等待和执行纳秒。调用失败和排队由确定性测试覆盖，正常场景的错误和异常应为零。
- 比较改动前和默认关闭时的 `native`、`registered`、分配预算和 Gateway `process_chain_load`。使用相同编译配置和旧版 benchmark 源码做对照，再用同一个新二进制交替开关统计。记录配对吞吐、p99、p99.9 和每请求指令数，持续退化需复测定位。不要用仅开关新二进制的结果推断本次修改的整体成本。

### 15.14 完整网关与 nginx 的分核对照

[网关基准](../../../../benches/gateway/README.md)直接运行两版 release 和本机 nginx，检查脚本、H1、TLS、H2、TCP 透传、静态文件及反代。先做零轮语义验证，再运行六轮排列并保留原始样本。准入检查和分组结果见[网关里程碑报告](../../../../doc/gateway_milestone.md)。

- 同时报告通用、脚本和各场景变化，固定速率的延迟单独列出。无实际流量权重时，标明等量吞吐的假设。
- 透传同时记录源站 CPU、客户端忙碌率和 p99.9。高负载下延长窗口并对照不同的源站核数。延迟数据使用不挂 perf 的窗口。
- 继续用 15.6 与 15.7 的固定到达率实验观察计划等待、积压和恢复，客户端闭环延迟无法替代这些指标。

## 16. 报告格式建议

每一轮正式 benchmark 建议输出一份独立报告，并把 Markdown 报告和机器可读快照都放在：

```text
src/components/cyfs-process-chain/benches/reports/
```

建议目录结构：

```text
src/components/cyfs-process-chain/benches/reports/
  README.md
  INDEX.md
  manifest.json
  generate_report.py
  records/
    20260423T053000-0700__main-local__32cff73.md
    20260423T053000-0700__main-local__32cff73.json
```

说明：

- `records/*.md` 负责人工 review 和时间线浏览
- `records/*.json` 负责后续自动对照和脚本分析
- `INDEX.md` 维护报告时间线入口
- `manifest.json` 维护结构化元数据索引

建议在每次正式 benchmark 后，立即把 `target/criterion` 结果固化成一份报告，而不是只保留本机临时输出。

### 16.1 报告头

- date
- git commit
- benchmark branch
- machine info
- rustc version
- benchmark command
- baseline name

### 16.2 结果表

| case | type | scale | median ns/op | change % | notes |
| --- | --- | --- | --- | --- | --- |
| `execute_empty_return_fork` | T4 | S | TBD | baseline | runtime floor |
| `route_prefix_pipeline` | T4 | S | TBD | TBD | gateway-like path parsing |
| `uri_query_pipeline` | T4 | M | TBD | TBD | parser + typed value conversion |

### 16.3 结论

- 最慢的 3 个热路径 case
- 最可疑的 3 个热点模块
- 是否存在明显非线性扩展
- 是否出现回归
- 下一轮优化建议

### 16.4 报告生成命令

保存 baseline 后生成报告：

```bash
cd /home/bucky/work/cyfs-gateway
python3 src/components/cyfs-process-chain/benches/reports/generate_report.py \
  --baseline-name main-local \
  --benchmark-command 'CARGO_INCREMENTAL=0 cargo bench -p cyfs-process-chain --bench process_chain_runtime -- --save-baseline main-local'
```

与 baseline 对比后生成报告：

```bash
cd /home/bucky/work/cyfs-gateway
python3 src/components/cyfs-process-chain/benches/reports/generate_report.py \
  --baseline-name main-local \
  --compare-to main-local \
  --benchmark-command 'CARGO_INCREMENTAL=0 cargo bench -p cyfs-process-chain --bench process_chain_runtime -- --baseline main-local'
```

## 17. 第一轮落地顺序

### Phase 1: 建立 harness

交付：

- `criterion` bench 入口
- `common` helper
- `parse_empty_return_xml`
- `link_empty_return_lib`
- `execute_empty_return_api`
- `execute_empty_return_fork`

### Phase 2: 覆盖核心脚本组合

交付：

- `route_prefix_pipeline`
- `host_classify_pipeline`
- `uri_query_pipeline`
- `match_capture_pipeline`
- `first_ok_success`
- `first_ok_all_fail`
- `case_when_pipeline`
- `match_result_flow`

### Phase 3: 覆盖结构化值与 JS external

交付：

- `literal_and_access`
- `invoke_helper_return`
- `js_register_bool`
- `js_execute_bool`
- `js_execute_map_result`
- `js_execute_set_result`

### Phase 4: profiling 与优化

在有 baseline 之后，再进入：

- `cargo flamegraph`
- `perf record`
- allocation profiling

profiling 的角色是解释 benchmark 结果，不是替代 benchmark。

## 18. 第一轮优化关注点

在正式数据出来前不做结论，但当前实现上最值得优先关注的区域是：

- `CommandArgEvaluator::evaluate(...)`
- env path 解析与遍历
- `execute_expression_chain(...)` 的短路与包装逻辑
- `capture` / `match-result` 的分支变量快照与恢复
- `ProcessChainManager::link(...)` 中的 clone + link 成本
- `parse-uri` / `parse-query` / `build-uri` 的结构化值构造
- JS external wrapper 到 `CollectionValue` 的转换

## 19. 常见误区

以下做法会直接让结果失真，应明确避免：

1. 把 parse、link、execute 放在同一个 benchmark 里。
2. 在 iteration 内创建目录、写文件、初始化 logger。
3. 热路径 benchmark 使用会污染全局状态的脚本，却不做 `fork()` 隔离。
4. 只测 success path，不测短路位置变化后的成本。
5. 把 JS external 和 built-in case 放到同一个结论表里横向比较。
6. 只截取一次最好看的数字，不保留完整 benchmark 输出。

## 20. 本计划的结论

对于 `cyfs-process-chain`，第一阶段最有价值的不是“大而全”的 benchmark 数量，而是先把下面三件事做扎实：

1. 建立 parse / link / execute 的分层基线。
2. 用现有测试语义沉淀出几组稳定的真实脚本组合 case。
3. 把 JS external 作为独立扩展层持续跟踪，而不是混入 core runtime baseline。

只要这三点做对，后续无论是优化 `CommandArgEvaluator`、`case when`、`match-result`，还是继续扩展 URI/query/JS 能力，都会有清晰的回归判断依据。
