# 真实网关 HTTP 混合负载测试

[本机结果与配置建议](results.md) · [逐轮数据](samples.jsonl) · [资源组配置](../../README.md#资源组与公平调度)

用 Cargo Release 版 `cyfs_gateway` 处理本机 HTTP/1.1 流量。每个样本经过 TCP Stack、HTTP Server、process-chain 路由和响应编码。所有请求共享一个监听端口和一条路由链。只访问本机随机端口，独立临时目录隔离网关配置和数据。不会读取生产流量或请求真实上游。

## 复跑

需要 Linux、Python 3.11 以上版本和 Rust。只有插件需要 wasm32 目标。以下命令从仓库根目录开始，Python 只用标准库。

```sh
cd src
rustup target add wasm32-unknown-unknown
module=components/cyfs-process-chain-wasm
bench="$module/benches/gateway_mix"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --release -p cyfs_gateway --features wasm
cargo build --manifest-path "$module/sdk/Cargo.toml" --config "$module/sdk/compact.toml" \
  --release --example routing --example scoring --target wasm32-unknown-unknown \
  --target-dir "$CARGO_TARGET_DIR/guest"
out=$(mktemp -d)
python3 -B -m unittest discover -s "$bench" -p 'test_*.py'
python3 -B "$bench/verify_metrics.py"
python3 -B "$bench/run.py" --out "$out/samples.jsonl"
python3 -B "$bench/summarize.py" "$out/samples.jsonl"

# 可选，在不同的逻辑 CPU 集合上复测持续过载
python3 -B "$bench/run.py" --split-cpus --overload-only --out "$out/split.jsonl"
python3 -B "$bench/summarize.py" "$out/split.jsonl"
```

- [verify_metrics.py](verify_metrics.py) 独立验证[运行指标](../../README.md#执行错误与运行指标)。在本机临时控制端口分别验证未登录拒绝和登录后查询，再对 FIFO 和隔离组各发起 24 路并发、每路 12 次慢请求。对照请求前后两次快照，核对全局和组内的成功、拒绝、排队与执行样本数，并检查最终占用归零。
- 校验脚本还在隔离组内用极低的燃料上限和 1 ms 的等待上限分别触发 500、504，等待 Worker 释放名额，再重载配置并验证新一代计数。若本机在 1 ms 内完成了整批运算，脚本会报告未触发超时。
- `--out` 使用新文件，逐行写入。首行记录实验参数、检出版本和三个可执行产物的 SHA-256。后续每行对应一次独立的网关进程。汇总工具拒绝缺失、重复或计数不一致的样本。加 `--json` 获取结构化结果。
- `--rounds 1 --seconds 1` 可快速检查所有路径。正式默认跑 4 轮，每项预热 1 秒，测量 5 秒。每轮调整场景顺序，并轮换配置执行顺序。同一轮各配置重放相同的目标发送时间表。
- 可指定 `--gateway` 和 `--guests` 覆盖网关二进制文件和插件所在目录。若本机计算性能不同，可用 `--overload-rps` 调整持续过载的慢请求速率。确认 FIFO 进入饱和状态，并检查客户端发送延迟。
- `--split-cpus` 将当前进程允许使用的逻辑 CPU 分成两半，前半供客户端使用，后半供网关使用。至少需要 4 个逻辑 CPU。默认不绑核。`--overload-only` 只运行持续过载场景。
- 只查仓库内的实测记录时，直接执行 `python3 -B "$bench/summarize.py" "$bench/samples.jsonl"`。

## 负载

[网关配置与响应校验](gateway.py)为每一项启动新进程。设置 `TOKIO_WORKER_THREADS=4`、`function_worker_threads: 2`、`function_concurrency: 8`，关闭网关日志，避免错误日志写盘改变过载路径。所有场景都加载两个独立的 SDK 插件，均用 Worker 执行。

| 类别 | 请求 | 路由逻辑 | 目标速率 |
| --- | --- | --- | ---: |
| native | `/native` | HTTP 链直接返回，不调用 Wasm | 400 次/秒 |
| normal | `/api/items` | [choose_pool](../../sdk/examples/routing.rs) 校验主机名和路径，选中 api | 400 次/秒 |
| slow | `/score` | [score](../../sdk/examples/scoring.rs) 执行 50 万次有界整数运算，燃料上限 2,000 万 | 随场景变化 |

三条路由分别返回带不同 Location 的 302。客户端只读取完整响应，不跟随重定向。路由链核对结果，慢插件的期望值由 Python 独立计算。每次测试前后均在新连接上逐条探测，验证加载和过载后的正常调用。

| 场景 | 慢请求分布 | 参与配置 |
| --- | --- | --- |
| baseline | 无慢流量 | fifo、isolated |
| steady | 160 次/秒，每个等长时隙内随机取一个发送时间 | fifo、isolated |
| burst | 每 100 ms 同时安排 16 次，平均 160 次/秒 | 全部 |
| overload | 持续 1,600 次/秒，每个时隙内随机取一个时间 | 全部 |

| 配置 | normal 在途 / 运行 | slow 在途 / 运行 | normal 与 slow 权重 |
| --- | --- | --- | --- |
| fifo | 全局共享 8 / 2 | 同左 | 无分组 |
| quota | 4 / 2 | 4 / 2 | 1 ∶ 1 |
| weighted | 4 / 2 | 4 / 2 | 4 ∶ 1 |
| isolated | 4 / 2 | 4 / 1 | 4 ∶ 1 |

`quota` 同时引入分组准入和等权轮询。对比 `weighted` 可单独看权重变化的影响。再对比 `isolated` 可单独看降低慢组运行上限的效果。各组共用同一个池，没有专属线程。

## 测量口径

- [发送端](traffic.py)为三类请求分别提供 8、8、32 个独立的 Linux 客户端进程和持久连接。每条连接同时最多一个请求，使用绝对单调时钟按固定时刻发送。上次调用过长时保留原定时间，迟发请求仍计入。各轮复用客户端进程，每项新建连接。
- `ok_us` 是成功请求从实际开始发送到读完响应并校验的 P50、P95、P99，按最近秩计算。`scheduled_ok_p99_us` 从计划发送时刻起算，包含发压端迟发时间。`send_lag_p99_us` 与 `send_lag_max_us` 包括全部请求。若迟发显著，应先检查客户端容量或时钟调度。
- 校验 HTTP 状态、`X-Cyfs-Function-Error` 和 JSON 正文是否一致。503 / `global_concurrency` 和 429 / `group_inflight` 分别记为 `global` 和 `group`。`rejected_p99_us` 记录拒绝延迟。504 / `worker_timeout` 单列并使汇总校验失败。仅为复跑历史版本保留旧 500 文本识别。网络异常、未知错误、状态码或 Location 不符会直接终止测试。
- [汇总](summarize.py)取各轮成功延迟分位数的中位数，同时保留 P99 的最小和最大值。拒绝率用总拒绝数除以总请求数，成功吞吐用成功总数除以全部测量窗口秒数。延迟按计划落在窗口内的请求统计，等待末尾请求全部返回。
- CPU 为测量窗口内网关 PID 的用户态与内核态 CPU 增量除以实际墙钟时间，1 表示占用一个逻辑核。每 50 ms 读取一次该进程的 RSS，记录窗口开始、采样峰值、窗口结束，单位 KiB。汇总表取各轮 CPU 和采样峰值的中位数。统计不含压测客户端，客户端和网关仍共享同一台机器。
