# 官方函数库的网关实测

[Inline 与 Worker 混合负载对照](execution.md)进一步比较了高并发下两种执行方式的延迟、拒绝率和对其他路由的影响。

[Inline 可选回退的三模式实测](fallback.md)固定运行名额，比较不同排队容量下的成功率、调度开销和其他请求的延迟。

2026-12-27，在本机 Linux x86_64 上使用 Release 版 cyfs_gateway 和两个 1.0.0 离线包。AMD Ryzen 7 3700X，可用 8 个逻辑 CPU，Rust 1.101.0，Wasmi 2.0.6。产物摘要和每轮数据见 [gateway.jsonl](gateway.jsonl)。实验使用合成 HTTP/1.1 流量，经过真实 TCP Stack、HTTP Server、process-chain、Worker 和 HTTP 响应编码。所有请求发往 127.0.0.1 随机端口，未接入生产站点或外部上游。

## 固定速率 HTTP 请求

四种配置都加载同样的两个库，共用一个资源组、两个专用 Worker，最多 8 个在途，2 个运行。所有请求使用相同 Host、Path 和 302 响应。DSL 基线只按路径匹配，另外三种路径分别增加网段分类、灰度命中判断或依次执行两项计算。下表反映增加这些业务动作的端到端成本。比较同一逻辑的不同实现可参考[扩展基准](../../src/components/cyfs-process-chain-wasm/benches/extension_cost/results.md)。

| 路径 | P50 µs | P95 µs | P99 µs | 网关 CPU µs/请求 | 进程峰值 RSS MiB | 每次排队 µs | 每次执行 µs |
|---|---:|---:|---:|---:|---:|---:|---:|
| DSL 基线 | 148.45 | 211.55 | 284.05 | 55.6 | 39.75 | — | — |
| net.ip_classify | 253.35 | 353.95 | 452.30 | 158.3 | 40.39 | 15.02 | 41.06 |
| rollout.hit | 238.85 | 348.10 | 485.80 | 138.9 | 40.40 | 14.93 | 27.18 |
| 两项串联 | 312.95 | 412.80 | 542.25 | 213.9 | 40.76 | 12.42 | 31.74 |

- 每项 4 轮，每轮拉起独立网关，轮换顺序。8 条持久连接共 1200 请求/秒，预热 1 秒，计时 3 秒。每项 14400 个计时请求，共 57600 个，全部返回预期状态和 Location。未发生准入拒绝或超时。该速率用于回归，不能推导最大吞吐量。
- `ip_classify` 使用实际来源 IP 和三条 DSL 规则，返回 local。`hit` 以固定 Host 作为实验主体，验证桶 5808 命中阈值 6000。计时前后额外检查两库所有绑定，包括 false、业务错误和嵌套列表。
- 表中为各轮统计量的中位数。HTTP 分位数从实际发送到完整读取和校验响应，原始数据另含迟发延迟。进程 CPU 以窗口内的用户态与内核态时间估算，RSS 每 50 ms 采样，两者都仅统计网关 PID。RSS 包含运行时和所有模块，差值不能当作单次实例内存。
- 用鉴权控制接口核对所有在途计数归零、资源组和全局调用数。计入预热共 76800 次成功 Wasm 调用。排队和执行按每次调用计算均值，含预热。执行包括实例化、编解码和计算。端到端耗时还受网络、线程调度、参数快照和 DSL 成本影响。
- 在这组请求中，两次串联的 P50 比基线高约 165 µs。建议先用便宜的 DSL 条件过滤流量，对多个网段一次分类。部署时根据实际规则长度、流量和 CPU 余量复测。

## 模块与资源预算

| 模块 | 文件字节 | 初始线性内存 | 包内用例数 | 全部包内用例最低 Fuel | 加入边界用例后的最低 Fuel |
|---|---:|---:|---:|---:|---:|
| net.wasm | 152753 | 128 KiB | 35 | 47664 | 744248 |
| rollout.wasm | 127268 | 128 KiB | 28 | 38978 | 697812 |

[边界检查](../tools/check_limits.py)通过真实宿主二分搜索整套用例均能通过的最小单次燃料上限。测试覆盖 32 项 IPv6 规则、64 字节名称、最大实验和主体输入，以及 33 项拒绝路径。两个模块都在 2 MiB 内存、100 万 Fuel、8192 输入字节和 1024 输出字节内通过。此结果只对应上述向量与构建环境，不能作为任意输入的上界。

## 复跑

先按[构建指南](../README.md)准备插件和 Python 环境，在仓库根目录执行。HTTP 脚本沿用 [gateway_mix](../../src/components/cyfs-process-chain-wasm/benches/gateway_mix/README.md) 的隔离、计时和控制端校验，需要 Linux 的 /proc。输出路径应为新文件。

```sh
cargo build --manifest-path src/Cargo.toml --release -p cyfs_gateway --features wasm
cd cyfs-wasm-libs
python3 -B tools/check_limits.py target/dist/*.zip
out=$(mktemp -d)
python3 -B tools/bench_gateway.py --gateway ../src/target/release/cyfs_gateway \
  --rounds 4 --seconds 3 --rps 1200 --out "$out/gateway.jsonl"
```

可使用 `--rounds 1 --seconds 1` 快速检查。设置了 `CARGO_TARGET_DIR` 时请替换可执行文件路径。
