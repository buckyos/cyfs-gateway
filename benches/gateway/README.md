# 两版 cyfs_gateway 与 nginx 的本机回归测试

用两份独立的 release 程序做黑盒对照。网关、nginx 和源站只监听回环动态端口，临时目录内生成自签证书、配置、静态文件及独立的 `BUCKYOS_ROOT`。每次启动新的进程，退出后清理临时目录。测试不需要线上配置、管理员权限、Docker 或远端机器。

## 运行

Linux，Python 3.11+ 和 Python 包 `h2`，OpenSSL、`taskset`、nginx（支持 `http2 on`、SSL 和 stream）及 nghttp2 的 `h2load`（支持 `--connect-to`、`--rps`、`--rate-period` 和 `--log-file`）。本次实测 nginx 1.28.3、h2load 1.68.0、Python 3.14.4、h2 4.3.0。建议用普通用户。nginx 若静态链接 stream 模块，省去 `--stream-module`。

两份源码分别从各自的 `src/` 构建 `cargo build --release --locked -p cyfs_gateway`。使用相同 Rust 版本、构建参数和依赖版本。无锁文件时先由 Cargo 解析并核对差异。推荐使用不同的 target 目录，保留二进制和锁文件。以下命令从仓库根目录执行，输出目录必须是新路径。

```bash
python3 -m unittest discover -s benches/gateway -v
python3 benches/gateway/compare.py \
  --base /path/to/base/cyfs_gateway --new /path/to/new/cyfs_gateway \
  --stream-module /usr/lib/nginx/modules/ngx_stream_module.so \
  --out /tmp/gateway-check --rounds 0
python3 benches/gateway/compare.py \
  --base /path/to/base/cyfs_gateway --new /path/to/new/cyfs_gateway \
  --stream-module /usr/lib/nginx/modules/ngx_stream_module.so \
  --out /tmp/gateway-compare --rounds 6 --requests 65536 --samples
python3 benches/gateway/compare.py --out /tmp/gateway-compare --analyze
```

- `--server-cpus 0,1,2,3 --load-cpus 4,5,6 --origin-cpus 7` 为默认值，按实际可用 CPU 调整，要求逗号分隔、三组互斥。网关设置 `TOKIO_WORKER_THREADS`，nginx 设置相同的 worker 数。固定的是各自进程可用的 CPU 集合。KVM 仍可能抢占。
- `--nginx`、`--h2load` 可以指定工具路径。筛选计时场景可用 `--cases proxy captures h2_dynamic`，正确性检查仍会完整执行。各组实验都需要 nginx，它同时充当上游。运行期间请避免编译等竞争负载。
- 每轮对三份程序各启动一次，六轮覆盖全部排列，奇偶轮反转场景顺序。建议轮数取 6 的倍数。每个窗口先用独立客户端预热至多 4,096 次。计时期间使用另一个客户端进程，包含新连接建立对吞吐量的影响。

## 先验证语义

1. 每版通过 `debug` 子命令运行 20 个断言，核对返回值与控制层次、REQ、捕获输出或预期错误。覆盖 Unicode、模板、动态下标、大小写、短路、替换与错误触发时机。
2. 每版额外运行 22 组等价脚本。每组用两种写法各执行 3 次或 4 次，比较独立预期、实际返回值、输出和修改后的 REQ。包括根变量、点路径、动态下标、重写模板、标量转换、静态和动态转发、轮询状态。两版使用同一组预期。
3. 每版再执行 74 项真实 TCP 校验。两个回显源站用不同标记识别实际目的地。检查静态与动态转发、轮询、分段 HTTP 头、TLS ClientHello、PROXY v1/v2 头消费、回退及并发重放。校验字节、长度和半关闭后的 EOF。TLS 随机数只在一次运行内共享。应用拆写无法保证内核按相同边界分段，确定性边界另有 Rust 测试。
4. 每个网关检查 448 个真实响应，nginx 检查其中 36 个公共请求。核对状态、正文、选定响应头、长连接复用、TLS 主机名、H2 协商及逐流结果。包含 HEAD、Range、ETag、404、代理、TCP、POST 请求体与路径和头改写、前后置脚本、命中和未命中。8 条 H1 连接各交替 32 次检验请求隔离。两版结果必须相等，排除日期等非确定字段。
5. 正式压测逐条检查延迟记录和状态码，另核对总请求数、失败数、协议及数据总字节数。计时阶段不逐条解码业务头和正文。任何失败均终止，保留已完成窗口供诊断。

## 计时场景

|标识|内容|默认请求数 / 窗口|
|---|---|---:|
|static1k、static4k|HTTP/1.1 静态文件，分别为 1 和 4 KiB|65,536|
|proxy|HTTP/1.1 反代，同一 nginx 源站返回 1 KiB，每次关闭上游连接|32,768|
|stream|TCP 透传到同一源站，长连接承载 HTTP/1.1|65,536|
|tls1k、h2_static|TLS 下 H1、H2 静态文件 1 KiB|65,536|
|fixed、dynamic、captures|H1 固定重定向、读取请求主机、捕获主机与路径后组合重定向|65,536|
|h2_dynamic|TLS 下 H2 动态重定向|65,536|
|fresh_1k、reuse_1k|H1 静态 1 KiB，约 1,000 请求/秒，新建连接与复用连接|2,048|
|h1_paced|H1 捕获重定向，目标 16,000 请求/秒|32,768|

前六项和两项 1k 限速有 nginx 对照。脚本专用路由带响应后置钩子，仅比较两版网关。H1 默认 48 连接，每条最多一个在途请求。H2 为 12 连接各 4 流。限速组分别使用每 10 ms 发起 10 条单次连接、8 连接各 125 请求/秒、32 连接各 500 请求/秒。客户端线程数需整除连接数以保持节奏。限速看实到速率和延迟，小窗口 p99.9 仅供排查。

## 输出与解释

- `run.json` 保存二进制 SHA-256、内核、CPU 分组和参数。`*-cli.json`、`*-pairs.json`、`*-tcp.json` 和 `*-checks.json` 可直接比较。
- `windows.csv` 记录每轮吞吐量、发出请求到响应完成的延迟（µs）、网关或 nginx 的进程 CPU 时间估算及客户端忙碌率。延迟按完整日志的最近秩计算，不含发出前等待和建连耗时。CPU 由 Linux 进程时钟差分，含 nginx worker，短窗口有取整误差。客户端忙碌率按 h2load 线程数归一化。`origin_busy_pct` 是独立 nginx 源站的 CPU 时间占可用 worker 时间的百分比。接近饱和时不能据此推断网关容量。
- `summary.csv` 各版本取窗口中位数，`paired_pct` 先算每轮 `100 × (new/base − 1)` 再取中位数，`improved` 统计吞吐上升或其余指标下降的轮数。源站忙碌率仅用于判断瓶颈，不计改善轮数。分母有零时不报百分比。不要用两列中位数反推配对变化。
- `equal-volume.csv` 每轮对通用六项、脚本四项、合计十项分别计算各场景吞吐的调和平均，等价于分场景串行完成等量请求的合计速率。只有组内场景齐全时才生成对应行。限速场景不参与。线上混合负载要按真实流量重新压测。
- 每个窗口保留 h2load 文本与完整直方图。加 `--samples` 保留压缩的逐请求日志。`--analyze` 仅需 Python 标准库，检查窗口、直方图和分位数，有逐请求日志时还重放状态、计数和直方图，并重新生成两个汇总表。

场景和静态文件字节沿用 `origin/beta2.2_perf` 下的 `benches/performance`，在本机统一源站、显式指定网关的 HTTP/2 版本和 ALPN，补充脚本语义校验。不要把结果直接与旧版 Docker、远程发压或不同源站的数字拼接。

## TCP 透传的波动与恢复

`stream` 只在建连时执行一次路由。保持客户端始终为两核，分别指定 `--origin-cpus 7` 和 `--origin-cpus 6,7`。每次独立运行，使用新目录。先把同一主干程序同时传给 `--base` 和 `--new` 做 A/A，估计同一台机器重启进程造成的差异。然后更换 `--new` 做正式对照。轮数取 6 的倍数以平衡程序顺序。

```bash
python3 benches/gateway/compare.py --base "$BASE" --new "$NEW" \
  --stream-module "$STREAM_MODULE" --cases stream --requests 131072 \
  --load-cpus 4,5 --origin-cpus 6,7 --rounds 12 --samples --out /tmp/gw-stream
```

纯二进制回显用独立的 Rust 标准库驱动，只访问本机。它保留固定的原始发送计划，每条连接最多一个请求在途。前一帧阻塞时，后续帧按原计划累计等待。每帧 512 字节，含连接号和全局序号，逐字节核对并检查流末尾。每连接预热 32 帧，随后在同一批连接上连续跑三段。默认 16 连接，各阶段 32,768 帧，合计目标速率依次为每秒 24,000、96,000、24,000 帧。无需 nginx 动态模块时可省略 `--stream-module`。

```bash
rustc --edition=2021 -O -Dwarnings benches/gateway/tcp_load.rs -o /tmp/gw-tcp-load
python3 benches/gateway/tcp_latency.py --driver /tmp/gw-tcp-load \
  --base "$BASE" --new "$NEW" --stream-module "$STREAM_MODULE" \
  --out /tmp/gw-tcp --rounds 8 --clients 16 --count 32768 --normal 24000 --burst 96000
python3 benches/gateway/tcp_latency.py --out /tmp/gw-tcp --analyze
```

- 每四轮平衡直连、主干、优化分支、nginx 四者的位置和前后顺序。默认网关返回固定转发决定。加 `--forward` 改成静态 `forward` 命令。每个窗口重新建连，热身后才开始计时，两种写法的脚本都不在逐帧路径上。
- `*.csv.gz` 记录单调时钟下每帧的计划发送、实际开始写、读完时间。分析时重新计算每个计划时刻，检查序号、同连接重叠、缺帧和乱序。等待时间 `wait` 包含前一帧阻塞及客户端调度，`rtt` 从写入前至完整读回，`total` 从原计划到完成。各自按最近秩统计，不能相加分位数。计划速率与实际完成速率可能不同。
- `windows.csv` 每个阶段记录总延迟超过 2 ms 的帧数、单连接最长连续慢帧、最慢 0.1% 中占比最高的连接所占百分比。阶段开始时重置连续计数。恢复时间从计划降载时刻起，至所有连接都至少一次连续 8 帧总延迟不超过 2 ms，包含观察这 8 帧的最小耗时。它不保证之后没有再次积压。
- `summary.csv` 记录中位数、降低轮数和有效配对数，恢复列另给各组实际恢复窗口数。观察期内未恢复记空值，恢复时间中位数仅含恢复窗口，有缺失时不报配对百分比。先看完成率再解读中位数。`usage.csv` 的进程 CPU 用量包含热身、连接和记录输出，按各自分配的核数归一化。

## 跨版本 Rust 用例与覆盖率

在两份隔离的源码副本运行同一份 `src/components/cyfs-gateway-lib/tests/process_chain_cross.rs` 和 `src/components/cyfs-process-chain/tests/probe_replay.rs`。它们依赖本轮主干已提供的公开接口。使用相同 Cargo 特性和工具链，先构建测试前的两份正式程序。仅向对照副本复制测试，不复制产品源码。其他优化分支独有测试包括 JS Map 修复、HTTP 原始目标和来源、TCP 与 RTCP 重建时新旧执行器隔离。

以下命令从隔离副本的仓库根目录执行。测试会启动服务，按仓库约定串行运行，先检查测试夹具的监听地址和端口。另一个版本请使用独立临时目录。不要在有真实配置的根目录下启动。

```bash
OUT=$(mktemp -d)
export BUCKYOS_ROOT="$OUT/root"
mkdir -p "$BUCKYOS_ROOT"
packages=(-p cyfs_gateway -p cyfs-gateway-app-lib -p cyfs-gateway-lib -p cyfs-process-chain
          -p cyfs-process-chain-lint -p cyfs-socks -p cyfs-tun -p cyfs-dns)
(cd src && cargo test --release --locked --no-fail-fast "${packages[@]}" --tests -- --test-threads=1)
```

插桩结果和性能运行分开。下面使用 Rust 工具链配套版本的 `llvm-profdata` 与 `llvm-cov`。只将受信任的本地 Cargo 输出交给 `coverage_run.py`，脚本会执行其中的测试程序。用 `--only process_chain_cross-test probe_replay-test` 可以快速验证新增用例。统计完整覆盖时省去该参数。

```bash
TOOLS="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
cat > "$OUT/cover-rustc" <<'SH'
#!/bin/sh
case " $* " in
  *" --crate-name build_script_build "*) exec "$@" ;;
  *) exec "$@" -C instrument-coverage -C opt-level=1 ;;
esac
SH
chmod +x "$OUT/cover-rustc"
(cd src && RUSTC_WORKSPACE_WRAPPER="$OUT/cover-rustc" CARGO_TARGET_DIR="$OUT/instrumented" \
  cargo test --release --locked "${packages[@]}" --tests --no-run --message-format=json > "$OUT/tests.jsonl")
python3 benches/gateway/coverage_run.py --tools "$TOOLS" --artifacts "$OUT/tests.jsonl" --out "$OUT/profiles"
python3 benches/gateway/coverage_diff.py --base origin/main --head HEAD --source "$PWD" \
  --lcov "$OUT/profiles/all.lcov" --output "$OUT/changed.csv"
```

每个测试程序使用独立 profile，先与自己的可执行文件配对导出 LCOV，再合并行命中。任一目标覆盖该行就计一次。应使用构建时相同的提交及仓库根路径。脚本按仓库目录、`*_tests.rs`、标准顶层测试模块和直接的 `#[cfg(test)] mod ...;` 过滤，新增布局需检查 CSV。分母仅含 LLVM 在新增或修改的 Rust 行上给出计数的位置。删除行、纯声明、配置文件、没有计数的位置及分支覆盖不包含在百分比中。保留原始记录、去重后的测试名称和未覆盖明细，结合行为断言审阅。
