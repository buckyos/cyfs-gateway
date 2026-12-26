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
2. 每个网关检查 448 个真实响应，nginx 检查其中 36 个公共请求。核对状态、正文、选定响应头、长连接复用、TLS 主机名、H2 协商及逐流结果。包含 HEAD、Range、ETag、404、代理、TCP、POST 请求体与路径和头改写、前后置脚本、命中和未命中。8 条 H1 连接各交替 32 次检验请求隔离。两版结果必须相等，排除日期等非确定字段。
3. 正式压测逐条检查延迟记录和状态码，另核对总请求数、失败数、协议及数据总字节数。计时阶段不逐条解码业务头和正文。任何失败均终止，保留已完成窗口供诊断。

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

- `run.json` 保存二进制 SHA-256、内核、CPU 分组和参数。`*-cli.json` 和 `*-checks.json` 可直接比较。
- `windows.csv` 记录每轮吞吐量、发出请求到响应完成的延迟（µs）、网关或 nginx 的进程 CPU 时间估算及客户端忙碌率。延迟按完整日志的最近秩计算，不含发出前等待和建连耗时。CPU 由 Linux 进程时钟差分，含 nginx worker，短窗口有取整误差。客户端忙碌率按 h2load 线程数归一化。`origin_busy_pct` 是独立 nginx 源站的 CPU 时间占可用 worker 时间的百分比。接近饱和时不能据此推断网关容量。
- `summary.csv` 各版本取窗口中位数，`paired_pct` 先算每轮 `100 × (new/base − 1)` 再取中位数，`improved` 统计吞吐上升或其余指标下降的轮数。源站忙碌率仅用于判断瓶颈，不计改善轮数。分母有零时不报百分比。不要用两列中位数反推配对变化。
- `equal-volume.csv` 每轮对通用六项、脚本四项、合计十项分别计算各场景吞吐的调和平均，等价于分场景串行完成等量请求的合计速率。只有组内场景齐全时才生成对应行。限速场景不参与。线上混合负载要按真实流量重新压测。
- 每个窗口保留 h2load 文本与完整直方图。加 `--samples` 保留压缩的逐请求日志。`--analyze` 仅需 Python 标准库，检查窗口、直方图和分位数，有逐请求日志时还重放状态、计数和直方图，并重新生成两个汇总表。

场景和静态文件字节沿用 `origin/beta2.2_perf` 下的 `benches/performance`，在本机统一源站、显式指定网关的 HTTP/2 版本和 ALPN，补充脚本语义校验。不要把结果直接与旧版 Docker、远程发压或不同源站的数字拼接。
