# 数据转发说明

本文件用于稳定回答“数据怎么转发”“应该用 `call-server` 还是 `forward`”“能不能做反向代理 / 四层转发 / 多上游转发”这类问题。

## 1. 先区分不同入口

- `call-server`
  目标是把流量交给一个已经声明在 `servers` 里的 server 对象
- `call-stack`
  在 TCP/TLS 入口中把当前 ordered stream 交给另一个 TCP/TLS stack；例如先探测再进入 TLS 握手。它不创建 upstream URL 连接，不能用于 HTTP/UDP/RTCP/TUN 的动作分发
- `forward`
  目标是把流量直接转发给一个 upstream URL
- `socks`
  目标是让支持代理的应用通过 SOCKS5 访问远端服务或远端网络资源
- `tun + 宿主机路由`
  目标是处理 `tun` 的 IP 级地址承载与宿主机路由问题，不只是把单条业务流量转给某个上游

不要把这些入口混成一个词来讲。

## 2. 当前已校验的运行时事实

根据 [implementation-checked.md](implementation-checked.md)，当前可以稳定确认：

- `call-server` 是网关注册的外部命令，执行后返回 `server <id>` 控制动作
- `forward` 是网关注册的外部命令；兼容模式返回 `forward "<selected_url>"`，有效的多候选 group 模式返回内部 `forward-group "<encoded_plan>"` 控制动作；单 URL 且未启用重试的 plan 默认仍会退化成普通 `forward`
- `forward` 支持：
  - 缺省算法 `round_robin`
  - `ip_hash`、`hash`、`consistent_hash`、`least_time`
  - inline upstream 列表
  - `--map <map>` 形式的上游表
  - `--backup-map <map>` 形式的备用上游表
  - `url,weight=N` 形式的权重
  - `--next-upstream` / `--tries` / `--next-upstream-timeout` 执行阶段重试
  - `--max-fails` / `--fail-timeout` 进程内临时失败状态
  - HTTP 受限状态码重试和 `--max-body-buffer`
- `forward` 对 inline upstream 和 `--map` key 的基础校验，只要求它们能被 `Url::parse(...)` 解析
- HTTP server 当前会消费 `server` / `forward` / `forward-group` 动作
- TCP / TLS / QUIC / RTCP stream stack 当前会消费 `forward` / `forward-group` 动作
- UDP / RTCP datagram stack 当前会消费 `forward` / `forward-group` 动作
- `dns` server 当前会消费 `forward` / `forward-group` 动作，按一问一答转发原始 DNS 报文
- `socks` server 的 `target` / `enable_tunnel` / `rule_config` 会进入代理接入执行路径
- `enable_tunnel` 虽被传入，当前 `TunnelManager::get_tunnel()` 忽略它，只按目标 URL scheme 选择 builder；不能把它当有效的协议开关
- `call-stack` 返回 `stack <id>`，由 TCP/TLS 交给支持 ordered stream 的目标；缺失目标、不兼容类型或环路会报错

因此，skill 可以把“数据转发”稳定拆成：

- server 分发
- upstream 转发
- SOCKS5 代理接入
- `tun` 型 IP 级地址接入（需额外宿主机前提）

## 2.1 `forward` upstream URL 的格式规则

`forward` 的参数层面使用的是 URL，而不是裸的 `host:port`。

最小规则：

- 必须能被 `Url::parse(...)` 成功解析
- 多上游时每个 upstream 都按独立 URL 校验
- 若带权重，格式是 `<url>,weight=<正整数>`
- `--map` 形式里，map 的 key 是 URL，value 是正整数权重

因此下面这些写法属于同一类语法：

```txt
forward http://127.0.0.1:8080
forward https://api.example.com:443
forward tcp:///127.0.0.1:9000
forward udp:///127.0.0.1:2300
forward rtcp://device-id.example/:80
forward rudp://device-id.example:2998/test:80
```

而下面这些写法不应当当成规范示例：

```txt
forward 127.0.0.1:8080
forward /tmp/socket
forward example.com:9000
```

因为它们不是带 scheme 的 URL。

## 2.2 “能解析”不等于“该入口一定支持”

`forward` 命令负责校验 URL；兼容模式直接选出一个目标，group 模式构造带候选顺序和重试策略的计划。真正能不能工作，要看消费 `forward` / `forward-group` 动作的运行时入口：

- HTTP server
- stream stack，如 TCP / TLS / RTCP
- datagram stack，如 UDP / RUDP

写规范时必须把这两层区分开。

## 2.3 当前可稳定说明的 upstream URL 形态

### A. HTTP server 中的 `forward`

当 `forward` 结果被 HTTP server 消费时：

- `http://...` 和 `https://...` 会按 HTTP 反向代理处理
- 非 `http/https` scheme 会走 tunnel connector 路径
- 对 `http://...` / `https://...`，`target_url` 会和原请求 URI 拼接后再发请求

推荐写法：

```txt
forward http://127.0.0.1:8080
forward https://api.example.com
forward https://api.example.com/base/
```

拼接语义：

- 原请求是 `/v1/chat`
- `forward http://127.0.0.1:8080`
  实际上游请求 URL 变成 `http://127.0.0.1:8080/v1/chat`
- `forward https://api.example.com/base/`
  实际上游请求 URL 变成 `https://api.example.com/base/v1/chat`

注意：

- 这里的 `forward` 目标更像“上游基地址”
- 如果你想保留原始 URI，通常只写 host[:port] 或 base path 前缀，不要在 target 里重复完整业务路径

WebSocket / 协议升级：

- 带 `Connection: upgrade` + `Upgrade: websocket` 的请求会原样转发给上游；上游回 101 后，网关把客户端连接和上游连接对接成裸字节流，直到任一侧关闭
- `wss://` 就是 TLS stack 终止 TLS 之后的这种升级请求，所以已有的 `forward http://...`、`forward https://...`、tunnel scheme 以及 `forward-group` 规则都不需要为 WebSocket 做额外配置
- 升级请求只走连接阶段重试，不会进入 HTTP 状态码重试与请求体缓冲；升级后的字节流也不再经过 `post_hook_point` 和压缩
- 入口 stack 需要走 HTTP/1.1（`alpn_protocols` 含 `http/1.1`）；浏览器建 WebSocket 时会单独开一条 HTTP/1.1 连接

### B. stream stack 中的 `forward`

当 `forward` 结果被 TCP / TLS / RTCP 这类 stream 入口消费时，运行时调用的是 `stream_forward(...)`，目标 URL 会交给 tunnel manager 按 scheme 选择 tunnel builder。

当前有源码证据可稳定说明的 scheme：

- `tcp://...`
- `tls://...`
- `rtcp://...`
- `socks://...`

其中本地直连最常见的规范写法是：

```txt
forward tcp:///127.0.0.1:9000
forward tls:///example.com:443
forward rtcp://remote-stack-id/:80
```

语义说明：

- `tcp:///127.0.0.1:9000`
  scheme 是 `tcp`
  authority 为空
  path 是 `/127.0.0.1:9000`
  对 IP tunnel 而言，这表示“在当前 tunnel 内打开到 127.0.0.1:9000 的 stream”
- `tls:///example.com:443`
  scheme 是 `tls`
  authority 为空
  path 是 `/example.com:443`
  `TlsTunnel::open_stream()` 会从 path 里解析出 `host:port`
  TLS 连接时仍然会把 `example.com` 作为目标 host 和 SNI 使用
- `rtcp://remote-stack-id/:80`
  authority 是远端 tunnel / stack 标识
  path 里的 `:80` 是目标 stream id 或目标端口语义的一部分

补充：

- `TunnelManager` 当前注册了 `tcp`、`ptcp`、`udp`、`quic`、`tls`、`socks` builder
- `rtcp` / `rudp` 属于 RTCP stack 注册到 tunnel manager 的远端隧道协议
- 如果 scheme 没有对应 builder，即使 URL 能解析，运行时也会报 unknown protocol

### C. datagram stack 中的 `forward`

当 `forward` 结果被 UDP / RUDP 等 datagram 入口消费时，目标 URL 会交给 `create_datagram_client_by_url(...)`。

当前可稳定说明的常见写法：

```txt
forward udp:///127.0.0.1:2300
forward rudp://remote-stack-id:2998/test:80
```

语义说明：

- `udp:///127.0.0.1:2300`
  适合本地 UDP 目标
- `rudp://remote-stack-id:2998/test:80`
  适合经远端 datagram tunnel 转发

### D. 嵌套 URL / 编码 path

当前 `TunnelManager` 和 RTCP tunnel 的测试表明：

- path 中可以承载 `host:port`
- path 中也可以承载另一个完整 URL
- 如果在外层 URL 的 path 中嵌入完整 URL，需要先做 URL 编码

因此像下面这种形态是有实现证据的：

```txt
rtcp://sn.example/%72%74%63%70%3A%2F%2Fpeer.example%2F%3A443
```

但这类写法属于高级场景，不建议在基础文档里当成默认示例。

## 2.4 新版 group forward 的运行时语义

旧多 URL 写法和新版 group 写法不是同一种失败语义：

```text
# 兼容模式：预先选择一个 URL；执行失败后不换目标
forward round_robin tcp:///10.0.0.1:9000 tcp:///10.0.0.2:9000

# group 模式：执行层可在同一次请求内尝试下一候选
forward round_robin --map $PRIMARY \
        --backup-map $BACKUP \
        --next-upstream error,timeout \
        --tries 3 \
        --next-upstream-timeout 5s
```

group 模式的关键事实：

- primary 先于 backup；达到 `max_fails` 的候选在 `fail_timeout` 内被排到健康候选之后
- 失败状态按 `group + URL` 保存在当前进程内；`--group` 是状态分组名，不是 upstream registry 引用
- 未指定 `--group` 时，运行时根据候选集合生成稳定 key
- 配置非空 `--next-upstream` 条件但不指定 `--tries` 时，最多尝试全部候选；为了限制成本，正式配置仍建议显式写 `--tries` 和总时间预算
- 只有重试条件非空且最终 `tries > 1` 时才会切换候选；单独使用 `--group`、`--max-fails` 或 `--tries` 不会打开重试
- group 只会尝试显式配置的候选，不会自动发现或追加 relay / route

不同入口的安全边界：

- stream：只在目标 stream 建立阶段重试；开始双向复制后不切换
- datagram：只在目标 datagram client 创建阶段重试；session 开始后不切换
- DNS server：以收到应答为成功；上游拒绝是 `error`，没有应答是 `timeout`，都可以切换候选
- HTTP `error` / `timeout`：仅在请求仍可安全交给下一候选时重试
- HTTP 状态码：`http_5xx` 或指定的 `http_502` / `http_503` / `http_504` 需要缓冲并重放请求体
- HTTP 状态码重试默认只允许 GET、HEAD、PUT、DELETE、OPTIONS、TRACE；`non_idempotent` 会显式放开 POST/PATCH 等方法，并带来重复提交风险
- 状态码重试默认请求体缓冲上限为 64 KiB，可用 `--max-body-buffer` 修改；值为 0 时禁用状态码重试。请求体超过已启用的上限时，当前实现返回请求错误

`invalid_header` 当前能被参数解析，但执行层尚未实现对应触发判断，不应作为可用的重试条件承诺。

provider-first 的 `--server-map` / `--provider-retry-scope` 当前只完成模型解析和同 provider route 邻接排序；执行层尚未强制执行 provider retry 边界。并且命令预检目前仍要求同时存在 inline upstream、`--map` 或 `--backup-map`，不能把 `--server-map` 单独作为已稳定的用户入口。对有状态服务不能把它当成跨 provider 隔离保证。

## 3. 选型口径

### 3.1 什么时候用 `call-server`

适合：

- 目标已经是某个已声明的 `servers.<id>`
- 需要把流量交给 `http` / `dir` / `dns` / `socks` 等 server 对象
- 希望转发目标仍然受 server 配置对象管理

推荐口径：

- “这是 server 分发，不是直接的 upstream URL 转发。”
- “`call-server` 适合在 process chain 里做逻辑分流，再交给某个 server。”

### 3.2 什么时候用 `forward`

适合：

- 目标是一个具体 upstream URL
- 需要反向代理或四层直接转发
- 需要多上游选择、按来源/业务 key 做稳定映射，或在安全边界内做候选故障切换

推荐口径：

- “这是 upstream 转发，目标是 URL，而不是 server id。”
- “如果需要多个上游，可用 `round_robin` / `ip_hash` / `hash` / `consistent_hash` / `least_time` 与权重。”
- “如果需要同一次请求内切换目标，必须显式配置 group 重试条件；仅列出多个 URL 仍是兼容选择模式。”
- “先区分这是 HTTP 上游基地址、stream tunnel URL，还是 datagram tunnel URL。”

### 3.3 什么时候用 `socks`

适合：

- 只有支持代理的 app 需要访问远端服务
- 希望按规则文件或代理目标控制出口
- 不要求整机进入同一虚拟网段

推荐口径：

- “这是应用代理接入，不是整机三层互通。”

### 3.4 什么时候该切到 `tun + 宿主机路由`

适合：

- 目标是整个网段、整个设备、多个服务地址都可达
- 需要三层私网规划
- 需要宿主机开启转发、静态路由、NAT、防火墙配合

推荐口径：

- “这已经不是单纯的数据转发动作，而是 overlay 网络接入问题。”

## 4. 最小回答模板

只要用户问“怎么转发”，至少给出：

1. 目标层级
2. 应选入口，是 `call-server`、`forward`、`socks` 还是 `tun`
3. 运行时动作
4. 目标对象，是 server id、upstream URL、代理目标还是 overlay 对端
5. 是否需要多上游算法
6. 验证步骤

## 5. 最小配置骨架

### 5.1 HTTP 入口先分发到 HTTP server，再在 server 内决定转发目标

```yaml
stacks:
  web_in:
    protocol: tcp
    bind: 0.0.0.0:80
    hook_point:
      main:
        priority: 1
        blocks:
          route:
            priority: 1
            block: |
              call http-probe;
              call-server http_router;

servers:
  http_router:
    type: http
    hook_point:
      main:
        priority: 1
        blocks:
          route:
            priority: 1
            block: |
              match ${REQ.host} "api.example.com" && forward "http://127.0.0.1:8080";
              match ${REQ.path} "/static/*" && call-server static_dir;
              error 404 "not found";

  static_dir:
    type: dir
    root_path: ./www
```

说明：

- 入口 stack 只负责把流量交给 `http_router`
- `http_router` 再决定是 `forward` 到上游，还是 `call-server` 到本地 `dir` server

### 5.2 TCP 四层直接转发

```yaml
stacks:
  tcp_ingress:
    protocol: tcp
    bind: 0.0.0.0:9000
    hook_point:
      main:
        priority: 1
        blocks:
          default:
            priority: 1
            block: |
              forward tcp:///10.0.0.20:9000;
```

说明：

- 这里讨论的是 stream 级转发
- 如果目标不是 URL 而是已配置 server，就改成 `call-server xxx`

### 5.3 多上游转发

只做请求前选择、不做同请求故障切换：

```txt
forward ip_hash tcp:///10.0.0.21:9000,weight=3 tcp:///10.0.0.22:9000,weight=1
```

需要执行阶段切换时，使用 map 构造 primary / backup 候选并显式开启重试：

```txt
map-create PRIMARY;
map-add PRIMARY "tcp:///10.0.0.21:9000" 3;
map-add PRIMARY "tcp:///10.0.0.22:9000" 1;

map-create BACKUP;
map-add BACKUP "rtcp://backup.example.zone/:9000" 1;

forward round_robin --map $PRIMARY \
        --backup-map $BACKUP \
        --group app-stream \
        --next-upstream error,timeout \
        --tries 3 \
        --next-upstream-timeout 5s \
        --max-fails 1 \
        --fail-timeout 10s;
```

说明：

- `ip_hash` 适合希望同一来源更稳定地命中同一上游
- `round_robin` 适合普通轮询分担
- `hash` / `consistent_hash` 配合 `--hash-key` 使用，适合已有 session / user key 的亲和需求
- `least_time` 使用 tunnel manager 已有 RTT 历史排序，数据不足时保留原顺序
- stream/datagram 的 retry 只覆盖建链阶段，不覆盖已经开始的数据传输

HTTP 幂等请求如需对网关型 502/504 做受限重试：

```txt
forward round_robin --map $HTTP_UPSTREAMS \
        --next-upstream error,timeout,http_502,http_504 \
        --tries 3 \
        --next-upstream-timeout 5s \
        --max-body-buffer 64KB;
```

### 5.3.1 upstream URL 速查

```txt
http://127.0.0.1:8080
https://api.example.com:443
tcp:///127.0.0.1:9000
udp:///127.0.0.1:2300
tls:///example.com:443
rtcp://remote-stack-id/:80
rudp://remote-stack-id:2998/test:80
socks://user:pass@127.0.0.1:1080
```

速记：

- HTTP 反向代理优先用 `http://` / `https://`
- 本地四层转发常见写法是 `tcp:///host:port` 或 `udp:///host:port`
- 远端 tunnel 转发常见写法是 `rtcp://...` 或 `rudp://...`
- 代理型上游可以是 `socks://...`

不要省略 scheme。

### 5.4 应用代理接入

```yaml
stacks:
  socks_in:
    protocol: tcp
    bind: 127.0.0.1:1080
    hook_point:
      main:
        blocks:
          route:
            block: |
              call-server app_proxy;

servers:
  app_proxy:
    type: socks
    target: rtcp://edge.example/
    hook_point:
      main:
        blocks:
          route:
            block: |
              return "PROXY rtcp://edge.example/";
```

说明：

- 这是 app 通过 SOCKS5 访问远端资源
- `edge.example` 是部署时替换的对端标识；实际 RTCP 通道还需要配置本地 RTCP stack 身份、对端准入和可达路由，本片段只展示代理入口
- `enable_tunnel` 如需保留兼容参数，应写字符串数组，例如 `[rtcp]`；当前实现忽略它，示例省略
- 可选 `rule_config` 支持本地规则或远程 URL；本地路径不受通用 `*_path` 归一化规则覆盖
- 不要把它表述成“整机已经加入同一虚拟网段”

## 6. 验证顺序

### `call-server`

- 确认目标 server id 已声明
- 确认目标 server 类型与当前入口兼容
- 确认命中规则后返回的是 `server <id>`

### `forward`

- 确认 upstream URL 可解析
- 确认 URL scheme 在当前入口有对应运行时实现，而不只是“语法可解析”
- 确认协议和端口正确
- 如果是 HTTP server，确认是否符合“target_url + 原请求 URI”的拼接预期
- 若是多上游，确认算法和权重来源清晰
- 若需要同请求故障切换，确认 `--next-upstream` 非空且 `--tries > 1`
- 确认 `--next-upstream-timeout` 能限制全部候选的总尝试成本
- HTTP 状态码重试时，确认方法可重放且请求体不超过 `--max-body-buffer`
- 确认 `--group` 没有被不相关的服务池复用
- 实测请求或连接是否真正到达目标上游

### `socks`

- 确认 app 是否真的走了代理
- 确认 `target`、hook 的 `DIRECT` / `PROXY` / `REJECT` 返回值和 `rule_config` 是否符合预期
- 核对目标 URL scheme 的 builder 与 RTCP stack 是否已注册；`enable_tunnel` 当前不会改变选择结果
- 区分“代理没生效”和“远端资源本身不可达”

### `tun`

- 先看隧道
- 再看 `tun` 地址
- 再看宿主机路由 / 转发 / 防火墙
- 最后看应用层连通

## 7. 常见误判

- 把 `call-server` 说成“转发到 URL”
- 把 `forward` 说成“切换到某个 server 配置对象”
- 把 `socks` 代理接入说成“整机 VPN”
- 把 `forward` 这类业务流量动作说成“已经解决跨网段互联”
- 没有区分 HTTP 反向代理、四层转发和 `tun` 地址承载问题
