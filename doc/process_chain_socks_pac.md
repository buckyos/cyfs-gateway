# Gateway 与 BuckyOS 中的 SOCKS、PAC 和 JS 入口

2026-12-26。核对 cyfs-gateway 主干 `d8b7684f`、性能分支起点 `a2bd9ff0` 和 BuckyOS `1e636054e`。范围为仓库源码、自带配置和临时目录内的本地验证。未读取部署中的配置、密钥、日志或连接，也没有远程加载 PAC。下列端口均来自配置文件。

## BuckyOS 有两个实际的 SOCKS5 入口

BuckyOS 的 `src/rootfs/etc/boot_gateway.yaml` 第 105–180 行定义了以下两条路径。二者都直接使用 process-chain 的内置命令。没有配置 `rule_config`、`js_externals` 或 PAC 脚本。

| 入口 | 用途 | SOCKS 钩子如何决策 |
| --- | --- | --- |
| `node_executor_entry`，3185 | Agent 访问节点执行器。端口常量见 `src/kernel/buckyos-api/src/node_executor.rs` | TCP 钩子检查来源。SOCKS 钩子检查 3184 端口、地址类型和本机地址，返回 DIRECT、REJECT 或 RTCP 代理。 |
| `cross_zone_entry`，回环 3186 | 跨 Zone 系统服务。客户端见 `src/kernel/buckyos-api/src/cross_zone_client.rs` 的 `socks5h` 代理配置 | 使用认证，检查域名类型、端口和本 Zone 后缀，根据中继配置拼装 RTCP 代理目标。 |

`src/kernel/node_daemon/src/boot.rs` 的 `write_cross_zone_socks_credentials` 准备账号参数。部署是否开放、真实连接量、用户覆盖和自定义配置需要结合实际环境判断。

## BuckyOSApp 的客户端 PAC

BuckyOS 仓库还有另一条线索。`notepads/buckyos-app-zone-direct-connect-todo.md` 的 §3.7 和 §11 记录了独立 BuckyOSApp 客户端的 Zone 直连功能。记录提到客户端的 `src-tauri/src/route/pac.rs` 生成 PAC，Windows WebView2 通过浏览器启动参数指定 PAC，另有默认关闭的系统浏览器入口 `http://127.0.0.1:3187/proxy.pac`。脚本由浏览器端求值，和服务端 3185、3186 的 SOCKS 钩子分开。

这是 BuckyOS 仓库中的实施记录。本机未找到对应的独立客户端源码，未核验当前客户端版本、运行状态或实际 PAC 请求量。即使客户端启用了 PAC，网关的 `get_js_runtime_stats` 也无法统计浏览器中的求值。

## Gateway 的 SOCKS 执行路径

1. [SocksGatewayModule](../src/components/cyfs-gateway-modules/src/lib.rs#L295) 把 JS 管理器传给 SOCKS 服务上下文。[服务工厂](../src/components/cyfs-socks/src/server/server.rs#L126) 构造钩子时传入 process-chain 库、全局链和全局集合。[SocksHookManager](../src/components/cyfs-socks/src/hook/hook.rs#L54) 单独建环境并注册 DNS 命令，没有把该上下文里的 JS 外部命令注册到内部 SOCKS 钩子。
2. [Socks5Proxy](../src/components/cyfs-socks/src/socks/socks5.rs#L165) 对 CONNECT 构造请求变量、执行主链，按返回值解释 DIRECT、PROXY、REJECT 等动作。前面的 TCP 钩子如通过全局命令表调用了 JS，仍然可以计入 [JS 运行时统计](process_chain_js_stats.md)。
3. [工厂](../src/components/cyfs-socks/src/server/server.rs#L154) 复制 `rule_config`，创建时 `rule_engine` 为 None。[SocksProxyConfig::load_rules](../src/components/cyfs-socks/src/socks/config.rs#L33) 提供加载入口，但在仓库的 SOCKS 服务创建和连接处理路径中，没有找到调用它或 `RuleEngine::select` 的代码。**不能依赖当前服务中的 `rule_config` 来执行 PAC 策略。**

BuckyOS 的 `notepads/rtcp-socks-entry-review.md` 第 118 行也记录了这一问题。[默认配置示例](../src/rootfs/etc/cyfs_gateway.yaml#L357) 和部分配置说明提到了这个字段。字段被解析并传给代理，独立规则引擎也支持本地与远程规则源。这两点都不能证明 CONNECT 时会选择规则。部署检查应以实际钩子的返回值和下述验证为准。

### 同一份 PAC 的对照

在独立临时目录里准备一份本地 JSON 规则文件，引用的 PAC 中 `FindProxyForURL` 始终返回 `REJECT`。本地临时探针复用了仓库 SOCKS5 测试的客户端和回显服务，目标地址相同。

| 执行方式 | 实测结果 |
| --- | --- |
| 显式 `RuleEngine::load_target` 后调用 `select` | 返回 `RuleAction::Reject` |
| 将相同文件填入 `SocksServerFactory` 的 `rule_config`，主钩子返回 `DIRECT` | SOCKS5 CONNECT 成功，收到与发送内容相同的回显 |

结果与源码调用链一致。这是对现状的验证，没有把“PAC 被忽略”固化为正式测试要求。临时探针和结果随本轮原始数据归档。

### 独立 PAC 实现

[RuleEngine](../src/components/cyfs-socks/src/rule/rule_engine.rs#L51) 可由库调用方显式构造和调用。本地目标通过 [RuleFileLoader](../src/components/cyfs-socks/src/rule/loader.rs#L190) 解析 JSON 规则数组，包含 PAC 和 Include。远程目标有单独的加载路径。本轮只验证本地输入。

[AsyncPacScriptManager](../src/components/cyfs-socks/src/rule/pac.rs#L444) 使用独立的 Boa 上下文、线程和容量 1,024 的通道，支持 `RuleSelect` 或 `FindProxyForURL`。它没有共用 process-chain 的模式缓存或本轮计数器。若要正式启用，先定义 PAC 与钩子的优先级、加载失败和取消行为。当前规则列表的锁覆盖整个异步选择过程、调用者提前离开可能使回复失败后工作线程退出，且 [shExpMatch](../src/components/cyfs-socks/src/rule/pac.rs#L674) 每次重新构造正则。应先补齐行为测试再考虑加速。

[cyfs-socks/pac/adblock.js 的说明](../src/components/cyfs-socks/pac/readme.md) 将其标为独立引擎示例，网关运行时包不包含该文件。另外，process-chain 中的 [PAC 环境函数](../src/components/cyfs-process-chain/src/js/pac.rs) 会在 [外部命令创建上下文时注册](../src/components/cyfs-process-chain/src/js/exec.rs#L95)，供脚本显式调用。注册这些函数不会使普通路由自动执行 PAC。脚本内部使用 `shExpMatch` 等函数的耗时已包含在对应命令的执行时间内，不单独计次。

## 其他 JS 入口

| 入口 | 实际用途 | 本轮统计 |
| --- | --- | --- |
| [process-chain 的 JS 外部命令](../src/components/cyfs-gateway-app-lib/src/gateway.rs#L527) | 配置加载和重载时根据 `js_externals` 注册，实际调用才进入 JS 工作线程。自带默认配置只有注释示例。 | 对当前网关注册的命令可选开启 |
| [SOCKS 模板](../src/rootfs/etc/cyfs_gateway/server_templates/socks_server/main.js#L152) 和 [HTTP 模板](../src/rootfs/etc/cyfs_gateway/server_templates/http_server/main.js) | [管理命令](../src/components/cyfs-gateway-app-lib/src/app.rs#L834) 执行 JS 生成配置。SOCKS 模板生成的钩子是 `return proxy;`。 | 不计入 |
| [ACME JS DNS 提供者](../src/components/cyfs-acme/src/cert_mgr.rs#L807) | 配置了对应包路径、没有优先使用的注册工厂时，可在 DNS 证书验证操作中运行 JS 包。 | 不计入 |
| 独立 PAC、前端脚本、其他进程内嵌 JS | 本次没有发现它们由 Gateway 默认 process-chain 连接规则执行。 | 不计入 |

两个仓库的 `src` 下均未找到跟踪的 `.pac` 文件。Gateway 的 `src/rootfs/etc` 下只有上述两份 JS 服务模板，BuckyOS 相应目录下没有 JS 文件。在 BuckyOS 的 `src` 目录内，PAC 关键词仅命中桌面端开源许可证数据。`src` 以外还命中上述客户端实施记录、SOCKS 评审和早期产品规划。文件扩展名不足以判断运行情况，因此还检查了注册、加载和调用路径。

建议暂缓专门优化独立 PAC 引擎。若要启用该功能，应单独确认现有用户期望。直接改变选路会影响现有 SOCKS 连接语义。
