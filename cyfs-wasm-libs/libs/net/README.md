# cyfs.net 1.0.0

对单个 IP 和小型静态规则表做纯计算。将包内 `example.yaml` 中需要的绑定合并到 Gateway 配置，按配置文件基目录调整 `file`。需要启用 Wasm 的 Gateway。以下示例使用 Gateway 已解析的来源 IP，返回业务标签。实际转发由调用方决定。

```text
local rules=[{"cidr":"10.0.0.0/8","label":"office"},{"cidr":"10.1.0.0/16","label":"lab"}];
match-result $(net.ip_classify $REQ.source_ip $rules)
ok(zone)
    eq $zone "lab" && return --from lib "lab";
    eq $zone "office" && return --from lib "office";
    return --from lib "other";
err(reason)
    error --from lib $reason;
end
```

| DSL 绑定 | 成功结果 |
|---|---|
| `net.ip_valid(ip)` | 字符串是否为合法 IP |
| `net.ip_normalize(ip)` | 标准表示的地址字符串 |
| `net.ip_version(ip)` | 整数 4 或 6 |
| `net.ip_is_private(ip)` | IPv4 的 10/8、172.16/12、192.168/16 或 IPv6 的 fc00::/7 |
| `net.ip_is_loopback(ip)` | 127/8 或 ::1 |
| `net.ip_in_cidr(ip, cidr)` | 同地址族且属于指定网段时为 true |
| `net.ip_in_cidrs(ip, cidrs)` | 字符串列表中至少一项命中，空表为 false |
| `net.ip_classify(ip, rules)` | 匹配前缀最长的 label，未命中为 null |

地址以 Rust 标准库 IpAddr 的字面量语法解析，禁止端口、方括号、区域 ID 和两端空白。IPv4 映射地址统一转成 IPv4，包括版本和分类判断。因此 `::/0` 不匹配 `::ffff:192.0.2.1`。`::ffff:192.0.2.0/120` 等价于 `192.0.2.0/24`。映射网段前缀必须为 96 到 128。CIDR 使用 1 到 3 个十进制前缀数字，地址的主机位必须全为零。

每次最多 32 项。分类规则为有序列表，每项是 `{cidr, label}`，label 为 1 到 64 个 UTF-8 字节。所有网段都要合法，包括未命中和已有更优匹配之后的规则。分类时等价网段重复即报错，与顺序无关。

业务错误包括 `invalid_ip`（ip_valid 对非法字符串返回 false）、`invalid_cidr`、`host_bits_set`、`duplicate_network`、`too_many_networks`、`invalid_label` 和 SDK 的 `invalid arguments`。资源不足、超时等宿主错误继续向上传递。私有地址分类本身不授予访问权限。来源可信性、访问策略和大规模网段索引由宿主负责。
