# cyfs.rollout 1.0.0

对稳定的用户、设备或请求标识做确定性分组。合并包内 `example.yaml` 中需要的绑定，按配置文件基目录调整 `file`。需要启用 Wasm 的 Gateway。示例假定前置流程已取得非空主体标识，缺少标识时由 DSL 明确选择基线版本。

```text
eq $(rollout.hit "checkout-v2" $AUTH_principal 500) true && return --from lib "canary";
return --from lib "stable";
```

| DSL 绑定 | 原始导出 | 结果 |
|---|---|---|
| `rollout.bucket(experiment, subject)` | `bucket_v1` | 0 到 9999 的整数 |
| `rollout.hit(experiment, subject, basis_points)` | `hit_v1` | 分桶值小于阈值时为 true |
| `rollout.variant(experiment, subject, variants)` | `variant_v1` | 按列表顺序分配连续、左闭右开的桶区间，返回命中的名称 |
| `rollout.sample(experiment, subject, basis_points)` | `sample_v1` | 使用独立种子做确定性采样 |

### v1 固定语义

experiment 和 subject 分别接受 1 到 128、1 到 1024 个 UTF-8 字节。保留原始大小写和字节序列，不做 Unicode 归一化。各字段前加 4 字节大端无符号字节长度，按 experiment、subject 顺序拼接。对整段输入计算 XXH64，按无符号整数对 10000 取余。分组、命中和变体的种子为 0，采样种子为 1。内置测试向量见 `cases.json`。`checkout-v2` 与 `alice` 的分组桶为 3819，采样桶为 2499。

阈值是 0 到 10000 的整数，500 代表 5%。同一实验扩大阈值会保留原有成员。变体是 1 到 32 项的列表，例为 `[{"name":"canary","weight":500},{"name":"stable","weight":9500}]`。名称唯一且长 1 到 64 个 UTF-8 字节，权重是非负整数且总和为 10000。权重为 0 的项永不命中。调整顺序会改变区间归属。

业务错误包括 `invalid_experiment`、`invalid_subject`、`invalid_basis_points`、`invalid_variant_count`、`invalid_variant_name`、`invalid_weight`、`invalid_weight_sum` 和 SDK 的 `invalid arguments`。执行故障由宿主处理。分桶用于分流，不能作为认证凭据或权限判断。每次调用只需选择一个导出。
