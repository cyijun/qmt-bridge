# IP 白名单设计文档

## 背景与目标

QMT Bridge 服务端默认监听 `0.0.0.0`，在局域网内任何可达的设备都能访问行情、交易等接口。虽然已有 `X-API-Key` 保护交易接口，但管理员希望在网络层再增加一道 IP 白名单防线，限制只有指定来源才能访问业务接口。

本设计目标：
- 对 `/api/*` 与 `/ws/*` 业务接口增加 IP 白名单校验。
- 未配置白名单时保持完全兼容，不影响现有行为。
- 支持 IPv4 地址与 CIDR 子网。
- 与现有 `XtdataSerializerMiddleware` 风格一致，采用纯 ASGI 中间件实现。

## 关键决策

| 决策项 | 选择 | 原因 |
|--------|------|------|
| 配置入口 | CLI `--allowed-ips`，同时兼容环境变量 `QMT_BRIDGE_ALLOWED_IPS` | 与现有 `--api-key` / `QMT_BRIDGE_API_KEY` 的配置风格一致 |
| 格式 | 逗号分隔的 IPv4 地址或 CIDR | 覆盖局域网场景，且可用标准库 `ipaddress` 解析 |
| 作用范围 | `/api/*` + `/ws/*` | 仅保护业务接口，保留 `/docs`、`/openapi.json` 可访问 |
| 与 API Key 关系 | 可选额外层，空配置时放行 | 不破坏现有认证语义 |
| IP 来源 | `scope["client"][0]` | 直接连接 IP，简单可靠；不考虑反向代理 |
| 拒绝响应 | HTTP 403 JSON / WebSocket 403 close | 与权限拒绝语义一致，并记录 warning 日志 |

## 架构设计

```text
客户端请求
    │
    ▼
┌─────────────────────────┐
│ IPWhitelistMiddleware   │  ← 新增：先校验来源 IP
│   - 空配置：直接透传    │
│   - /api/* /ws/*：校验  │
│   - 未命中：403 + 日志  │
└─────────────────────────┘
    │
    ▼
┌─────────────────────────┐
│ XtdataSerializerMiddleware │  ← 现有：串行化 xtdata 调用
└─────────────────────────┘
    │
    ▼
  路由处理函数
```

## 新增与修改

### 新增文件

- `src/qmt_bridge/server/ip_whitelist.py`
  - `IPWhitelistMiddleware` 纯 ASGI 中间件
  - 辅助函数 `_parse_allowed_ips` 用于解析字符串到 `IPv4Network` 列表

### 修改文件

- `src/qmt_bridge/server/config.py`
  - `Settings` 新增 `allowed_ips: str = ""`
  - `Settings.from_env()` 读取 `QMT_BRIDGE_ALLOWED_IPS`

- `src/qmt_bridge/server/cli.py`
  - `qmt-server` 新增 `--allowed-ips` 参数
  - 构造 `Settings` 时传入 `allowed_ips`

- `src/qmt_bridge/server/app.py`
  - 在 `XtdataSerializerMiddleware` 之前注册 `IPWhitelistMiddleware`

## 中间件行为

1. 初始化时解析 `allowed_ips` 字符串：
   - 空字符串 → 内部列表为空，中间件完全透传。
   - 非空 → 按 `,` 分割，逐项用 `ipaddress.ip_network(..., strict=False)` 解析。
   - 任意一项解析失败 → 启动时抛出 `ValueError`，避免静默失败。

2. 请求到达时：
   - 非 `http` / `websocket` 类型直接透传。
   - 路径不以 `/api/` 或 `/ws/` 开头直接透传。
   - 从 `scope["client"][0]` 读取客户端 IP。
   - 用 `ipaddress.ip_address(client_ip)` 与每个允许的网络做 `in` 判断。
   - 命中则透传；未命中则拒绝并记录 warning 日志。

3. 拒绝响应：
   - HTTP：返回 `403 Forbidden`，JSON body `{"detail": "IP not allowed"}`。
   - WebSocket：调用 `await ws.close(code=403)`。

## 配置示例

命令行：

```bash
qmt-server --allowed-ips "192.168.1.0/24,10.0.0.5"
```

`.env` 文件：

```env
QMT_BRIDGE_ALLOWED_IPS=192.168.1.0/24,10.0.0.5
```

## 测试计划

新增 `tests/test_ip_whitelist.py`：

1. 空配置时放行任意 IP。
2. 精确 IPv4 地址命中时放行。
3. CIDR 子网内的 IP 放行。
4. CIDR 子网外的 IP 返回 403。
5. WebSocket 未命中时拒绝连接。
6. 非法 CIDR 格式在初始化时抛出异常。

## 后续实现步骤

1. 在隔离 worktree 创建分支 `feat/ip-whitelist`。
2. 实现 `src/qmt_bridge/server/ip_whitelist.py`。
3. 修改 `config.py`、`cli.py`、`app.py` 接入配置与注册中间件。
4. 编写 `tests/test_ip_whitelist.py`。
5. 运行 `just check` 与 `just test`。
6. 提交并推送分支。
