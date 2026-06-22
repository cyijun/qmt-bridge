"""IP 白名单 ASGI 中间件。

对业务接口 ``/api/*`` 与 ``/ws/*`` 做来源 IP 校验，未命中白名单时直接返回 403。
空配置时完全放行，保持与现有行为的兼容性。
"""

import ipaddress
import json
import logging

logger = logging.getLogger("qmt_bridge")

# 需要校验的白名单路径前缀
_PROTECTED_PREFIXES = ("/api/", "/ws/")


def _parse_allowed_ips(
    allowed_ips: str,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """将逗号分隔的 IPv4 地址/CIDR 字符串解析为网络列表。

    Args:
        allowed_ips: 逗号分隔的字符串，例如 ``"192.168.1.0/24,10.0.0.5"`` 。

    Returns:
        解析后的 ``IPv4Network`` 或 ``IPv6Network`` 列表。空字符串返回空列表。

    Raises:
        ValueError: 任意一项无法解析为有效 IPv4 网络。
    """
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    if not allowed_ips:
        return networks
    for item in allowed_ips.split(","):
        item = item.strip()
        if not item:
            continue
        networks.append(ipaddress.ip_network(item, strict=False))
    return networks


class IPWhitelistMiddleware:
    """纯 ASGI 中间件：按配置对业务接口做 IP 白名单校验。

    仅拦截 ``/api/*`` 与 ``/ws/*`` 路径；其他路径（如 ``/docs`` 、``/openapi.json`` ）直接透传。
    客户端 IP 取自 ``scope["client"][0]`` ，不支持反向代理场景。
    """

    def __init__(self, app, allowed_ips: str = ""):
        self.app = app
        self.allowed_networks = _parse_allowed_ips(allowed_ips)

    def _is_allowed(self, client_ip: str) -> bool:
        """判断客户端 IP 是否命中任意允许的网络。"""
        try:
            address = ipaddress.ip_address(client_ip)
        except ValueError:
            return False
        return any(address in network for network in self.allowed_networks)

    async def __call__(self, scope, receive, send):
        # 未配置白名单时完全放行
        if not self.allowed_networks:
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if not path.startswith(_PROTECTED_PREFIXES):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else ""

        if self._is_allowed(client_ip):
            await self.app(scope, receive, send)
            return

        logger.warning(
            "IP whitelist rejected request: path=%s client_ip=%s",
            path,
            client_ip,
        )
        await self._reject(scope, receive, send)

    async def _reject(self, scope, _receive, send):
        """根据请求类型返回 403 拒绝响应。"""
        del _receive  # ASGI 签名要求保留，实际不需要读取消息
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 403})
            return

        body = json.dumps({"detail": "IP not allowed"}, ensure_ascii=False).encode(
            "utf-8"
        )
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": body,
            }
        )
