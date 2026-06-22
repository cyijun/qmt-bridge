"""IP 白名单中间件单元测试。"""

import asyncio

import pytest

from qmt_bridge.server.ip_whitelist import IPWhitelistMiddleware, _parse_allowed_ips


def _run(coro):
    """辅助函数：在事件循环中运行协程。"""
    return asyncio.run(coro)


def test_empty_whitelist_allows_all():
    """未配置白名单时，所有 IP 均可访问。"""
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    async def run():
        middleware = IPWhitelistMiddleware(app, allowed_ips="")
        scope = {
            "type": "http",
            "path": "/api/market/full_tick",
            "client": ("1.2.3.4", 12345),
        }
        await middleware(scope, None, None)

    _run(run())
    assert called


def test_exact_ip_allowed():
    """精确 IPv4 地址命中时放行。"""
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    async def run():
        middleware = IPWhitelistMiddleware(app, allowed_ips="192.168.1.10")
        scope = {
            "type": "http",
            "path": "/api/market/full_tick",
            "client": ("192.168.1.10", 12345),
        }
        await middleware(scope, None, None)

    _run(run())
    assert called


def test_cidr_allowed():
    """CIDR 子网内的 IP 放行。"""
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    async def run():
        middleware = IPWhitelistMiddleware(app, allowed_ips="192.168.1.0/24")
        scope = {
            "type": "http",
            "path": "/api/market/full_tick",
            "client": ("192.168.1.100", 12345),
        }
        await middleware(scope, None, None)

    _run(run())
    assert called


def test_not_allowed_returns_403():
    """未命中白名单的 HTTP 请求返回 403 JSON。"""
    messages = []

    async def app(scope, receive, send):
        raise AssertionError("should not reach app")

    async def send(message):
        messages.append(message)

    async def run():
        middleware = IPWhitelistMiddleware(app, allowed_ips="192.168.1.0/24")
        scope = {
            "type": "http",
            "path": "/api/market/full_tick",
            "client": ("10.0.0.5", 12345),
        }
        await middleware(scope, None, send)

    _run(run())

    assert len(messages) == 2
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 403
    assert messages[1]["type"] == "http.response.body"
    assert b"IP not allowed" in messages[1]["body"]


def test_websocket_not_allowed_closes_403():
    """未命中白名单的 WebSocket 连接以 403 关闭。"""
    messages = []

    async def app(scope, receive, send):
        raise AssertionError("should not reach app")

    async def send(message):
        messages.append(message)

    async def run():
        middleware = IPWhitelistMiddleware(app, allowed_ips="192.168.1.0/24")
        scope = {
            "type": "websocket",
            "path": "/ws/realtime",
            "client": ("10.0.0.5", 12345),
        }
        await middleware(scope, None, send)

    _run(run())

    assert len(messages) == 1
    assert messages[0]["type"] == "websocket.close"
    assert messages[0]["code"] == 403


def test_non_protected_paths_allowed():
    """非业务路径（如 /docs）不受白名单限制。"""
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    async def run():
        middleware = IPWhitelistMiddleware(app, allowed_ips="192.168.1.0/24")
        scope = {"type": "http", "path": "/docs", "client": ("10.0.0.5", 12345)}
        await middleware(scope, None, None)

    _run(run())
    assert called


def test_parse_allowed_ips_empty():
    """空字符串解析为空列表。"""
    assert _parse_allowed_ips("") == []


def test_parse_allowed_ips_cidr_and_address():
    """混合解析 CIDR 与精确地址。"""
    networks = _parse_allowed_ips("192.168.1.0/24, 10.0.0.5")
    assert len(networks) == 2
    assert "192.168.1.0/24" in [str(n) for n in networks]
    assert "10.0.0.5/32" in [str(n) for n in networks]


def test_parse_allowed_ips_invalid():
    """非法格式抛出 ValueError。"""
    with pytest.raises(ValueError):
        _parse_allowed_ips("not-an-ip")
